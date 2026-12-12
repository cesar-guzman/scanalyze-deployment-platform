"""Build the private OCI and ZIP candidates for one reviewed Scanalyze commit."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from tooling import release_policy_gate as gate
from tooling.authorize_deployment_backend import load_json_strict


REPOSITORY = "cesar-guzman/scanalyze-deployment-platform"
SOURCE_URL = f"https://github.com/{REPOSITORY}"
PLATFORM = "linux/amd64"
FRONTEND = Path("frontend/scanalyze-frontend-ui")
INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
METADATA_LIMIT = 8 * 1024 * 1024


class ReleaseBuildRejected(ValueError):
    """A fixed error message suitable for build logs."""


def _capture(cwd: Path, *command: str) -> str:
    return subprocess.check_output(command, cwd=cwd, text=True).strip()


def _run(cwd: Path, *command: str, env: dict[str, str] | None = None) -> None:
    subprocess.run(command, cwd=cwd, env=env, check=True)


def _file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def _approved_bases(policy: dict, expected_digest: str) -> dict[str, str]:
    if gate._schema_errors(policy, "release-trust-policy.v1.schema.json"):
        raise ReleaseBuildRejected("RELEASE_BUILD_POLICY_INVALID")
    if gate.canonical_digest(policy) != expected_digest:
        raise ReleaseBuildRejected("RELEASE_BUILD_POLICY_PIN_MISMATCH")
    if (
        set(policy["required_artifacts"]) != gate.REQUIRED_ARTIFACT_IDS
        or REPOSITORY not in policy["allowed_source_repositories"]
        or "refs/heads/main" not in policy["allowed_source_refs"]
    ):
        raise ReleaseBuildRejected("RELEASE_BUILD_POLICY_SCOPE_MISMATCH")
    return policy["required_base_images"]


def _read_oci_blob(archive: tarfile.TarFile, descriptor: dict, *, metadata: bool = False) -> bytes:
    digest = descriptor["digest"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ReleaseBuildRejected("RELEASE_BUILD_OCI_DESCRIPTOR_INVALID")
    member = archive.getmember(f"blobs/sha256/{digest[7:]}")
    if not member.isfile() or member.size != descriptor["size"]:
        raise ReleaseBuildRejected("RELEASE_BUILD_OCI_BLOB_INVALID")
    if metadata and member.size > METADATA_LIMIT:
        raise ReleaseBuildRejected("RELEASE_BUILD_OCI_METADATA_TOO_LARGE")
    with archive.extractfile(member) as stream:
        if metadata:
            body = stream.read()
            observed = hashlib.sha256(body)
        else:
            body = b""
            observed = hashlib.file_digest(stream, "sha256")
    if f"sha256:{observed.hexdigest()}" != digest:
        raise ReleaseBuildRejected("RELEASE_BUILD_OCI_DIGEST_MISMATCH")
    return body


def _oci_json(archive: tarfile.TarFile, name: str) -> dict:
    member = archive.getmember(name)
    if not member.isfile() or member.size > METADATA_LIMIT:
        raise ReleaseBuildRejected("RELEASE_BUILD_OCI_METADATA_INVALID")
    with archive.extractfile(member) as stream:
        return json.load(stream)


def _platform_descriptor(index: dict) -> dict:
    candidates = []
    for descriptor in index["manifests"]:
        platform = descriptor.get("platform")
        if platform is None or (platform.get("os"), platform.get("architecture")) == ("linux", "amd64"):
            candidates.append(descriptor)
    if index["schemaVersion"] != 2 or len(candidates) != 1:
        raise ReleaseBuildRejected("RELEASE_BUILD_OCI_PLATFORM_AMBIGUOUS")
    return candidates[0]


def _inspect_oci(path: Path, commit: str) -> tuple[str, bytes]:
    with tarfile.open(path, "r:") as archive:
        if _oci_json(archive, "oci-layout") != {"imageLayoutVersion": "1.0.0"}:
            raise ReleaseBuildRejected("RELEASE_BUILD_OCI_LAYOUT_INVALID")
        descriptor = _platform_descriptor(_oci_json(archive, "index.json"))
        for _ in range(3):
            body = _read_oci_blob(archive, descriptor, metadata=True)
            if descriptor["mediaType"] == MANIFEST_TYPE:
                break
            if descriptor["mediaType"] != INDEX_TYPE:
                raise ReleaseBuildRejected("RELEASE_BUILD_OCI_MEDIA_TYPE_INVALID")
            descriptor = _platform_descriptor(json.loads(body))
        else:
            raise ReleaseBuildRejected("RELEASE_BUILD_OCI_INDEX_DEPTH")
        manifest = json.loads(body)
        if manifest.get("schemaVersion") != 2:
            raise ReleaseBuildRejected("RELEASE_BUILD_OCI_MANIFEST_INVALID")
        config = json.loads(_read_oci_blob(archive, manifest["config"], metadata=True))
        if (config["os"], config["architecture"]) != ("linux", "amd64"):
            raise ReleaseBuildRejected("RELEASE_BUILD_OCI_PLATFORM_MISMATCH")
        labels = config["config"].get("Labels") or {}
        if labels.get("org.opencontainers.image.revision") != commit or (
            labels.get("org.opencontainers.image.source") != SOURCE_URL
        ):
            raise ReleaseBuildRejected("RELEASE_BUILD_OCI_SOURCE_MISMATCH")
        for layer in manifest["layers"]:
            _read_oci_blob(archive, layer)
        return descriptor["digest"], body


def _build_image(repo: Path, artifact: str, base: str, commit: str, created: str) -> str:
    service = artifact.removeprefix("scanalyze-")
    tag = f"sha-{commit[:12]}"
    image = f"scanalyze-ci/{service}:{tag}"
    hermetic = service in {"ocr-worker", "classifier-worker"}
    if hermetic:
        worker = service.removesuffix("-worker")
        _run(repo, "docker", "pull", "--platform", PLATFORM, base)
        _run(repo, f"scripts/microservices/prepare-{worker}-wheelhouse.sh")
    if service == "classifier-worker":
        _run(
            repo, "docker", "build", "--platform", PLATFORM, "--pull=false", "--network=none",
            "--build-arg", f"BASE_IMAGE={base}", "--label", f"org.opencontainers.image.source={SOURCE_URL}",
            "--label", f"org.opencontainers.image.revision={commit}", "--label",
            f"org.opencontainers.image.created={created}", "--tag", image, f"backend/workers/{artifact}",
        )
    else:
        _run(
            repo, "scripts/microservices/build-push.sh", "--service", service, "--tag", tag,
            "--base-image", base, "--no-push", "--no-write-ssm",
            *(("--hermetic",) if hermetic else ()),
            env=os.environ | {
                "GITHUB_REPOSITORY": REPOSITORY, "GITHUB_SERVER_URL": "https://github.com",
                "SCANALYZE_SOURCE_REVISION": commit,
            },
        )
    return image


def _check_tools(repo: Path) -> None:
    api = _capture(repo, "docker", "version", "--format", "{{.Server.APIVersion}}")
    if tuple(int(part) for part in api.split(".")) < (1, 48):
        raise ReleaseBuildRejected("RELEASE_BUILD_DOCKER_API_TOO_OLD")
    driver = _capture(repo, "docker", "info", "--format", "{{json .DriverStatus}}")
    if ["driver-type", "io.containerd.snapshotter.v1"] not in json.loads(driver):
        raise ReleaseBuildRejected("RELEASE_BUILD_CONTAINERD_REQUIRED")
    if not _capture(repo, "node", "--version").startswith("v22."):
        raise ReleaseBuildRejected("RELEASE_BUILD_NODE_22_REQUIRED")


def _build_frontend_archives(repo: Path, stage: Path, output: Path, commit: str) -> None:
    frontend = repo / FRONTEND
    _run(frontend, "npm", "ci", "--cache", str(stage / "npm-cache"), "--no-audit", "--no-fund")
    _run(frontend, "npm", "run", "build")
    if (frontend / "dist/config.json").exists():
        raise ReleaseBuildRejected("RELEASE_BUILD_FRONTEND_RUNTIME_CONFIG_PRESENT")
    _run(
        repo, sys.executable, "-B", "-m", "tooling.release_build_archives",
        "--frontend-dist", str(FRONTEND / "dist"), "--expected-commit", commit,
        "--output-dir", str(output / "archives"),
    )


def _write_inventory(
    output: Path, images: dict, commit: str, policy_digest: str,
) -> None:
    archives = {}
    for artifact in sorted(gate.RUNTIME_ARTIFACT_IDS):
        archive = output / "archives" / f"{artifact}.zip"
        archives[artifact] = {
            "archive": archive.relative_to(output).as_posix(),
            "archive_digest": _file_digest(archive),
        }
    inventory = {
        "schema_version": "release-build-artifacts.v1",
        "source_commit": commit, "policy_digest": policy_digest,
        "artifacts": images | archives,
    }
    (output / "build-artifacts.json").write_bytes(gate.canonical_bytes(inventory))
    checksums = "".join(
        f"{record['archive_digest'][7:]}  {record['archive']}\n" for record in (images | archives).values()
    )
    (output / "SHA256SUMS").write_text(checksums, encoding="ascii")


def _export_images(repo: Path, output: Path, bases: dict, commit: str) -> dict:
    (output / "images").mkdir()
    (output / "manifests").mkdir()
    created = _capture(repo, "git", "show", "-s", "--format=%cI", commit)
    images = {}
    for artifact, base in sorted(bases.items()):
        image = _build_image(repo, artifact, base, commit, created)
        archive = Path("images") / f"{artifact}.oci.tar"
        manifest = Path("manifests") / f"{artifact}.json"
        _run(repo, "docker", "image", "save", "--platform", PLATFORM, "--output", str(output / archive), image)
        digest, manifest_bytes = _inspect_oci(output / archive, commit)
        (output / manifest).write_bytes(manifest_bytes)
        images[artifact] = {
            "archive": archive.as_posix(), "archive_digest": _file_digest(output / archive),
            "manifest": manifest.as_posix(), "image_digest": digest, "base_image": base,
        }
    return images


def build_release(repo: Path, policy: dict, expected_digest: str, commit: str, output: Path) -> None:
    bases = _approved_bases(policy, expected_digest)
    if output.is_symlink():
        raise ReleaseBuildRejected("RELEASE_BUILD_PRIVATE_NEW_OUTPUT_REQUIRED")
    repo, output = repo.resolve(), output.resolve()
    if _capture(repo, "git", "rev-parse", "--verify", "HEAD") != commit or (
        _capture(repo, "git", "status", "--porcelain", "--untracked-files=normal")
    ):
        raise ReleaseBuildRejected("RELEASE_BUILD_SOURCE_NOT_CLEAN_OR_PINNED")
    if output.is_relative_to(repo) or output.exists():
        raise ReleaseBuildRejected("RELEASE_BUILD_PRIVATE_NEW_OUTPUT_REQUIRED")
    env_files = (".env", ".env.local", ".env.production", ".env.production.local")
    if any(name.startswith("VITE_") for name in os.environ) or any(
        os.path.lexists(repo / FRONTEND / name) for name in env_files
    ):
        raise ReleaseBuildRejected("RELEASE_BUILD_FRONTEND_ENV_PRESENT")
    _check_tools(repo)

    with TemporaryDirectory(dir=output.parent) as temporary:
        stage = Path(temporary)
        result = stage / "artifacts"
        result.mkdir(mode=0o700)
        _build_frontend_archives(repo, stage, result, commit)
        images = _export_images(repo, result, bases, commit)
        _write_inventory(result, images, commit, expected_digest)
        output.mkdir(mode=0o700)
        try:
            result.rename(output)
        except OSError:
            output.rmdir()
            raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--expected-policy-digest", required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        build_release(
            Path.cwd(), load_json_strict(args.policy), args.expected_policy_digest,
            args.expected_commit, args.output_dir,
        )
    except ReleaseBuildRejected as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        return 1
    except (KeyError, OSError, ValueError, TypeError, tarfile.TarError, subprocess.CalledProcessError):
        print("REJECTED: RELEASE_BUILD_INPUT_OR_COMMAND_FAILED", file=sys.stderr)
        return 1
    print("RELEASE_BUILD_ARTIFACTS_PREPARED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
