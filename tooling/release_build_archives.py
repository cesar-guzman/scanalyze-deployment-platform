"""Package the three release archives from Git sources and built frontend bytes."""

from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from tooling import frontend_release_archive as frontend


LAMBDA_SOURCE = Path("backend/lambdas/scanalyze-identity-control-plane/src")
LAMBDA_PACKAGE = "identity_control_plane"
LAMBDA_ARCHIVES = ("identity-pre-token-lambda.zip", "identity-control-processor-lambda.zip")
FRONTEND_ARCHIVE = "scanalyze-frontend-ui.zip"
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
LIMITS = frontend.ArchiveLimits()


class ArchiveBuildRejected(ValueError):
    """A fixed diagnostic suitable for a protected build log."""


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout


def _lambda_entries(repo: Path, expected_commit: str) -> dict[str, bytes]:
    commit = _git(repo, "rev-parse", "--verify", "HEAD").decode("ascii").strip()
    if commit != expected_commit:
        raise ArchiveBuildRejected("ARCHIVE_SOURCE_COMMIT_MISMATCH")

    prefix = LAMBDA_SOURCE / LAMBDA_PACKAGE
    tree = _git(repo, "ls-tree", "-r", "-l", "-z", "--full-tree", commit, "--", prefix.as_posix())
    entries = {}
    total = 0
    for record in tree.split(b"\0")[:-1]:
        metadata, name = record.split(b"\t", 1)
        mode, kind, object_id, size_text = metadata.split()
        path = Path(name.decode("ascii")).relative_to(LAMBDA_SOURCE)
        relative = path.as_posix()
        if mode not in {b"100644", b"100755"} or kind != b"blob" or path.suffix != ".py":
            raise ArchiveBuildRejected("ARCHIVE_LAMBDA_SOURCE_INVALID")
        frontend._path(relative, False)
        size = int(size_text)
        total += size
        if (
            len(entries) >= LIMITS.max_entries
            or size > LIMITS.max_file_bytes
            or total > LIMITS.max_archive_bytes
        ):
            raise ArchiveBuildRejected("ARCHIVE_LAMBDA_SOURCE_TOO_LARGE")
        entries[relative] = _git(repo, "cat-file", "blob", object_id.decode("ascii"))
    if any(f"{LAMBDA_PACKAGE}/{module}.py" not in entries for module in ("__init__", "entrypoints")):
        raise ArchiveBuildRejected("ARCHIVE_LAMBDA_ENTRYPOINTS_MISSING")
    return entries


def _read_frontend_file(path: Path, limit: int) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
            raise ArchiveBuildRejected("ARCHIVE_FRONTEND_FILE_INVALID")
        payload = stream.read(metadata.st_size + 1)
    if len(payload) != metadata.st_size:
        raise ArchiveBuildRejected("ARCHIVE_FRONTEND_FILE_CHANGED")
    return payload


def _frontend_entries(dist: Path) -> dict[str, bytes]:
    if dist.is_symlink() or not dist.is_dir():
        raise ArchiveBuildRejected("ARCHIVE_FRONTEND_DIST_REQUIRED")
    entries = {}
    total = 0
    count = 0
    directories = [dist]
    while directories:
        for path in directories.pop().iterdir():
            count += 1
            if count > LIMITS.max_entries or path.is_symlink():
                raise ArchiveBuildRejected("ARCHIVE_FRONTEND_PATH_INVALID")
            directory = path.is_dir()
            relative = frontend._path(path.relative_to(dist).as_posix(), directory)
            if directory:
                directories.append(path)
                continue
            limit = min(LIMITS.max_file_bytes, LIMITS.max_archive_bytes - total)
            payload = _read_frontend_file(path, limit)
            entries[relative] = payload
            total += len(payload)
    return entries


def _zip(entries: dict[str, bytes]) -> bytes:
    stream = BytesIO()
    with ZipFile(stream, "w", compression=ZIP_STORED, allowZip64=False) as archive:
        for name, payload in sorted(entries.items()):
            entry = ZipInfo(name, ZIP_TIMESTAMP)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, payload)
    return stream.getvalue()


def build_archives(repo: Path, dist: Path, output: Path, expected_commit: str) -> None:
    """Write reproducible ZIP files and their checksums into a new directory."""
    lambda_zip = _zip(_lambda_entries(repo, expected_commit))
    frontend_zip = _zip(_frontend_entries(dist))
    frontend_digest = hashlib.sha256(frontend_zip).hexdigest()
    frontend.inspect_frontend_archive(
        frontend_zip, expected_archive_digest=f"sha256:{frontend_digest}", media_type="application/zip",
    )
    payloads = {name: lambda_zip for name in LAMBDA_ARCHIVES} | {FRONTEND_ARCHIVE: frontend_zip}

    output.mkdir(mode=0o700)
    try:
        for name, payload in payloads.items():
            (output / name).write_bytes(payload)
        checksums = "".join(
            f"{hashlib.sha256(body).hexdigest()}  {name}\n" for name, body in payloads.items()
        )
        (output / "SHA256SUMS").write_text(checksums, encoding="ascii")
    except OSError:
        shutil.rmtree(output)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--frontend-dist", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--expected-commit", required=True)
    args = parser.parse_args(argv)
    try:
        build_archives(args.repo, args.frontend_dist, args.output_dir, args.expected_commit)
    except (ArchiveBuildRejected, frontend.FrontendArchiveRejected) as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.CalledProcessError):
        print("REJECTED: ARCHIVE_BUILD_INPUT_OR_OUTPUT_INVALID", file=sys.stderr)
        return 1
    print("RELEASE_ARCHIVES_PREPARED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
