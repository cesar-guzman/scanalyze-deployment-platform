"""Test the build orchestration and the uploaded OCI bytes without Docker calls."""

import hashlib
from io import BytesIO
import json
from pathlib import Path
import subprocess
import tarfile

import pytest

from tooling import release_build as build
from tooling import release_policy_gate as gate


ROOT = Path(__file__).resolve().parents[2]
COMMIT = "a" * 40


def _oci_archive(path, *, corrupt=False, nested=False):
    with tarfile.open(path, "w") as archive:
        def add(name, raw):
            item = tarfile.TarInfo(name)
            item.size = len(raw)
            archive.addfile(item, BytesIO(raw))

        def blob(media_type, raw):
            digest = hashlib.sha256(raw).hexdigest()
            add(f"blobs/sha256/{digest}", b"bad!!" if corrupt and raw == b"layer" else raw)
            return {"digest": f"sha256:{digest}", "size": len(raw), "mediaType": media_type}

        labels = {"org.opencontainers.image.source": build.SOURCE_URL, "org.opencontainers.image.revision": COMMIT}
        config = blob("config", json.dumps({
            "os": "linux", "architecture": "amd64", "config": {"Labels": labels},
        }).encode())
        layer = blob("layer", b"layer")
        manifest = blob(build.MANIFEST_TYPE, json.dumps({
            "schemaVersion": 2, "config": config, "layers": [layer],
        }).encode())
        target = manifest
        if nested:
            attestation = {"platform": {"os": "unknown", "architecture": "unknown"}}
            target = blob(build.INDEX_TYPE, json.dumps({"schemaVersion": 2, "manifests": [manifest, attestation]}).encode())
        add("index.json", json.dumps({"schemaVersion": 2, "manifests": [target]}).encode())
        add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
    return manifest["digest"]


@pytest.fixture
def policy():
    return json.loads((ROOT / "fixtures/valid/release-trust-policy-v1-synthetic.json").read_bytes())


def test_reads_nested_manifest_and_checks_layers(tmp_path):
    archive = tmp_path / "image.tar"
    expected = _oci_archive(archive, nested=True)
    digest, raw = build._inspect_oci(archive, COMMIT)
    assert digest == expected == "sha256:" + hashlib.sha256(raw).hexdigest()
    _oci_archive(archive, corrupt=True)
    with pytest.raises(build.ReleaseBuildRejected, match="OCI_DIGEST_MISMATCH"):
        build._inspect_oci(archive, COMMIT)


def test_wrong_policy_pin_stops_before_running_commands(tmp_path, policy, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("external command attempted")

    monkeypatch.setattr(build, "_capture", unexpected)
    with pytest.raises(build.ReleaseBuildRejected, match="POLICY_PIN_MISMATCH"):
        build.build_release(tmp_path, policy, "sha256:" + "f" * 64, COMMIT, tmp_path / "out")


@pytest.mark.parametrize("fail_save", [False, True], ids=["ten-artifacts", "rollback"])
def test_build_preserves_hermetic_paths_and_outputs(tmp_path, policy, monkeypatch, fail_save):
    repo = tmp_path / "repo"
    repo.mkdir()
    output = tmp_path / "output"
    calls = []

    def run(cwd, *argv, **kwargs):
        calls.append(argv)
        if argv[1:3] == ("image", "save"):
            if fail_save:
                raise subprocess.CalledProcessError(1, argv)
            _oci_archive(Path(argv[-2]))
        elif "tooling.release_build_archives" in argv:
            zip_dir = Path(argv[-1])
            zip_dir.mkdir()
            for name in gate.RUNTIME_ARTIFACT_IDS:
                (zip_dir / f"{name}.zip").write_bytes(name.encode())

    monkeypatch.setattr(build, "_capture", lambda cwd, *args: COMMIT if "rev-parse" in args else "")
    monkeypatch.setattr(build, "_check_tools", lambda repo: None)
    monkeypatch.setattr(build, "_run", run)
    args = (repo, policy, gate.canonical_digest(policy), COMMIT, output)
    if fail_save:
        with pytest.raises(subprocess.CalledProcessError):
            build.build_release(*args)
        assert not output.exists()
        return

    build.build_release(*args)
    inventory = json.loads((output / "build-artifacts.json").read_bytes())
    assert set(inventory["artifacts"]) == gate.REQUIRED_ARTIFACT_IDS
    assert len((output / "SHA256SUMS").read_text().splitlines()) == 10
    assert any("--hermetic" in call and "ocr-worker" in call for call in calls)
    assert any("--network=none" in call and "backend/workers/scanalyze-classifier-worker" in call for call in calls)
    assert sum(call[1:3] == ("image", "save") for call in calls) == 7
