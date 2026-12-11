"""The release ZIP format is stable and rejects incomplete or unsafe inputs."""

import hashlib
import os
from pathlib import Path
import subprocess
from zipfile import ZIP_STORED, ZipFile

import pytest

from tooling import frontend_release_archive as frontend
from tooling import release_build_archives as builder


REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def commit():
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()


def _dist(path, names):
    path.mkdir()
    for name in names:
        file = path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(name, encoding="utf-8")
    return path


def test_identical_archives_despite_frontend_order_modes_and_timestamps(tmp_path, commit):
    names = ["index.html", "assets/app.js", "assets/app.css"]
    first = _dist(tmp_path / "first-dist", names)
    second = _dist(tmp_path / "second-dist", reversed(names))
    for name in names:
        path = second / name
        path.chmod(0o755)
        os.utime(path, (100, 200))

    left, right = tmp_path / "first-output", tmp_path / "second-output"
    builder.build_archives(REPO, first, left, commit)
    builder.build_archives(REPO, second, right, commit)
    archive_names = [*builder.LAMBDA_ARCHIVES, builder.FRONTEND_ARCHIVE]
    assert sorted(item.name for item in left.iterdir()) == sorted([*archive_names, "SHA256SUMS"])
    for name in [*archive_names, "SHA256SUMS"]:
        assert (left / name).read_bytes() == (right / name).read_bytes()
    with ZipFile(left / builder.FRONTEND_ARCHIVE) as archive:
        assert archive.namelist() == sorted(names)
        assert all(item.date_time == builder.ZIP_TIMESTAMP for item in archive.infolist())
        assert all(item.compress_type == ZIP_STORED for item in archive.infolist())
    assert (left / "SHA256SUMS").read_text().splitlines() == [
        f"{hashlib.sha256((left / name).read_bytes()).hexdigest()}  {name}" for name in archive_names
    ]


def test_both_lambda_archives_preserve_the_committed_shared_runtime(tmp_path, commit):
    dist = _dist(tmp_path / "dist", ["index.html"])
    output = tmp_path / "output"
    builder.build_archives(REPO, dist, output, commit)
    pre_token, control_processor = (output / name for name in builder.LAMBDA_ARCHIVES)
    assert pre_token.read_bytes() == control_processor.read_bytes()
    entrypoints = "identity_control_plane/entrypoints.py"
    expected = subprocess.check_output(
        ["git", "show", f"{commit}:{builder.LAMBDA_SOURCE.as_posix()}/{entrypoints}"], cwd=REPO,
    )
    with ZipFile(pre_token) as archive:
        assert archive.testzip() is None
        assert archive.read(entrypoints) == expected
        assert all(name.startswith("identity_control_plane/") for name in archive.namelist())


@pytest.mark.parametrize("mode", ["commit", "index", "link", "root-link", "hidden", "fifo", "size"])
def test_rejects_invalid_inputs_before_creating_output(tmp_path, commit, mode):
    dist = _dist(tmp_path / "dist", ["index.html"])
    if mode == "commit":
        commit = "0" * 40
    elif mode == "index":
        (dist / "index.html").unlink()
    elif mode == "link":
        (dist / "app.js").symlink_to(dist / "index.html")
    elif mode == "root-link":
        target = dist.rename(tmp_path / "actual-dist")
        dist.symlink_to(target, target_is_directory=True)
    elif mode == "hidden":
        (dist / ".hidden").mkdir()
    elif mode == "fifo":
        os.mkfifo(dist / "app.js")
    elif mode == "size":
        with (dist / "app.js").open("wb") as stream:
            stream.truncate(builder.LIMITS.max_file_bytes + 1)

    output = tmp_path / "output"
    with pytest.raises((builder.ArchiveBuildRejected, frontend.FrontendArchiveRejected)):
        builder.build_archives(REPO, dist, output, commit)
    assert not output.exists()


def test_cli_refuses_existing_output_without_modifying_it(tmp_path, commit, capsys):
    dist = _dist(tmp_path / "dist", ["index.html"])
    output = tmp_path / "output"
    args = [
        "--repo", str(REPO), "--frontend-dist", str(dist),
        "--expected-commit", commit, "--output-dir", str(output),
    ]
    assert builder.main(args) == 0
    assert capsys.readouterr().out == "RELEASE_ARCHIVES_PREPARED\n"
    before = {path.name: path.read_bytes() for path in output.iterdir()}
    assert builder.main(args) == 1
    assert capsys.readouterr().err == "REJECTED: ARCHIVE_BUILD_INPUT_OR_OUTPUT_INVALID\n"
    assert {path.name: path.read_bytes() for path in output.iterdir()} == before


def test_rejects_unreadable_frontend_directory(tmp_path, commit, monkeypatch):
    dist = _dist(tmp_path / "dist", ["index.html", "assets/app.js"])
    list_directory = Path.iterdir

    def reject_assets(path):
        if path == dist / "assets":
            raise PermissionError
        return list_directory(path)

    monkeypatch.setattr(Path, "iterdir", reject_assets)
    output = tmp_path / "output"
    with pytest.raises(PermissionError):
        builder.build_archives(REPO, dist, output, commit)
    assert not output.exists()
