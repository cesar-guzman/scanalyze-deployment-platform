"""The packet assembler validates synthetic input bytes and never issues approval."""

from dataclasses import asdict
import json

import pytest

from tests.test_deployment.test_release_vsa_kms import KEY_ARN, ROLE_ARN, ROLE_ID
from tests.test_deployment.test_release_vsa_producer import NOW, bundle, reanchor
from tooling import release_policy_gate as gate
from tooling import release_signing_packet as packet


def _write_inputs(path, documents, evidence):
    for name, filename in packet.DOCUMENTS.items():
        (path / filename).write_text(json.dumps(documents[name]), encoding="utf-8")
    evidence_dir = path / "evidence" / "sha256"
    evidence_dir.mkdir(parents=True)
    for digest, payload in evidence.items():
        (evidence_dir / digest.removeprefix("sha256:")).write_bytes(payload)
    return evidence_dir


@pytest.fixture
def inputs(tmp_path, bundle):
    signer = bundle["signer"]
    authority = {
        "schema_version": "release-vsa-kms-authority.v1",
        "account_id": "042360977644",
        "region": "us-east-1",
        "key_arn": KEY_ARN,
        "caller_role_arn": ROLE_ARN,
        "caller_role_id": ROLE_ID,
        "signer_digest": gate.canonical_digest(signer),
        "public_jwk_digest": gate.canonical_digest(signer["public_key_jwk"]),
    }
    documents = {**bundle, "authority": authority}
    source = tmp_path / "source"
    source.mkdir()
    evidence_dir = _write_inputs(source, documents, bundle["evidence_payloads"])
    return source, evidence_dir, documents


def test_prepares_validated_packet_and_separate_candidate_hashes(tmp_path, inputs):
    source, evidence_dir, documents = inputs
    output = tmp_path / "output"
    packet.prepare_packet(source, output, documents["pins"].source_commit, evaluated_at=NOW)

    receipt = json.loads((output / packet.CANDIDATE_HASHES).read_bytes())
    assert receipt == {
        "schema_version": "release-signing-candidate-hashes.v1",
        "approval": "PENDING_INDEPENDENT_APPROVAL",
        "candidate": {
            "release_pins": asdict(documents["pins"]),
            "kms_authority_digest": gate.canonical_digest(documents["authority"]),
        },
    }
    dossier = output / "packet"
    assert set(p.name for p in dossier.iterdir()) == {*packet.DOCUMENTS.values(), "evidence"}
    assert all(
        (dossier / filename).read_bytes() == gate.canonical_bytes(documents[name])
        for name, filename in packet.DOCUMENTS.items()
    )
    candidate_evidence = dossier / "evidence" / "sha256"
    assert {p.name: p.read_bytes() for p in candidate_evidence.iterdir()} == {
        p.name: p.read_bytes() for p in evidence_dir.iterdir()
    }
    assert len(list(candidate_evidence.iterdir())) == 40
    assert documents["signing_client"].requests == []


@pytest.mark.parametrize("change", ["missing", "extra", "corrupt", "symlink", "wrong-commit", "invalid-verdict", "high"])
def test_rejects_invalid_inputs_before_creating_outputs(tmp_path, inputs, change):
    source, evidence_dir, documents = inputs
    evidence = next(evidence_dir.iterdir())
    commit = documents["pins"].source_commit
    if change == "missing":
        evidence.unlink()
    elif change == "extra":
        (evidence_dir / ("f" * 64)).write_bytes(b"unexpected")
    elif change == "corrupt":
        evidence.write_bytes(b"changed")
    elif change == "symlink":
        target = evidence.rename(tmp_path / "existing-bytes")
        evidence.symlink_to(target)
    elif change == "wrong-commit":
        commit = "f" * 40
    elif change == "invalid-verdict":
        documents["verification"]["verification_result"] = "FAILED"
    elif change == "high":
        documents["manifest"]["artifacts"]["scanalyze-ingest-api"]["scan"].update(
            high_findings=1, findings=[{"id": "CVE-SYNTHETIC-HIGH", "severity": "high", "status": "active"}],
        )
        reanchor(documents)

    for name in ("manifest", "verification"):
        (source / packet.DOCUMENTS[name]).write_bytes(gate.canonical_bytes(documents[name]))
    output = tmp_path / "output"
    with pytest.raises(ValueError):
        packet.prepare_packet(source, output, commit, evaluated_at=NOW)
    assert not output.exists()
    assert documents["signing_client"].requests == []


def test_does_not_overwrite_an_existing_output(tmp_path, inputs):
    source, _, documents = inputs
    output = tmp_path / "existing-output"
    output.mkdir()
    existing = output / "preserve"
    existing.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        packet.prepare_packet(source, output, documents["pins"].source_commit, evaluated_at=NOW)
    assert existing.read_bytes() == b"existing"
