"""Prepare a release signing candidate from complete build and verifier inputs."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
import shutil
import sys

from tooling import release_policy_gate as gate
from tooling import release_vsa_kms as kms
from tooling import release_vsa_producer as producer
from tooling.authorize_deployment_backend import load_json_strict


DOCUMENTS = {
    "manifest": "release.v2.json",
    "policy": "release-trust-policy.v1.json",
    "verification": "release-verification-inputs.v1.json",
    "signer": "approved-signer.json",
    "authority": "release-vsa-kms-authority.v1.json",
}
CANDIDATE_HASHES = "release-candidate-hashes.json"


def _regular_file(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise ValueError("REGULAR_INPUT_FILE_REQUIRED")
    return path


def _read_sources(source: Path) -> tuple[dict[str, dict], dict[str, bytes]]:
    if source.is_symlink() or not source.is_dir():
        raise ValueError("INPUT_DIRECTORY_REQUIRED")
    documents = {
        name: load_json_strict(_regular_file(source / filename))
        for name, filename in DOCUMENTS.items()
    }
    evidence_root = source / "evidence"
    evidence_dir = evidence_root / "sha256"
    if evidence_root.is_symlink() or evidence_dir.is_symlink() or not evidence_dir.is_dir():
        raise ValueError("EVIDENCE_DIRECTORY_REQUIRED")
    digests = documents["verification"]["evidence_digests"]
    if not isinstance(digests, list) or len(digests) != 40 or not all(
        isinstance(digest, str) and kms.SHA256.fullmatch(digest) for digest in digests
    ):
        raise ValueError("EVIDENCE_DIGESTS_INVALID")
    filenames = {digest.removeprefix("sha256:") for digest in digests}
    if len(filenames) != 40 or {path.name for path in evidence_dir.iterdir()} != filenames:
        raise ValueError("EVIDENCE_FILE_SET_MISMATCH")
    evidence = {
        digest: _regular_file(evidence_dir / digest.removeprefix("sha256:")).read_bytes()
        for digest in digests
    }
    return documents, evidence


def _candidate_digests(
    documents: dict[str, dict], evidence: dict[str, bytes], source_commit: str, evaluated_at: datetime,
) -> dict:
    manifest = documents["manifest"]
    policy = documents["policy"]
    verification = documents["verification"]
    signer = documents["signer"]
    authority = documents["authority"]
    pins = producer.ReleaseVSAPins(
        manifest_digest=gate.canonical_digest(manifest, omit_fields={"release_manifest_digest"}),
        policy_digest=gate.canonical_digest(policy),
        verification_digest=gate.canonical_digest(verification),
        signer_digest=gate.canonical_digest(signer),
        source_commit=source_commit,
        verifier_digest=policy["verification_policy"]["verifier_digest"],
    )
    statement, metadata = producer._prepare(manifest, policy, verification, evidence, signer, pins)
    decision = gate.admit_release_signing_inputs(
        manifest, statement, metadata, policy,
        expected_policy_digest=pins.policy_digest, evaluated_at=evaluated_at,
    )
    if not decision.admitted:
        raise ValueError(f"SIGNING_CANDIDATE_REJECTED: {decision.code}")
    authority_digest = gate.canonical_digest(authority)
    kms._authority(authority, signer, authority_digest)
    return {
        "schema_version": "release-signing-candidate-hashes.v1",
        "approval": "PENDING_INDEPENDENT_APPROVAL",
        "candidate": {"release_pins": asdict(pins), "kms_authority_digest": authority_digest},
    }


def prepare_packet(
    source: Path, output: Path, source_commit: str, *, evaluated_at: datetime,
) -> None:
    """Write a new private dossier and sibling hash receipt after validation."""
    documents, evidence = _read_sources(source)
    receipt = _candidate_digests(documents, evidence, source_commit, evaluated_at)
    output.mkdir(mode=0o700)
    try:
        packet = output / "packet"
        packet.mkdir(mode=0o700)
        for name, filename in DOCUMENTS.items():
            (packet / filename).write_bytes(gate.canonical_bytes(documents[name]))
        evidence_dir = packet / "evidence" / "sha256"
        evidence_dir.mkdir(parents=True, mode=0o700)
        for digest, payload in evidence.items():
            (evidence_dir / digest.removeprefix("sha256:")).write_bytes(payload)
        (output / CANDIDATE_HASHES).write_bytes(gate.canonical_bytes(receipt))
    except OSError:
        shutil.rmtree(output)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    args = parser.parse_args(argv)
    try:
        prepare_packet(args.input_dir, args.output_dir, args.source_commit, evaluated_at=datetime.now(UTC))
    except (KeyError, OSError, TypeError, ValueError):
        print("REJECTED: RELEASE_SIGNING_CANDIDATE_INVALID", file=sys.stderr)
        return 1
    print("RELEASE_SIGNING_CANDIDATE_PREPARED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
