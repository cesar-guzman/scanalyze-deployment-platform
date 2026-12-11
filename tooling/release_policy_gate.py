#!/usr/bin/env python3
"""Fail-closed verification for Scanalyze build-once release manifests.

The verifier is deliberately cloud-independent. A live promotion engine may only
consume the deployment projection returned after schema, digest, evidence,
policy, signer identity, and ECDSA signature verification all pass.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterable, Mapping


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"

REQUIRED_ARTIFACT_IDS = frozenset(
    {
        "scanalyze-ingest-api",
        "scanalyze-ocr-worker",
        "scanalyze-postprocess-worker",
        "scanalyze-classifier-worker",
        "scanalyze-bank-worker",
        "scanalyze-personal-worker",
        "scanalyze-gov-worker",
        "identity-pre-token-lambda",
        "identity-control-processor-lambda",
        "scanalyze-frontend-ui",
    }
)
SERVICE_ARTIFACT_IDS = frozenset(
    artifact_id
    for artifact_id in REQUIRED_ARTIFACT_IDS
    if artifact_id.startswith("scanalyze-")
    and artifact_id != "scanalyze-frontend-ui"
)
RUNTIME_ARTIFACT_IDS = REQUIRED_ARTIFACT_IDS - SERVICE_ARTIFACT_IDS
SLSA_LEVELS = {
    "SLSA_BUILD_LEVEL_1": 1,
    "SLSA_BUILD_LEVEL_2": 2,
    "SLSA_BUILD_LEVEL_3": 3,
}


@dataclass(frozen=True)
class PolicyCheck:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    code: str
    reason: str
    manifest_digest: str | None
    checks: tuple[PolicyCheck, ...]


@dataclass(frozen=True)
class SigningAdmission:
    """Unsigned input validation only; deliberately has no promotion `allowed`."""

    admitted: bool
    code: str
    reason: str
    manifest_digest: str | None
    checks: tuple[PolicyCheck, ...]


def _signing_failed(code, reason, checks, manifest_digest=None) -> SigningAdmission:
    return SigningAdmission(False, code, reason, manifest_digest, tuple(checks))


def _failed(
    code: str,
    reason: str,
    checks: Iterable[PolicyCheck],
    manifest_digest: str | None = None,
) -> PolicyDecision:
    return PolicyDecision(False, code, reason, manifest_digest, tuple(checks))


def _passed(name: str, detail: str) -> PolicyCheck:
    return PolicyCheck(name=name, status="PASSED", detail=detail)


def _assert_canonical_value(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        raise ValueError(f"floating-point values are forbidden at {path}")
    if isinstance(value, list):
        for index, item in enumerate(value):
            _assert_canonical_value(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"non-string object key at {path}")
            _assert_canonical_value(item, f"{path}.{key}")
        return
    raise ValueError(f"unsupported canonical JSON value at {path}")


def canonical_bytes(document: Mapping[str, Any]) -> bytes:
    """Return the deterministic Scanalyze JSON profile used for release signing."""

    _assert_canonical_value(document)
    return json.dumps(
        document,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def canonical_digest(
    document: Mapping[str, Any], *, omit_fields: set[str] | None = None
) -> str:
    candidate = copy.deepcopy(dict(document))
    for field in omit_fields or set():
        candidate.pop(field, None)
    return "sha256:" + hashlib.sha256(canonical_bytes(candidate)).hexdigest()


def _schema_errors(document: Mapping[str, Any], schema_name: str) -> list[str]:
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError as exc:  # pragma: no cover - exercised by CLI environments
        return [f"required verifier dependency unavailable: {exc.name}"]

    schema = json.loads((SCHEMAS / schema_name).read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(document), key=lambda item: list(item.path))
    return [
        f"{'.'.join(str(part) for part in error.path) or '$'}: {error.message}"
        for error in errors
    ]


def _signing_input_schema_errors(document: Mapping[str, Any], field: str) -> list[str]:
    """Fixed sub-schemas from the release attestation contract; no fake signature."""
    from jsonschema import Draft202012Validator, FormatChecker

    envelope = json.loads((SCHEMAS / "release-attestation.v2.schema.json").read_text(encoding="utf-8"))
    schema = copy.deepcopy(envelope["properties"][field])
    schema["$defs"] = envelope["$defs"]
    if field == "signature":
        schema["required"].remove("value")
        del schema["properties"]["value"]
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    return [error.message for error in validator.iter_errors(document)]


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include an offset")
    return parsed.astimezone(UTC)


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _verify_ecdsa_signature(
    statement: Mapping[str, Any], signature: Mapping[str, Any], signer: Mapping[str, Any]
) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError as exc:  # pragma: no cover - exercised by CLI environments
        raise RuntimeError(f"required verifier dependency unavailable: {exc.name}") from exc

    try:
        jwk = signer["public_key_jwk"]
        x = int.from_bytes(_b64url_decode(jwk["x"]), "big")
        y = int.from_bytes(_b64url_decode(jwk["y"]), "big")
        public_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        public_key.verify(
            base64.b64decode(signature["value"], validate=True),
            canonical_bytes(statement),
            ec.ECDSA(hashes.SHA256()),
        )
    except (InvalidSignature, TypeError, ValueError):
        return False
    return True


def _matching_signer(
    signature: Mapping[str, Any], policy: Mapping[str, Any]
) -> Mapping[str, Any] | None:
    for signer in policy["allowed_signers"]:
        if all(
            signature[field] == signer[field]
            for field in ("key_id", "issuer", "identity")
        ):
            return signer
    return None


def _digest_from_uri(uri: str) -> str | None:
    marker = "@sha256:"
    if marker not in uri:
        return None
    suffix = uri.rsplit(marker, 1)[1]
    return f"sha256:{suffix}" if len(suffix) == 64 else None


_ACCEPTED_CONTENT_URI_SCHEMES = frozenset({"s3", "https"})
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")


def _digest_from_content_uri(uri: str) -> str | None:
    """Extract the canonical content digest from a content-addressed archive URI.

    A valid content-addressed URI has exactly one path segment pair:
        /sha256/<64-lowercase-hex-digest>/
    followed by at least one artifact-path segment.

    Returns:
        The digest as 'sha256:<hex>' if exactly one unambiguous canonical
        digest marker is found.  None otherwise.

    Properties:
        - Pure function: no network, filesystem, or environment access.
        - Deterministic: same input always produces the same output.
        - Fail-closed: returns None for any ambiguous or malformed input.
        - Does not log the full URI to avoid leaking sensitive paths.
    """
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(uri)
    except Exception:
        return None

    if parsed.scheme not in _ACCEPTED_CONTENT_URI_SCHEMES:
        return None

    if not parsed.hostname:
        return None

    if parsed.query or parsed.fragment:
        return None

    raw_path = parsed.path
    if not raw_path or raw_path[0] != "/":
        return None

    # Split path into raw segments. Reject if any segment is empty (i.e.
    # the URI contained redundant slashes such as //).
    raw_segments = raw_path[1:].split("/")
    if "" in raw_segments:
        return None

    # Reject dot segments (. and ..) anywhere in the path.  A downstream
    # HTTP client, CDN, proxy, or origin that normalises dot segments could
    # resolve outside the content-addressed digest directory.
    if any(seg in (".", "..") for seg in raw_segments):
        return None

    # Locate every 'sha256' marker among the segments.
    marker_indices = [i for i, s in enumerate(raw_segments) if s == "sha256"]
    if len(marker_indices) != 1:
        return None

    idx = marker_indices[0]

    # The digest must be the very next segment.
    if idx + 1 >= len(raw_segments):
        return None
    candidate = raw_segments[idx + 1]

    if not _HEX64_RE.match(candidate):
        return None

    # At least one artifact-path segment must follow the digest.
    if idx + 2 >= len(raw_segments):
        return None

    return f"sha256:{candidate}"


def admit_release_signing_inputs(
    manifest: Mapping[str, Any],
    statement: Mapping[str, Any],
    signer_metadata: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    expected_policy_digest: str,
    evaluated_at: datetime | None = None,
) -> SigningAdmission:
    """Admit unsigned inputs; this result never authorizes release promotion."""

    checks: list[PolicyCheck] = []
    now = (evaluated_at or datetime.now(UTC)).astimezone(UTC)

    if manifest.get("schema_version") != "release.v2":
        return _signing_failed(
            "LEGACY_MANIFEST_DENIED",
            "Only release.v2 is eligible; older or unversioned records require reviewed migration.",
            checks,
        )

    for document, schema_name, code in (
        (manifest, "release.v2.schema.json", "RELEASE_SCHEMA_INVALID"),
        (policy, "release-trust-policy.v1.schema.json", "POLICY_SCHEMA_INVALID"),
    ):
        errors = _schema_errors(document, schema_name)
        if errors:
            return _signing_failed(code, "; ".join(errors[:5]), checks)
    for value, field in ((statement, "statement"), (signer_metadata, "signature")):
        errors = _signing_input_schema_errors(value, field)
        if errors:
            return _signing_failed("ATTESTATION_SCHEMA_INVALID", "; ".join(errors[:5]), checks)
    checks.append(_passed("schemas", "manifest, statement, signer metadata, and trust policy are structurally valid"))

    expected_manifest_digest = canonical_digest(
        manifest, omit_fields={"release_manifest_digest"}
    )
    claimed_manifest_digest = manifest["release_manifest_digest"]
    if claimed_manifest_digest != expected_manifest_digest:
        return _signing_failed(
            "MANIFEST_DIGEST_MISMATCH",
            "The canonical manifest digest does not match the claimed digest.",
            checks,
            claimed_manifest_digest,
        )
    checks.append(_passed("manifest_digest", "canonical manifest digest matches"))

    manifest_created_at = _parse_time(manifest["created_at"])
    if manifest_created_at > now:
        return _signing_failed(
            "MANIFEST_TIME_INVALID",
            "Release manifest creation time is in the future.",
            checks,
            claimed_manifest_digest,
        )

    computed_policy_digest = canonical_digest(policy)
    if expected_policy_digest != computed_policy_digest:
        return _signing_failed(
            "TRUST_POLICY_NOT_APPROVED",
            "The supplied trust policy does not match the externally approved digest.",
            checks,
            claimed_manifest_digest,
        )
    if manifest["policy_digest"] != computed_policy_digest:
        return _signing_failed(
            "POLICY_DIGEST_MISMATCH",
            "Manifest is not bound to the supplied trust policy.",
            checks,
            claimed_manifest_digest,
        )
    checks.append(_passed("policy_digest", "manifest is bound to the canonical trust policy"))

    source = manifest["source"]
    if (
        source["repository"] not in policy["allowed_source_repositories"]
        or source["ref"] not in policy["allowed_source_refs"]
    ):
        return _signing_failed(
            "SOURCE_NOT_TRUSTED",
            "Source repository or ref is not trusted by release policy.",
            checks,
            claimed_manifest_digest,
        )

    builder = manifest["builder"]
    expected_workflow_ref = (
        builder["id"].removeprefix("https://github.com/") + "@" + source["commit"]
    )
    if (
        builder["id"] not in policy["allowed_builder_ids"]
        or builder["build_type"] not in policy["allowed_build_types"]
        or builder["runner_image"] not in policy["allowed_runner_images"]
        or builder["workflow_ref"] != expected_workflow_ref
    ):
        return _signing_failed(
            "BUILDER_NOT_TRUSTED",
            "Builder identity, build type, or immutable workflow revision is not trusted.",
            checks,
            claimed_manifest_digest,
        )
    if builder["toolchain"] != policy["required_toolchain"]:
        return _signing_failed(
            "TOOLCHAIN_MISMATCH",
            "Release toolchain is missing, mutable, or differs from the approved lock.",
            checks,
            claimed_manifest_digest,
        )
    checks.append(_passed("builder", "source, builder, workflow, runner, and toolchain are pinned"))

    artifact_ids = set(manifest["artifacts"])
    required_ids = set(policy["required_artifacts"])
    if artifact_ids != REQUIRED_ARTIFACT_IDS or required_ids != REQUIRED_ARTIFACT_IDS:
        return _signing_failed(
            "ARTIFACT_INVENTORY_MISMATCH",
            "Manifest and policy must contain the exact reviewed runtime artifact inventory.",
            checks,
            claimed_manifest_digest,
        )

    evidence_digests: set[str] = set()
    latest_scan_time: datetime | None = None
    artifact_subjects: dict[str, str] = {}
    all_findings: dict[tuple[str, str], Mapping[str, Any]] = {}
    for artifact_id, artifact in manifest["artifacts"].items():
        digest = artifact["digest"]
        artifact_subjects[artifact_id] = digest
        if artifact["kind"] == "container":
            if _digest_from_uri(artifact["uri"]) != digest:
                return _signing_failed(
                    "ARTIFACT_DIGEST_MISMATCH",
                    f"{artifact_id} URI is not bound to its exact digest.",
                    checks,
                    claimed_manifest_digest,
                )
            if _digest_from_uri(artifact["base_image_uri"]) != artifact["base_image_digest"]:
                return _signing_failed(
                    "BASE_IMAGE_DIGEST_MISMATCH",
                    f"{artifact_id} base image is not digest-bound.",
                    checks,
                    claimed_manifest_digest,
                )
            if artifact["base_image_uri"] != policy["required_base_images"][artifact_id]:
                return _signing_failed(
                    "BASE_IMAGE_NOT_APPROVED",
                    f"{artifact_id} base image differs from the approved trust policy.",
                    checks,
                    claimed_manifest_digest,
                )
        else:
            uri_digest = _digest_from_content_uri(artifact["uri"])
            if uri_digest is None:
                return _signing_failed(
                    "ARTIFACT_DIGEST_MISMATCH",
                    f"{artifact_id} archive URI is not a valid content-addressed form.",
                    checks,
                    claimed_manifest_digest,
                )
            if uri_digest != digest:
                return _signing_failed(
                    "ARTIFACT_DIGEST_MISMATCH",
                    f"{artifact_id} archive URI digest does not match declared artifact digest.",
                    checks,
                    claimed_manifest_digest,
                )

        evidence = (
            ("sbom", artifact["sbom"], "digest", "syft"),
            ("scan", artifact["scan"], "report_digest", "trivy"),
            ("provenance", artifact["provenance"], "digest", None),
            ("signature", artifact["signature"], "bundle_digest", None),
        )
        for evidence_name, record, digest_field, tool_name in evidence:
            if record["subject_digest"] != digest:
                return _signing_failed(
                    "EVIDENCE_SUBJECT_MISMATCH",
                    f"{artifact_id} {evidence_name} is bound to a different subject.",
                    checks,
                    claimed_manifest_digest,
                )
            evidence_digest = record[digest_field]
            if evidence_digest in evidence_digests:
                return _signing_failed(
                    "EVIDENCE_REUSE_DENIED",
                    "Evidence digests must be unique to prevent cross-artifact substitution.",
                    checks,
                    claimed_manifest_digest,
                )
            evidence_digests.add(evidence_digest)
            if tool_name:
                tool_field = "generator" if evidence_name == "sbom" else "scanner"
                if record[tool_field] != builder["toolchain"][tool_name]:
                    return _signing_failed(
                        "EVIDENCE_TOOLCHAIN_MISMATCH",
                        f"{artifact_id} {evidence_name} was produced by an unapproved tool.",
                        checks,
                        claimed_manifest_digest,
                    )

        provenance = artifact["provenance"]
        if any(
            (
                provenance["builder_id"] != builder["id"],
                provenance["build_type"] != builder["build_type"],
                provenance["source_repository"] != source["repository"],
                provenance["source_commit"] != source["commit"],
            )
        ):
            return _signing_failed(
                "PROVENANCE_EXPECTATION_MISMATCH",
                f"{artifact_id} provenance does not match trusted build expectations.",
                checks,
                claimed_manifest_digest,
            )

        artifact_signature = artifact["signature"]
        trusted_artifact_signer = _matching_signer(artifact_signature, policy)
        expected_signer_identity = f"{builder['id']}@{source['ref']}"
        if (
            trusted_artifact_signer is None
            or artifact_signature["identity"] != expected_signer_identity
        ):
            return _signing_failed(
                "ARTIFACT_SIGNER_UNTRUSTED",
                f"{artifact_id} signature identity is not trusted by release policy.",
                checks,
                claimed_manifest_digest,
            )

        scan = artifact["scan"]
        findings = scan["findings"]
        critical_count = sum(item["severity"] == "critical" for item in findings)
        high_count = sum(item["severity"] == "high" for item in findings)
        if critical_count != scan["critical_findings"] or high_count != scan["high_findings"]:
            return _signing_failed(
                "SCAN_COUNT_MISMATCH",
                f"{artifact_id} scan counts do not match its finding inventory.",
                checks,
                claimed_manifest_digest,
            )
        if critical_count > policy["vulnerability_policy"]["max_critical"]:
            return _signing_failed(
                "CRITICAL_FINDING",
                f"{artifact_id} contains a critical finding; critical findings are never waivable.",
                checks,
                claimed_manifest_digest,
            )
        scan_completed_at = _parse_time(scan["completed_at"])
        if scan_completed_at > manifest_created_at or scan_completed_at > now:
            return _signing_failed(
                "SCAN_TIME_INVALID",
                f"{artifact_id} scan completion is after the manifest or current time.",
                checks,
                claimed_manifest_digest,
            )
        latest_scan_time = max(latest_scan_time or scan_completed_at, scan_completed_at)
        for finding in findings:
            key = (artifact_id, finding["id"])
            if key in all_findings:
                return _signing_failed(
                    "DUPLICATE_FINDING",
                    "Finding identifiers must be unique within an artifact.",
                    checks,
                    claimed_manifest_digest,
                )
            all_findings[key] = finding

    checks.append(_passed("artifact_evidence", "every artifact has digest-bound evidence and provenance"))

    waiver_index: dict[tuple[str, str], Mapping[str, Any]] = {}
    waiver_ids: set[str] = set()
    waiver_policy = policy["waiver_policy"]
    for waiver in manifest["waivers"]:
        if waiver["waiver_id"] in waiver_ids:
            return _signing_failed(
                "DUPLICATE_WAIVER",
                "Waiver identifiers must be unique within a release.",
                checks,
                claimed_manifest_digest,
            )
        waiver_ids.add(waiver["waiver_id"])
        key = (waiver["artifact_id"], waiver["finding_id"])
        finding = all_findings.get(key)
        if finding is None or finding["severity"] != waiver["severity"]:
            return _signing_failed(
                "WAIVER_SCOPE_INVALID",
                "A waiver references a missing or mismatched artifact finding.",
                checks,
                claimed_manifest_digest,
            )
        if waiver["severity"] not in waiver_policy["allowed_severities"]:
            return _signing_failed(
                "WAIVER_SEVERITY_DENIED",
                "The finding severity is not eligible for waiver.",
                checks,
                claimed_manifest_digest,
            )
        if waiver["approved_by_role"] not in waiver_policy["approver_roles"]:
            return _signing_failed(
                "WAIVER_APPROVER_INVALID",
                "The waiver approver role is not authorized.",
                checks,
                claimed_manifest_digest,
            )
        approved_at = _parse_time(waiver["approved_at"])
        expires_at = _parse_time(waiver["expires_at"])
        if approved_at > now:
            return _signing_failed(
                "WAIVER_TIME_INVALID",
                "A release waiver cannot be approved in the future.",
                checks,
                claimed_manifest_digest,
            )
        if expires_at <= now:
            return _signing_failed(
                "WAIVER_EXPIRED",
                "A release waiver is expired.",
                checks,
                claimed_manifest_digest,
            )
        if expires_at <= approved_at or expires_at - approved_at > timedelta(
            days=waiver_policy["max_validity_days"]
        ):
            return _signing_failed(
                "WAIVER_WINDOW_INVALID",
                "A waiver has an invalid or overlong approval window.",
                checks,
                claimed_manifest_digest,
            )
        if key in waiver_index:
            return _signing_failed(
                "DUPLICATE_WAIVER",
                "Only one active waiver may apply to an artifact finding.",
                checks,
                claimed_manifest_digest,
            )
        waiver_index[key] = waiver

    for key, finding in all_findings.items():
        if finding["severity"] == "high":
            if finding["status"] != "waived" or key not in waiver_index:
                return _signing_failed(
                    "UNWAIVED_HIGH_FINDING",
                    "All high findings require a current, scoped, approved waiver.",
                    checks,
                    claimed_manifest_digest,
                )
    checks.append(_passed("vulnerabilities", "no critical or unwaived high findings remain"))

    predicate = statement["predicate"]
    subject_digest = "sha256:" + statement["subject"][0]["digest"]["sha256"]
    if subject_digest != claimed_manifest_digest:
        return _signing_failed(
            "ATTESTATION_SUBJECT_MISMATCH",
            "Release attestation is bound to a different manifest.",
            checks,
            claimed_manifest_digest,
        )
    if predicate["policy"]["digest"] != computed_policy_digest:
        return _signing_failed(
            "ATTESTATION_POLICY_MISMATCH",
            "Release attestation was evaluated against a different policy.",
            checks,
            claimed_manifest_digest,
        )
    verifier = policy["verification_policy"]
    if predicate["verifier"] != {
        "id": verifier["verifier_id"],
        "version": verifier["verifier_version"],
        "digest": verifier["verifier_digest"],
    }:
        return _signing_failed(
            "VERIFIER_MISMATCH",
            "Attestation verifier is not the exact policy-approved verifier.",
            checks,
            claimed_manifest_digest,
        )
    verified_level = max(SLSA_LEVELS[level] for level in predicate["verifiedLevels"])
    if verified_level < SLSA_LEVELS[verifier["minimum_slsa_build_level"]]:
        return _signing_failed(
            "SLSA_LEVEL_INSUFFICIENT",
            "Attestation does not meet the minimum approved SLSA build level.",
            checks,
            claimed_manifest_digest,
        )
    if predicate["artifactSubjects"] != artifact_subjects:
        return _signing_failed(
            "ATTESTATION_ARTIFACT_MISMATCH",
            "Attestation artifact subjects differ from the manifest.",
            checks,
            claimed_manifest_digest,
        )
    if set(predicate["inputAttestations"]) != evidence_digests:
        return _signing_failed(
            "ATTESTATION_EVIDENCE_MISMATCH",
            "Attestation does not cover the exact release evidence set.",
            checks,
            claimed_manifest_digest,
        )
    verified_at = _parse_time(predicate["timeVerified"])
    if (
        verified_at > now
        or verified_at < manifest_created_at
        or (latest_scan_time is not None and verified_at < latest_scan_time)
    ):
        return _signing_failed(
            "ATTESTATION_TIME_INVALID",
            "Attestation time is outside the valid evidence and manifest chronology.",
            checks,
            claimed_manifest_digest,
        )

    signature = signer_metadata
    signer = _matching_signer(signature, policy)
    if signer is None or signature["identity"] != expected_signer_identity:
        return _signing_failed(
            "UNTRUSTED_SIGNER",
            "Signature issuer, identity, and key ID are not an exact trusted tuple.",
            checks,
            claimed_manifest_digest,
        )

    if manifest["promotion"] != {"mode": "copy-by-digest", "rebuild": False}:
        return _signing_failed(
            "PROMOTION_MODE_INVALID",
            "Release promotion must copy the approved digest set without rebuilding.",
            checks,
            claimed_manifest_digest,
        )
    checks.append(_passed("promotion", "promotion and rollback preserve the signed digest set without rebuild"))

    return SigningAdmission(
        True,
        "SIGNING_INPUTS_ADMITTED",
        "Unsigned signing inputs are admitted; no release eligibility is established.",
        claimed_manifest_digest,
        tuple(checks),
    )


def evaluate_release(
    manifest: Mapping[str, Any],
    attestation: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    expected_policy_digest: str,
    evaluated_at: datetime | None = None,
) -> PolicyDecision:
    """Full release verification always requires the actual ECDSA signature."""
    if not isinstance(manifest, Mapping) or manifest.get("schema_version") != "release.v2":
        return _failed("LEGACY_MANIFEST_DENIED", "Only release.v2 is eligible; older or unversioned records require reviewed migration.", ())
    # Preserve the full, closed attestation schema and public failure precedence.
    for document, schema_name, code in (
        (manifest, "release.v2.schema.json", "RELEASE_SCHEMA_INVALID"),
        (attestation, "release-attestation.v2.schema.json", "ATTESTATION_SCHEMA_INVALID"),
        (policy, "release-trust-policy.v1.schema.json", "POLICY_SCHEMA_INVALID"),
    ):
        errors = _schema_errors(document, schema_name)
        if errors:
            return _failed(code, "; ".join(errors[:5]), ())
    metadata = {key: value for key, value in attestation["signature"].items() if key != "value"}
    admission = admit_release_signing_inputs(
        manifest, attestation["statement"], metadata, policy,
        expected_policy_digest=expected_policy_digest, evaluated_at=evaluated_at,
    )
    if not admission.admitted:
        return _failed(admission.code, admission.reason, admission.checks, admission.manifest_digest)
    signature = attestation["signature"]
    signer = _matching_signer(signature, policy)
    try:
        signature_valid = _verify_ecdsa_signature(attestation["statement"], signature, signer)
    except RuntimeError as exc:
        return _failed("VERIFIER_TOOL_UNAVAILABLE", str(exc), admission.checks, admission.manifest_digest)
    if not signature_valid:
        return _failed("SIGNATURE_INVALID", "ECDSA signature verification failed.", admission.checks, admission.manifest_digest)
    checks = (*admission.checks, _passed("attestation", "VSA subject, evidence, policy, identity, and signature verified"))
    return PolicyDecision(True, "RELEASE_POLICY_PASSED", "The signed build-once release is eligible for reviewed promotion.", admission.manifest_digest, checks)


def build_deployment_projection(
    manifest: Mapping[str, Any],
    attestation: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    target: str,
    expected_policy_digest: str,
    evaluated_at: datetime | None = None,
    publication_binding: Mapping[str, Any] | None = None,
    expected_publication_target: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Keep v1 by default; explicitly bind complete destination observations in v2.

    Publication input pins are externally authenticated inputs, not assertions
    that hashes establish AWS readback or execution authority.
    """
    manifest, attestation, policy, publication_binding, expected_publication_target = copy.deepcopy(
        (manifest, attestation, policy, publication_binding, expected_publication_target))
    if (publication_binding is None) != (expected_publication_target is None):
        raise ValueError("publication binding and exact expected target must be supplied together")
    if target not in {"sandbox", "dev", "staging", "production"}:
        raise ValueError("target must be sandbox, dev, staging, or production")
    checked_at = evaluated_at if evaluated_at is not None else datetime.now(UTC)
    decision = evaluate_release(
        manifest,
        attestation,
        policy,
        expected_policy_digest=expected_policy_digest,
        evaluated_at=checked_at,
    )
    if not decision.allowed:
        raise ValueError(f"{decision.code}: {decision.reason}")

    artifacts = manifest["artifacts"]
    projection = {
        "schema_version": "release-deployment-projection.v1",
        "target": target,
        "release_id": manifest["release_id"],
        "release_version": manifest["release_version"],
        "release_manifest_digest": manifest["release_manifest_digest"],
        "release_attestation_digest": canonical_digest(attestation),
        "service_images": {
            artifact_id.removeprefix("scanalyze-"): artifacts[artifact_id]["uri"]
            for artifact_id in sorted(SERVICE_ARTIFACT_IDS)
        },
        "runtime_artifacts": {
            artifact_id: {
                "uri": artifacts[artifact_id]["uri"],
                "digest": artifacts[artifact_id]["digest"],
            }
            for artifact_id in sorted(RUNTIME_ARTIFACT_IDS)
        },
        "promotion_mode": "copy-by-digest",
        "rebuild": False,
    }
    schema_name = "release-deployment-projection.v1.schema.json"
    if publication_binding is not None:
        # Lazy import preserves the publication preparer's use of this gate.
        from tooling.release_publication import publication_destination_projection
        projection.update(publication_destination_projection(
            publication_binding, manifest=manifest, attestation=attestation,
            expected_policy_digest=expected_policy_digest, expected_target=expected_publication_target,
            target=target, evaluated_at=checked_at,
        ))
        projection["schema_version"] = "release-deployment-projection.v2"
        schema_name = "release-deployment-projection.v2.schema.json"
    errors = _schema_errors(projection, schema_name)
    if errors:  # pragma: no cover - defensive invariant
        raise ValueError("invalid generated projection: " + "; ".join(errors))
    return projection


def verify_deployment_projection(
    manifest: Mapping[str, Any], attestation: Mapping[str, Any], policy: Mapping[str, Any],
    supplied_projection: Mapping[str, Any], *, target: str, expected_policy_digest: str,
    expected_projection_digest: str | None = None,
    expected_publication_target: Mapping[str, Any] | None = None,
    evaluated_at: datetime | None = None,
) -> dict[str, Any]:
    """Rebuild a consumer projection; v2 requires its protected outer document pin.

    The document pin uses the deployment-authority JSON digest profile, not the
    RFC8785 manifest profile. Its provenance belongs to the sealed runtime
    authority. It must never be derived from the supplied document here.
    """
    from tooling.authorize_deployment_backend import canonical_digest as document_digest
    manifest, attestation, policy, supplied, expected_publication_target = copy.deepcopy(
        (manifest, attestation, policy, supplied_projection, expected_publication_target))
    if not isinstance(supplied, Mapping):
        raise ValueError("release projection must be an object")
    version = supplied.get("schema_version")
    if version not in {"release-deployment-projection.v1", "release-deployment-projection.v2"}:
        raise ValueError("unsupported release projection version")
    if version == "release-deployment-projection.v2" and (
        expected_projection_digest is None or expected_publication_target is None
    ):
        raise ValueError("publication projection requires an independent outer pin and exact target")
    if expected_projection_digest is not None and (
        type(expected_projection_digest) is not str
        or re.fullmatch(r"sha256:[a-f0-9]{64}", expected_projection_digest) is None
        or document_digest(supplied) != expected_projection_digest
    ):
        raise ValueError("release projection does not match independent outer pin")
    # Only after the independently pinned container passes may its inner
    # publication pins become inputs to the readback verifier.
    arguments = {}
    if version == "release-deployment-projection.v2":
        arguments = {"publication_binding": supplied.get("publication_binding"),
                     "expected_publication_target": expected_publication_target}
    rebuilt = build_deployment_projection(
        manifest, attestation, policy, target=target, expected_policy_digest=expected_policy_digest,
        evaluated_at=evaluated_at, **arguments,
    )
    if rebuilt != supplied:
        raise ValueError("release projection differs from verified reconstruction")
    return rebuilt


def verify_identity_publication_projection(
    verified_projection: Mapping[str, Any], verified_identity_inputs: Mapping[str, Any],
) -> None:
    """Compare two already verified inputs; this is not signature or AWS authority.

    V1 retains its existing identity publication contract. V2 additionally binds
    both Lambda parameters to the exact versions in the complete readback.
    Callers must run the signed projection and identity authority verifiers first.
    """
    from tooling.authorize_deployment_backend import canonical_digest as document_digest

    projection, inputs = copy.deepcopy((verified_projection, verified_identity_inputs))
    if isinstance(projection, Mapping) and projection.get("schema_version") == "release-deployment-projection.v1":
        return
    try:
        if _schema_errors(projection, "release-deployment-projection.v2.schema.json"):
            raise ValueError
        contract = inputs["release_manifest_contract"]
        target = projection["publication_binding"]["plan"]["target"]
        if (
            contract["schema_version"] != "1"
            or contract["manifest_digest"] != projection["release_manifest_digest"]
            or contract["release_version"] != projection["release_version"]
            or any(contract[field] != target[field] for field in ("customer_id", "deployment_id", "account_id", "region"))
            or contract["contract_digest"] != inputs["expected_release_manifest_contract_digest"]
            or contract["contract_digest"] != document_digest({key: value for key, value in contract.items() if key != "contract_digest"})
        ):
            raise ValueError
        for artifact_id, field in (
            ("identity-pre-token-lambda", "pre_token_artifact"),
            ("identity-control-processor-lambda", "control_processor_artifact"),
        ):
            artifact = projection["runtime_artifacts"][artifact_id]
            bucket, _, key = artifact["uri"][len("s3://"):].partition("/")
            expected = {
                "bucket": bucket, "key": key, "object_version": artifact["version_id"],
                "sha256_b64": base64.b64encode(bytes.fromhex(artifact["digest"][len("sha256:"):])).decode("ascii"),
            }
            if contract[field] != expected:
                raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("identity artifacts differ from verified publication projection") from None


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _decision_json(decision: PolicyDecision) -> dict[str, Any]:
    return {
        "allowed": decision.allowed,
        "code": decision.code,
        "reason": decision.reason,
        "manifest_digest": decision.manifest_digest,
        "checks": [check.__dict__ for check in decision.checks],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--attestation", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--expected-policy-digest", required=True)
    parser.add_argument("--target", choices=("sandbox", "dev", "staging", "production"))
    parser.add_argument("--projection-out", type=Path)
    args = parser.parse_args(argv)

    if bool(args.target) != bool(args.projection_out):
        parser.error("--target and --projection-out must be supplied together")

    try:
        manifest = _load_json(args.manifest)
        attestation = _load_json(args.attestation)
        policy = _load_json(args.policy)
        decision = evaluate_release(
            manifest,
            attestation,
            policy,
            expected_policy_digest=args.expected_policy_digest,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(json.dumps({"allowed": False, "code": "INPUT_INVALID", "reason": str(exc)}))
        return 2

    print(json.dumps(_decision_json(decision), sort_keys=True))
    if not decision.allowed:
        return 1

    if args.projection_out:
        projection = build_deployment_projection(
            manifest,
            attestation,
            policy,
            target=args.target,
            expected_policy_digest=args.expected_policy_digest,
        )
        args.projection_out.write_text(
            json.dumps(projection, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
