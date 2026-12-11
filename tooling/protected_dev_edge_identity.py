"""Bind DEV edge routes and a reviewed greenfield identity handoff offline.

The protected, Git-reviewed claim must pin the enclosing authority document.
Receipt contents assert what approved providers and reviewers observed. This
module validates their bindings and custody references without retrieving any
cloud evidence or authenticating an AWS issuer.
"""

from __future__ import annotations

from datetime import datetime, timedelta
import ipaddress
from pathlib import Path
import re
from typing import Any

from jsonschema import ValidationError

from tooling.authorize_deployment_backend import canonical_digest
from tooling.deployment_infrastructure_selection import _partition_for_region
from tooling.edge_route_policy import DIGEST, schema_validate, verify_policy
from tooling.validate_digest import canonicalize, compute_digest


LEGACY_ADDRESSES = frozenset(
    f"module.edge_identity.{address}" for address in (
        "aws_cognito_user_pool.main",
        "aws_cognito_user_pool_domain.main",
        "aws_cognito_resource_server.api",
        "aws_cognito_user_pool_client.spa",
        "aws_cognito_user_pool_client.m2m",
    )
)
TARGET_FIELDS = ("customer_id", "deployment_id", "account_id", "region", "environment")
MAX_HANDOFF_AGE = timedelta(hours=1)
ARTIFACT_URI = re.compile(r"s3://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]/[A-Za-z0-9_./-]+\.json")
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)")


def _require(condition: bool, error: str) -> None:
    if not condition:
        raise ValueError(error)


def _closed(value: Any, fields: str, error: str) -> None:
    _require(isinstance(value, dict) and value.keys() == set(fields.split()), error)


def _pin(document: dict[str, Any], expected: Any, error: str) -> None:
    _require(
        isinstance(expected, str) and DIGEST.fullmatch(expected) is not None
        and canonical_digest(document) == expected,
        error,
    )


def _time(value: Any) -> datetime:
    error = "DEV_HANDOFF_TIME_INVALID"
    _require(isinstance(value, str) and TIMESTAMP.fullmatch(value) is not None, error)
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise ValueError(error) from None


def _evidence_reference(value: Any) -> tuple[str, str]:
    error = "DEV_HANDOFF_EVIDENCE_REFERENCE_INVALID"
    _closed(value, "uri version_id digest", error)
    uri, version, digest = value["uri"], value["version_id"], value["digest"]
    _require(
        isinstance(uri, str) and len(uri) <= 1024 and ARTIFACT_URI.fullmatch(uri) is not None
        and not any(part in {"", ".", ".."} for part in uri[5:].split("/"))
        and isinstance(version, str) and re.fullmatch(r"[!-~]{1,1024}", version) is not None
        and version.lower() != "null" and isinstance(digest, str) and DIGEST.fullmatch(digest) is not None,
        error,
    )
    return uri, version


def _verify_handoff(
    authority: dict[str, Any], expected: dict[str, Any], state_key: str, now: datetime,
) -> None:
    receipt = authority["handoff_receipt"]
    _closed(
        receipt, "schema_version record_type disposition target target_digest release_digest "
        "identity_contract_document_digest identity_contract_outputs_digest inventory identity_security_review expires_at",
        "DEV_HANDOFF_RECEIPT_INVALID",
    )
    _pin(receipt, authority["expected_handoff_receipt_digest"], "DEV_HANDOFF_RECEIPT_PIN_MISMATCH")
    _require(
        receipt["schema_version"] == "1" and receipt["record_type"] == "identity_handoff_receipt"
        and receipt["disposition"] == "NO_LEGACY_STATE",
        "DEV_HANDOFF_DISPOSITION_UNSUPPORTED",
    )
    _require(all(receipt[key] == value for key, value in expected.items()), "DEV_HANDOFF_BINDING_MISMATCH")

    inventory, review = receipt["inventory"], receipt["identity_security_review"]
    _closed(
        inventory, "schema_version record_type target_digest state_key observed_at observer_user_id "
        "legacy_addresses terraform_state_report provider_inventory_report", "DEV_HANDOFF_INVENTORY_INVALID",
    )
    _closed(
        review, "schema_version record_type decision inventory_digest reviewer_user_id reviewed_at review_report",
        "DEV_HANDOFF_REVIEW_INVALID",
    )
    inventory_digest = authority["expected_inventory_digest"]
    _pin(inventory, inventory_digest, "DEV_HANDOFF_INVENTORY_PIN_MISMATCH")
    _pin(review, authority["expected_identity_security_review_digest"], "DEV_HANDOFF_REVIEW_PIN_MISMATCH")
    _require(
        inventory["schema_version"] == "1" and inventory["record_type"] == "legacy_identity_ownership_inventory"
        and inventory["target_digest"] == expected["target_digest"] and inventory["state_key"] == state_key
        and inventory["legacy_addresses"] == {
            address: {"terraform_state": "ABSENT", "provider_legacy_ownership": "ABSENT"}
            for address in LEGACY_ADDRESSES
        },
        "DEV_HANDOFF_INVENTORY_INCOMPLETE",
    )
    observer, reviewer = inventory["observer_user_id"], review["reviewer_user_id"]
    _require(
        review["schema_version"] == "1" and review["record_type"] == "legacy_identity_security_review"
        and review["decision"] == "APPROVED_NO_LEGACY_STATE" and review["inventory_digest"] == inventory_digest
        and type(observer) is int and observer > 0 and type(reviewer) is int and reviewer > 0 and observer != reviewer,
        "DEV_HANDOFF_REVIEW_INVALID",
    )
    _require(len({
        _evidence_reference(inventory["terraform_state_report"]),
        _evidence_reference(inventory["provider_inventory_report"]),
        _evidence_reference(review["review_report"]),
    }) == 3, "DEV_HANDOFF_EVIDENCE_REFERENCE_REUSED")
    observed, reviewed, expiry = (
        _time(inventory["observed_at"]), _time(review["reviewed_at"]), _time(receipt["expires_at"]),
    )
    _require(
        now.tzinfo is not None and observed <= reviewed <= now < expiry and expiry - observed <= MAX_HANDOFF_AGE,
        "DEV_HANDOFF_WINDOW_INVALID",
    )


def bind_dev_edge_identity(
    authority: dict[str, Any], *, target: dict[str, Any], identity_contract: dict[str, Any],
    release_digest: str, source_commit: str, source_root: Path, now: datetime,
) -> dict[str, Any]:
    """Project three Terraform inputs after the caller authorizes the exact DEV sources."""
    _closed(
        authority, "schema_version record_type route_policy expected_route_policy_digest route_source_pins "
        "handoff_receipt expected_handoff_receipt_digest expected_inventory_digest expected_identity_security_review_digest",
        "DEV_EDGE_AUTHORITY_INVALID",
    )
    _require(
        authority["schema_version"] == "1" and authority["record_type"] == "dev_edge_runtime_authority",
        "DEV_EDGE_AUTHORITY_INVALID",
    )
    try:
        schema_validate(target, "deployment-target.v2.schema.json")
        schema_validate(identity_contract, "layer-contract.v2.schema.json")
        schema_validate(identity_contract["outputs"], "contract-identity-control-plane.v1.schema.json")
    except ValidationError:
        raise ValueError("DEV_EDGE_SOURCE_SCHEMA_INVALID") from None
    _require(target["environment"] == "dev" and target["status"] == "READY", "DEV_EDGE_TARGET_INVALID")
    _pin({key: value for key, value in target.items() if key != "record_digest"},
         target["record_digest"], "DEV_EDGE_TARGET_DIGEST_MISMATCH")
    identity = {key: target[key] for key in TARGET_FIELDS}
    identity["aws_partition"] = _partition_for_region(target["region"])
    outputs = identity_contract["outputs"]
    source_scope = {key: identity[key] for key in ("customer_id", "deployment_id", "account_id", "region")}
    state_prefix = f"{target['deployment_id']}/{target['region']}"
    _require(
        all(outputs[key] == value for key, value in {**source_scope, "aws_partition": identity["aws_partition"]}.items())
        and all(identity_contract["aws_account_id" if key == "account_id" else key] == value
                for key, value in source_scope.items())
        and identity_contract["producer"] == "roots/identity-control-plane"
        and identity_contract["layer"] == "identity-control-plane"
        and identity_contract["output_schema_version"] == "identity-control-plane/v1"
        and identity_contract["scope"] == "regional"
        and identity_contract["state_key"] == f"{state_prefix}/identity-control-plane/terraform.tfstate"
        and identity_contract["release_digest"] == release_digest
        and identity_contract["contract_digest"] == compute_digest(canonicalize(outputs)),
        "DEV_EDGE_IDENTITY_CONTRACT_MISMATCH",
    )
    _verify_handoff(authority, {
        "target": identity,
        "target_digest": target["record_digest"],
        "release_digest": release_digest,
        "identity_contract_document_digest": canonical_digest(identity_contract),
        "identity_contract_outputs_digest": identity_contract["contract_digest"],
    }, f"{state_prefix}/edge-identity/terraform.tfstate", now)

    pins = authority["route_source_pins"]
    _require(
        isinstance(source_commit, str) and re.fullmatch(r"[0-9a-f]{40}", source_commit) is not None
        and isinstance(pins, dict) and pins.get("source_commit") == source_commit
        and pins.get("authorization_policy_digest") == outputs["policy_digest"]
        and pins.get("authorization_policy_version") == outputs["policy_version"],
        "DEV_EDGE_ROUTE_SOURCE_MISMATCH",
    )
    try:
        routes = verify_policy(authority["route_policy"], authority["expected_route_policy_digest"], pins, source_root)
    except (ValueError, ValidationError, OSError, SyntaxError):
        raise ValueError("DEV_EDGE_ROUTE_POLICY_INVALID") from None
    hostname = target["runtime_origin"]["domain_name"]
    _require(hostname == hostname.strip(), "DEV_EDGE_RUNTIME_ORIGIN_INVALID")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return {
            **routes,
            "cors_allowed_origins": [f"https://{hostname}"],
            "legacy_identity_handoff_complete": True,
        }
    raise ValueError("DEV_EDGE_RUNTIME_ORIGIN_INVALID")
