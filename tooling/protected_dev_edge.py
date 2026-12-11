"""Derive protected DEV Edge inputs from verified release and storage evidence."""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from tooling.application_storage_foundation import TUPLE_FIELDS, evaluate_live_evidence
from tooling.authorize_deployment_backend import canonical_digest
from tooling.release_publication import FRONTEND


_AUTHORITY_FIELDS = {
    "storage_receipt",
    "expected_storage_receipt_digest",
    "storage_readback",
    "expected_storage_readback_digest",
    "storage_access",
    "expected_storage_access",
}


def bind_dev_edge(
    authority: Mapping[str, Any],
    *,
    projection: Mapping[str, Any],
    target: Mapping[str, Any],
    release_digest: str,
    now: datetime,
) -> dict[str, str | bool]:
    """Bind the Edge origin to a verified v2 projection and independent live storage pins."""
    if (
        not isinstance(authority, Mapping)
        or set(authority) != _AUTHORITY_FIELDS
        or not isinstance(authority["storage_access"], dict)
        or not isinstance(authority["expected_storage_access"], dict)
        or not isinstance(now, datetime)
        or now.utcoffset() is None
    ):
        raise ValueError("DEV_EDGE_STORAGE_AUTHORITY_INVALID")

    try:
        identity = {field: target[field] for field in TUPLE_FIELDS if field != "aws_partition"}
        identity["aws_partition"] = "aws"
        plan = projection["publication_binding"]["plan"]
        anchor = {
            "schema_version": "1",
            "deployment_id": identity["deployment_id"],
            "registry_version": target["registry_version"],
            "record_digest": target["record_digest"],
        }
        if (
            identity["environment"] != "dev"
            or target.get("aws_partition", "aws") != "aws"
            or projection["schema_version"] != "release-deployment-projection.v2"
            or projection["target"] != "dev"
            or projection["release_manifest_digest"] != release_digest
            or plan["target"] != identity
            or plan["pins"]["target_anchor_digest"] != canonical_digest(anchor)
            or plan["pins"]["storage_receipt_digest"] != authority["expected_storage_receipt_digest"]
        ):
            raise ValueError("DEV_EDGE_PUBLICATION_BINDING_MISMATCH")

        receipt = authority["storage_receipt"]
        evaluate_live_evidence(
            receipt, authority["expected_storage_receipt_digest"], identity,
            authority["storage_readback"], authority["expected_storage_readback_digest"],
            evaluated_at=now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            application_storage_access=authority["storage_access"],
            expected_application_storage_access=authority["expected_storage_access"],
        )
        bucket = receipt["frontend_bucket"]["name"]
        prefix = f"s3://{bucket}/releases/{identity['deployment_id']}/"
        frontend_uri = projection["runtime_artifacts"][FRONTEND]["uri"]
        if not frontend_uri.startswith(prefix) or frontend_uri == prefix:
            raise ValueError("DEV_EDGE_FRONTEND_DESTINATION_MISMATCH")
    except (AttributeError, KeyError, TypeError):
        raise ValueError("DEV_EDGE_STORAGE_AUTHORITY_INVALID") from None

    return {
        "frontend_bucket_domain_name": f"{bucket}.s3.{identity['region']}.amazonaws.com",
        "use_deployment_frontend_prefix": True,
    }
