from datetime import timedelta
from pathlib import Path

from tooling.authorize_deployment_backend import canonical_digest
from tooling.edge_route_policy import inspect_sources
from tooling.protected_dev_edge_identity import LEGACY_ADDRESSES


ROOT = Path(__file__).resolve().parents[2]
RELEASE = "sha256:" + "a" * 64


def _report(name):
    return {"uri": f"s3://synthetic-evidence/{name}.json", "version_id": f"v-{name}", "digest": RELEASE}


def _seal(authority):
    receipt = authority["handoff_receipt"]
    review = receipt["identity_security_review"]
    review["inventory_digest"] = canonical_digest(receipt["inventory"])
    authority.update(
        expected_inventory_digest=review["inventory_digest"],
        expected_identity_security_review_digest=canonical_digest(review),
        expected_handoff_receipt_digest=canonical_digest(receipt),
    )


def build_edge_authority(target, identity_contract, release_digest, source_commit, source_root, now):
    _, _, observed = inspect_sources(source_root)
    pins = {"source_commit": source_commit, **observed}
    route = {
        "schema_version": "edge-route-policy.v1", **pins,
        "routes": [{
            "method": "GET", "path": "/api/v2/documents/{documentId}/result",
            "operation_ids": ["results.read_full"], "prefilter_scope": "scanalyze.api.v1/read",
        }],
    }
    route["record_digest"] = canonical_digest(route)
    identity = {key: target[key] for key in ("customer_id", "deployment_id", "account_id", "region", "environment")}
    identity["aws_partition"] = identity_contract["outputs"]["aws_partition"]
    receipt = {
        "schema_version": "1", "record_type": "identity_handoff_receipt", "disposition": "NO_LEGACY_STATE",
        "target": identity, "target_digest": target["record_digest"], "release_digest": release_digest,
        "identity_contract_document_digest": canonical_digest(identity_contract),
        "identity_contract_outputs_digest": identity_contract["contract_digest"],
        "expires_at": (now + timedelta(minutes=20)).isoformat(),
        "inventory": {
            "schema_version": "1", "record_type": "legacy_identity_ownership_inventory",
            "target_digest": target["record_digest"],
            "state_key": f"{target['deployment_id']}/{target['region']}/edge-identity/terraform.tfstate",
            "observed_at": (now - timedelta(minutes=5)).isoformat(), "observer_user_id": 123,
            "legacy_addresses": {
                address: {"terraform_state": "ABSENT", "provider_legacy_ownership": "ABSENT"}
                for address in LEGACY_ADDRESSES
            },
            "terraform_state_report": _report("state-ownership"),
            "provider_inventory_report": _report("provider-ownership"),
        },
        "identity_security_review": {
            "schema_version": "1", "record_type": "legacy_identity_security_review",
            "decision": "APPROVED_NO_LEGACY_STATE", "reviewer_user_id": 456,
            "reviewed_at": (now - timedelta(minutes=1)).isoformat(), "review_report": _report("security-review"),
        },
    }
    authority = {
        "schema_version": "1", "record_type": "dev_edge_runtime_authority", "route_policy": route,
        "expected_route_policy_digest": route["record_digest"], "route_source_pins": pins, "handoff_receipt": receipt,
    }
    _seal(authority)
    return authority
