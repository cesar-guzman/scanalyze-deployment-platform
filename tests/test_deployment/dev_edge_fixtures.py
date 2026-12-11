from datetime import datetime
import json
from pathlib import Path

from tooling.application_storage_foundation import (
    TUPLE_FIELDS,
    digest,
    materialize_receipt,
    record_digest,
)

FIXTURES = Path(__file__).resolve().parents[1] / "test_account_ready/fixtures/application_storage"


def _fixture(name: str) -> dict:
    # Retarget the checked-in synthetic observations without borrowing their hashes.
    return json.loads((FIXTURES / f"{name}.synthetic.json").read_text().replace('"production"', '"dev"'))


def build_dev_storage_authority(target: dict, now: datetime) -> dict:
    readback = json.dumps(_fixture("readback"))
    observed_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    for source, expected in (
        ("111111111111", target["account_id"]),
        ("cust_01ARZ3NDEKTSV4RRFFQ69G5FAV", target["customer_id"]),
        ("dep_01ARZ3NDEKTSV4RRFFQ69G5FAV", target["deployment_id"]),
        ("us-east-1", target["region"]),
        ("2026-09-14T02:00:00Z", observed_at),
    ):
        readback = readback.replace(source, expected)
    readback = json.loads(readback)
    identity = {field: readback[field] for field in TUPLE_FIELDS}
    request = {
        "schema_version": "1", "record_type": "application_storage_foundation_request",
        **identity, "ownership_mode": "baseline", "installation_mode": "greenfield",
    }
    request["request_digest"] = record_digest(request, "request_digest")
    readback["request_digest"] = request["request_digest"]
    readback["actual_template"]["Metadata"]["Scanalyze"]["RequestDigest"] = request["request_digest"]
    readback["readback_digest"] = record_digest(readback, "readback_digest")
    receipt = materialize_receipt(
        request,
        {"schema_version": "1", "deployment_id": identity["deployment_id"], "request_digest": request["request_digest"]},
        request["request_digest"], readback, readback["readback_digest"],
        digest(readback["actual_template"]), evaluated_at=observed_at,
    )
    return {
        "storage_receipt": receipt,
        "expected_storage_receipt_digest": receipt["contract_digest"],
        "storage_readback": readback,
        "expected_storage_readback_digest": readback["readback_digest"],
        "storage_access": {"phase": "foundation"},
        "expected_storage_access": {"phase": "foundation"},
    }
