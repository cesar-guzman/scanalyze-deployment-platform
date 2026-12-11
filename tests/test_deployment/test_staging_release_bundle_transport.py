"""Exercise the staged Environment seal without an out-of-band bundle file."""
from __future__ import annotations

import base64
import gzip
import json
from pathlib import Path

import pytest

from tests.test_deployment import test_infrastructure_selection_transport as fixtures
from tests.test_deployment import test_nonprod_live_input_materializer as legacy
from tooling.authorize_deployment_backend import canonical_digest
from tooling.nonprod_live_input_materializer import (
    INFRASTRUCTURE_VARIABLES,
    MAX_DEV_RELEASE_BYTES,
    MAX_ENCODED_REQUEST_BYTES,
    LiveInputMaterializationError,
    _json_bytes,
    _validate_sealed_request,
    bind_live_infrastructure,
    materialize_live_inputs,
    persist_materialized_live_inputs,
    read_live_infrastructure_source,
    stable_sealed_request_digest,
    stage_sealed_request_from_environment,
    validate_materialized_live_inputs,
)


def _pack(payload: bytes, *, level: int = 9) -> str:
    return base64.b64encode(gzip.compress(payload, compresslevel=level, mtime=0)).decode()


def _seal(sealed: dict, claim: dict, encoded: str, *, update_bundle_pin: bool = True) -> dict:
    wrapper = {"gzip_base64": encoded}
    sealed["sources"]["staging_release_bundle"] = encoded
    if update_bundle_pin:
        sealed["release_bindings"]["release_bundle_digest"] = canonical_digest(wrapper)
    sealed["sealed_request_digest"] = stable_sealed_request_digest(sealed)
    claim["sealed_request_digest"] = sealed["sealed_request_digest"]
    claim["claim_digest"] = canonical_digest({key: value for key, value in claim.items() if key != "claim_digest"})
    return wrapper


def _materialize(root: Path, sealed: dict, claim: dict):
    root.mkdir(mode=0o700)
    encoded = base64.b64encode(_json_bytes(sealed, compact=True)).decode()
    assert len(encoded) <= MAX_ENCODED_REQUEST_BYTES
    path = stage_sealed_request_from_environment(
        private_root=root, environment={"SCANALYZE_LIVE_INPUT_BUNDLE_B64": encoded}
    )
    return materialize_live_inputs(
        claim=claim, sealed_request=json.loads(path.read_bytes()),
        deployment_id=legacy.DEPLOYMENT_ID, layer=claim["layer"], operation="plan",
        claim_digest=claim["claim_digest"], private_root=root,
        runtime_environment=legacy._runtime(), now=legacy.NOW,
    )


@pytest.mark.parametrize("layer", INFRASTRUCTURE_VARIABLES)
def test_staging_materializes_both_runs_from_the_seal(tmp_path: Path, layer: str) -> None:
    sealed, claim, bundle = fixtures._sealed_v2(layer)
    wrapper = _seal(sealed, claim, _pack(_json_bytes(bundle, compact=True)))
    receipts = []
    for name in ("first", "final"):
        root = tmp_path / name
        result = _materialize(root, sealed, claim)
        assert not (root / "release-bundle.json").exists()
        persist_materialized_live_inputs(private_root=root, materialization=result)
        validate_materialized_live_inputs(private_root=root, expected=result)
        package = fixtures._load_package(root, result, claim)
        inputs = package.plan_inputs
        persisted = read_live_infrastructure_source(Path(inputs["release_bundle"]))
        assert persisted == wrapper
        values = bind_live_infrastructure(
            selection=read_live_infrastructure_source(Path(inputs["infrastructure_selection"])),
            release_bundle=persisted,
            bindings=read_live_infrastructure_source(Path(inputs["infrastructure_bindings"])),
            expected_bindings_digest=inputs["expected_infrastructure_bindings_digest"],
            target=sealed["sources"]["target_record"], layer=layer,
            release_digest=claim["release_digest"], now=legacy.NOW,
        )
        assert set(values) == {INFRASTRUCTURE_VARIABLES[layer]}
        receipts.append(result.receipt["receipt_digest"])
    assert receipts[0] == receipts[1]


def test_staging_plan_binds_exact_compressed_bytes(tmp_path: Path) -> None:
    sealed, claim, bundle = fixtures._sealed_v2()
    payload = _json_bytes(bundle, compact=True)
    _seal(sealed, claim, _pack(payload, level=9))
    initial = _materialize(tmp_path / "initial", sealed, claim)
    _seal(sealed, claim, _pack(payload, level=1))
    replacement = _materialize(tmp_path / "replacement", sealed, claim)
    bindings = initial.documents["bindings.json"]
    replacement_bindings = replacement.documents["bindings.json"]
    assert bindings["contract_resolution_digest"] != replacement_bindings["contract_resolution_digest"]
    assert bindings["release_digest"] == replacement_bindings["release_digest"]


def test_staging_bundle_must_match_approved_pin(tmp_path: Path) -> None:
    sealed, claim, bundle = fixtures._sealed_v2()
    _seal(sealed, claim, _pack(_json_bytes(bundle, compact=True)), update_bundle_pin=False)
    with pytest.raises(LiveInputMaterializationError, match="INFRASTRUCTURE_BUNDLE_DIGEST_MISMATCH"):
        _materialize(tmp_path / "private", sealed, claim)


@pytest.mark.parametrize("payload", [
    b'{"duplicate": true, "duplicate": false}',
    b'{"nonfinite": NaN}',
    b" " * (MAX_DEV_RELEASE_BYTES + 1),
], ids=("duplicate-key", "nonfinite", "oversized"))
def test_staging_denies_malformed_or_oversized_embedded_json(tmp_path: Path, payload: bytes) -> None:
    sealed, claim, _ = fixtures._sealed_v2()
    _seal(sealed, claim, _pack(payload))
    with pytest.raises(LiveInputMaterializationError, match="STAGING_RELEASE_BUNDLE_INVALID"):
        _materialize(tmp_path / "private", sealed, claim)


def test_dev_cannot_carry_a_staging_bundle() -> None:
    sealed, claim, bundle = fixtures._sealed_v2()
    encoded = _pack(_json_bytes(bundle, compact=True))
    sealed["sources"]["dev_release_bundle"] = encoded
    claim["environment"] = "dev"
    _seal(sealed, claim, encoded)
    with pytest.raises(LiveInputMaterializationError, match="INFRASTRUCTURE_TRANSPORT_SCOPE_INVALID"):
        _validate_sealed_request(sealed, claim=claim, repo_root=fixtures.ROOT)
