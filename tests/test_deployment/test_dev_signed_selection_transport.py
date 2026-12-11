"""Protected DEV inputs exercised with signed, synthetic release evidence."""

import base64
import gzip
from copy import deepcopy
from types import SimpleNamespace

import pytest

from tests.test_deployment import test_nonprod_live_input_materializer as legacy
from tests.test_deployment.test_infrastructure_selection_transport import _bundle, _sealed_v2, _selection
from tests.test_deployment.dev_edge_fixtures import build_dev_storage_authority
from tests.test_deployment.dev_edge_identity_fixtures import ROOT, build_edge_authority
from tooling.authorize_deployment_backend import AuthorizationError, canonical_digest
from tooling.nonprod_live_controller import _durable_plan_bindings, _post_apply_observe_command
from tooling.nonprod_live_input_materializer import (
    MAX_DEV_RELEASE_BYTES, MAX_ENCODED_REQUEST_BYTES, LiveInputMaterializationError,
    _json_bytes, bind_live_infrastructure, materialize_live_inputs, stable_sealed_request_digest,
)
from tooling.release_policy_gate import SERVICE_ARTIFACT_IDS, build_deployment_projection, canonical_digest as release_digest
from tooling.release_publication import build_publication_projection_binding, record_digest


def _compressed(content):
    return base64.b64encode(gzip.compress(_json_bytes(content, compact=True), mtime=0)).decode()


def _publication(target, bundle, storage_authority=None):
    identity = {key: target[key] for key in (
        "customer_id", "deployment_id", "account_id", "region", "environment",
    )} | {"aws_partition": "aws"}
    account, region, deployment = target["account_id"], target["region"], target["deployment_id"]
    slug = deployment.replace("_", "-").lower()
    manifest, policy = bundle["manifest"], bundle["trust_policy"]
    pins = dict.fromkeys((
        "cicd_contract_document_digest", "storage_receipt_digest", "storage_readback_digest",
        "storage_access_digest", "storage_access_pins_digest",
    ), legacy._sha("4"))
    pins.update(
        release_document_digest=canonical_digest(manifest),
        release_manifest_digest=manifest["release_manifest_digest"],
        attestation_document_digest=canonical_digest(bundle["attestation"]),
        trust_policy_digest=release_digest(policy),
        target_anchor_digest=canonical_digest(legacy._sources("dev")["target_anchor"]),
    )
    if storage_authority is not None:
        pins.update(
            storage_receipt_digest=storage_authority["expected_storage_receipt_digest"],
            storage_readback_digest=storage_authority["expected_storage_readback_digest"],
            storage_access_digest=canonical_digest(storage_authority["storage_access"]),
            storage_access_pins_digest=canonical_digest(storage_authority["expected_storage_access"]),
        )
    copies = []
    for name, artifact in manifest["artifacts"].items():
        digest = artifact["digest"]
        if name in SERVICE_ARTIFACT_IDS:
            repository = f"{slug}/{name}"
            destination = {
                "kind": "ecr", "repository_url": f"{account}.dkr.ecr.{region}.amazonaws.com/{repository}",
                "repository_arn": f"arn:aws:ecr:{region}:{account}:repository/{repository}",
            }
        else:
            frontend = name == "scanalyze-frontend-ui"
            prefix = f"releases/{deployment}" if frontend else f"deployments/{deployment}/artifacts"
            destination = {
                "kind": "s3", "bucket": f"scanalyze-{account}-frontend" if frontend else f"{slug}-cicd-artifacts",
                "key": f"{prefix}/sha256/{digest.removeprefix('sha256:')}/{name}.zip",
                "sse_algorithm": "AES256" if frontend else "aws:kms",
                "kms_key_arn": None if frontend else f"arn:aws:kms:{region}:{account}:key/11111111-1111-4111-8111-111111111111",
            }
        copies.append({
            "artifact_id": name, "kind": artifact["kind"], "media_type": artifact["media_type"],
            "digest": digest, "destination": destination, "source": {"uri": artifact["uri"], "digest": digest},
        })
    observed_at = legacy.NOW.isoformat()
    plan = {
        "schema_version": "release-publication-plan.v1", "status": "PREPARED_NOT_PUBLISHED",
        "execution_requirement": "AUTHORIZATION_CONTRACT_REQUIRED", "frontend_status": "ASSETS_NOT_EXPANDED",
        "request_digest": legacy._sha("4"), "change_id": legacy.CHANGE_ID,
        "target": identity, "pins": pins, "promotion_role_arn": f"arn:aws:iam::{account}:role/ScanalyzeCustomer-Promotion",
        "release_version": manifest["release_version"], "evaluated_at": observed_at,
        "copy_mode": "copy-by-digest", "rebuild": False, "resign": False, "overwrite": False, "copies": copies,
    }
    plan["plan_digest"] = record_digest(plan, "plan_digest")
    readback = {
        "schema_version": "release-publication-readback.v1", "plan_digest": plan["plan_digest"],
        "observed_at": observed_at, "observations": [
            {key: row[key] for key in ("artifact_id", "destination", "digest")} |
            {"object_version": None if row["kind"] == "container" else "SyntheticVersion"}
            for row in copies
        ],
    }
    readback["readback_digest"] = record_digest(readback, "readback_digest")
    binding = build_publication_projection_binding(
        plan, expected_plan_digest=plan["plan_digest"], readback=readback,
        expected_readback_digest=readback["readback_digest"], evaluated_at=legacy.NOW,
    )
    return binding, identity


def _inputs(layer):
    target = legacy._sources("dev")["target_record"]
    bundle, publication_args = _bundle(), {}
    contract_resolution = None
    if layer == "edge":
        bundle["edge_authority"] = build_dev_storage_authority(target, legacy.NOW)
    if layer in {"services", "edge"}:
        bundle["publication_binding"], identity = _publication(target, bundle, bundle.get("edge_authority"))
        publication_args = {"publication_binding": bundle["publication_binding"], "expected_publication_target": identity}
    if layer == "edge-identity":
        sealed, _, _ = _sealed_v2(layer)
        contract_resolution = sealed["sources"]["contract_resolution"]
        identity_contract = next(
            row for row in contract_resolution["required_contracts"]
            if row["output_schema_version"] == "identity-control-plane/v1"
        )
        bundle["edge_authority"] = build_edge_authority(
            target, identity_contract, bundle["manifest"]["release_manifest_digest"],
            bundle["manifest"]["source"]["commit"], ROOT, legacy.NOW,
        )
    policy_pin = release_digest(bundle["trust_policy"])
    projection = build_deployment_projection(
        bundle["manifest"], bundle["attestation"], bundle["trust_policy"],
        target="dev", expected_policy_digest=policy_pin, evaluated_at=legacy.NOW, **publication_args,
    )
    selection = _selection(target, projection, layer)
    if layer == "services":
        selection["routing"] = {
            "processing_domain": "bank",
            "service_definitions": [
                {"name": name, "cpu": 256, "memory": 512, "desired_count": 1}
                for name in sorted(SERVICE_ARTIFACT_IDS | {"scanalyze-ocr-poll-worker"})
            ],
            "alb_service_routes": {"scanalyze-ingest-api": {"priority": 100, "path_patterns": ["/api/v1/*", "/api/v2/*"]}},
        }
    if layer == "edge-identity":
        selection["routing"] = {"alb_tls_server_name": "internal.dev.example.test"}
    selection["record_digest"] = record_digest(selection, "record_digest")
    release_bundle = {"gzip_base64": _compressed(bundle)}
    bindings = {
        "schema_version": "1", "record_type": "live_infrastructure_bindings",
        "layer": layer, "target_digest": target["record_digest"], "selection_digest": selection["record_digest"],
        "release_manifest_digest": projection["release_manifest_digest"], "release_policy_digest": policy_pin,
        "release_projection_digest": canonical_digest(projection), "release_version": projection["release_version"],
        "release_bundle_digest": canonical_digest(release_bundle),
    }
    if contract_resolution is not None:
        bindings["contract_resolution_digest"] = contract_resolution["resolution_digest"]
    return dict(selection=selection, release_bundle=release_bundle, bindings=bindings,
                expected_bindings_digest=canonical_digest(bindings), target=target, layer=layer,
                release_digest=projection["release_manifest_digest"], now=legacy.NOW,
                contract_resolution=contract_resolution)


@pytest.mark.parametrize("layer,variables", [
    ("platform", {"internal_certificate_arn"}),
    ("edge", {"route53_zone_id", "frontend_bucket_domain_name", "use_deployment_frontend_prefix"}),
    ("edge-identity", {
        "api_access_log_group_arn", "alb_tls_server_name", "cors_allowed_origins",
        "api_authorization_routes", "legacy_identity_handoff_complete",
    }),
    ("services", {"service_definitions", "alb_service_routes"}),
])
def test_binds_dev_variables_to_signed_release(layer, variables):
    inputs = _inputs(layer)
    result = bind_live_infrastructure(**inputs)
    assert set(result) == variables
    if layer == "edge":
        account, region = inputs["target"]["account_id"], inputs["target"]["region"]
        assert result["frontend_bucket_domain_name"] == f"scanalyze-{account}-frontend.s3.{region}.amazonaws.com"
        assert result["use_deployment_frontend_prefix"] is True
    if layer == "edge-identity":
        assert result["cors_allowed_origins"] == ["https://app.synthetic.invalid"]
        assert result["api_authorization_routes"] == {
            "GET /api/v2/documents/{documentId}/result": ["scanalyze.api.v1/read"]
        }
        assert result["legacy_identity_handoff_complete"] is True
    if layer == "services":
        services = {service["name"]: service for service in result["service_definitions"]}
        ingest = services["scanalyze-ingest-api"]
        target = inputs["target"]
        slug = target["deployment_id"].replace("_", "-").lower()
        assert ingest["image"].startswith(f"{target['account_id']}.dkr.ecr.{target['region']}.amazonaws.com/{slug}/scanalyze-ingest-api@sha256:")
        assert ingest["extra_environment"] == [{"name": "SCANALYZE_PROCESSING_DOMAIN", "value": "bank"}]
        assert services["scanalyze-ocr-poll-worker"]["image"] == services["scanalyze-ocr-worker"]["image"]


@pytest.mark.parametrize("payload", [b"not-gzip", gzip.compress(b"x" * (MAX_DEV_RELEASE_BYTES + 1))])
def test_rejects_invalid_or_oversized_dev_bundle(payload):
    inputs = _inputs("platform")
    inputs["release_bundle"]["gzip_base64"] = base64.b64encode(payload).decode()
    inputs["bindings"]["release_bundle_digest"] = canonical_digest(inputs["release_bundle"])
    inputs["expected_bindings_digest"] = canonical_digest(inputs["bindings"])
    with pytest.raises(LiveInputMaterializationError, match="DEV_RELEASE_BUNDLE_INVALID"):
        bind_live_infrastructure(**inputs)


def test_dev_bundle_must_match_protected_digest():
    inputs = _inputs("edge")
    inputs["release_bundle"]["gzip_base64"] = _compressed({})
    with pytest.raises(LiveInputMaterializationError, match="INFRASTRUCTURE_BUNDLE_DIGEST_MISMATCH"):
        bind_live_infrastructure(**inputs)


def test_dev_edge_identity_requires_exact_pinned_contract_resolution():
    inputs = _inputs("edge-identity")
    resolution = inputs["contract_resolution"]
    resolution["resolved_at"] = legacy.NOW.isoformat()
    resolution["resolution_digest"] = record_digest(resolution, "resolution_digest")
    with pytest.raises(LiveInputMaterializationError, match="CONTRACT_RESOLUTION_DIGEST_MISMATCH"):
        bind_live_infrastructure(**inputs)


def test_dev_rejects_caller_supplied_service_image_even_when_resealed():
    inputs = _inputs("services")
    selection = inputs["selection"]
    selection["routing"]["service_definitions"][0]["image"] = "foreign.invalid/synthetic:latest"
    selection["record_digest"] = record_digest(selection, "record_digest")
    inputs["bindings"]["selection_digest"] = selection["record_digest"]
    inputs["expected_bindings_digest"] = canonical_digest(inputs["bindings"])
    with pytest.raises(LiveInputMaterializationError, match="TRANSPORT_INVALID"):
        bind_live_infrastructure(**inputs)


@pytest.mark.parametrize("layer,selection,selection_field,replacement", [
    (
        "platform", "internal_certificate_arn", "arn",
        f"arn:aws:acm:{legacy.REGION}:{legacy.DESTINATION_ACCOUNT_ID}:certificate/22222222-2222-4222-8222-222222222222",
    ),
    (
        "edge-identity", "api_access_log_group_arn", "arn",
        f"arn:aws:logs:{legacy.REGION}:{legacy.DESTINATION_ACCOUNT_ID}:log-group:/synthetic/other-access",
    ),
    ("edge", "route53_zone_id", "zone_id", "Z2222222222222"),
])
def test_dev_sealed_transport_needs_no_extra_file_and_binds_saved_plan(
    tmp_path, layer, selection, selection_field, replacement,
):
    inputs = _inputs(layer)
    sealed = legacy._sealed_request("dev")
    old_sealed, _, _ = _sealed_v2(layer)
    sealed["schema_version"] = "2"
    release = sealed["release_bindings"]
    for field in ("release_version", "release_policy_digest", "release_projection_digest"):
        release[field] = inputs["bindings"][field]
    release["release_bundle_digest"] = canonical_digest(inputs["release_bundle"])
    sources = sealed["sources"]
    sources["contract_resolution"] = old_sealed["sources"]["contract_resolution"]
    sources["dev_release_bundle"] = inputs["release_bundle"]["gzip_base64"]
    sources["infrastructure_selection"] = inputs["selection"]

    def materialize(directory):
        release["infrastructure_selection_digest"] = record_digest(sources["infrastructure_selection"], "record_digest")
        sources["infrastructure_selection"]["record_digest"] = release["infrastructure_selection_digest"]
        sealed["sealed_request_digest"] = stable_sealed_request_digest(sealed)
        claim = legacy._claim(sealed_request=sealed, environment="dev")
        claim.update(layer=layer, release_digest=inputs["release_digest"])
        claim["deployment_request"].update(target_layer=layer, release_digest=inputs["release_digest"])
        claim["deployment_request_digest"] = canonical_digest(claim["deployment_request"])
        claim["claim_digest"] = record_digest(claim, "claim_digest")
        assert len(base64.b64encode(_json_bytes(sealed, compact=True))) <= MAX_ENCODED_REQUEST_BYTES
        directory.mkdir(mode=0o700)
        return materialize_live_inputs(
            claim=claim, sealed_request=deepcopy(sealed), deployment_id=legacy.DEPLOYMENT_ID,
            layer=layer, operation="plan", claim_digest=claim["claim_digest"],
            private_root=directory, runtime_environment=legacy._runtime(), now=legacy.NOW,
        )

    first = materialize(tmp_path / "first")
    if layer != "platform":
        package = SimpleNamespace(
            context=first.documents["context.json"], plan_inputs=first.documents["plan-inputs.json"],
            backend_binding=first.documents["backend-binding.json"],
        )
        plan = {**first.documents["bindings.json"], "created_at": legacy.NOW.isoformat()}
        observe = _post_apply_observe_command(package, plan_record=plan, plan_dir=tmp_path)
        index = observe.index("--infrastructure-plan-created-at")
        assert observe[index + 1] == plan["created_at"]
    sources["infrastructure_selection"]["selections"][selection][selection_field] = replacement
    second = materialize(tmp_path / "second")
    plan_bindings = first.documents["bindings.json"]
    later_binding = SimpleNamespace(bindings=second.documents["bindings.json"])
    with pytest.raises(AuthorizationError, match="differs from materialized bindings"):
        _durable_plan_bindings(later_binding, plan_bindings)
