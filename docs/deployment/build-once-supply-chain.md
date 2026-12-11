# Build-Once Supply-Chain Contract

## Outcome

One reviewed source revision produces one immutable set of ten Scanalyze runtime artifacts. The set may be copied into multiple authorized customer accounts, but it may never be rebuilt during promotion or rollback.

## Authority chain

```text
release-trust-policy.v1
          |
          v
release.v2 --canonical digest--> signed VSA
          |                         |
          +------ strict gate ------+
                       |
                       v
         release-deployment-projection.v1
                       |
                       v
             Terraform digest inputs
```

The deployment projection exists only after `tooling/release_policy_gate.py` passes. A caller-provided image tag, archive path, evidence reference, account prefix, or legacy manifest cannot establish authority.

## Required artifact inventory

- `scanalyze-ingest-api`
- `scanalyze-ocr-worker`
- `scanalyze-postprocess-worker`
- `scanalyze-classifier-worker`
- `scanalyze-bank-worker`
- `scanalyze-personal-worker`
- `scanalyze-gov-worker`
- `identity-pre-token-lambda`
- `identity-control-processor-lambda`
- `scanalyze-frontend-ui`

Every artifact requires an exact digest, SPDX 2.3 JSON SBOM, vulnerability scan, SLSA provenance, and signature bundle. SPDX 2.3 is explicit because it is the newest SPDX JSON version supported by the pinned Syft generator; an upgrade requires a reviewed toolchain and schema change. Container artifacts also require a digest-pinned base image.

## Offline verification

```bash
python tooling/release_policy_gate.py \
  --manifest fixtures/valid/release-v2-complete.synthetic.json \
  --attestation fixtures/valid/release-attestation-v2-complete.synthetic.json \
  --policy fixtures/valid/release-trust-policy-v1-synthetic.json \
  --expected-policy-digest "$(cat fixtures/valid/release-trust-policy-v1-synthetic.sha256)" \
  --target staging \
  --projection-out /tmp/release-projection.json
```

The expected policy digest is a separate trust root, not a value read from the manifest or supplied policy. The committed command uses synthetic evidence only. A live execution must obtain the approved digest from a protected deployment-specific control plane, then obtain the trust policy, signed manifest, and evidence independently. Do not copy the synthetic digest or public key into a customer configuration.

## Fail-closed result codes

Examples include `LEGACY_MANIFEST_DENIED`, `MANIFEST_DIGEST_MISMATCH`, `TOOLCHAIN_MISMATCH`, `EVIDENCE_SUBJECT_MISMATCH`, `CRITICAL_FINDING`, `WAIVER_EXPIRED`, `UNTRUSTED_SIGNER`, and `SIGNATURE_INVALID`. Any non-zero command result is a release `NO-GO`; automation must not retry by disabling checks or substituting caller values.

## Archive URI content-addressed binding

Archive artifacts (lambdas, frontend bundles) use HTTPS or S3 content-addressed URIs with the canonical form:

```text
<scheme>://<host>/<optional-prefix>/sha256/<64-lowercase-hex-digest>/<artifact-path>
```

The gate enforces the following structural invariants:

- **Exact `/sha256/<digest>/` cross-field equality.** The digest extracted from the canonical path segment must equal the declared `artifact.digest`. A digest appearing only in a filename, parent segment, query string, or fragment does not constitute authority.
- **Single marker.** Exactly one `sha256` path segment must exist. Multiple markers create ambiguity and are rejected.
- **No dot segments.** Path segments `.` and `..` are rejected anywhere in the URI. A downstream HTTP client, CDN, proxy, or origin that normalises dot segments could resolve outside the content-addressed directory.
- **No redundant slashes.** Empty path segments (from `//`) are rejected.
- **Schema and semantic validation are separate controls.** The `release.v2` JSON Schema (`content_uri` pattern) rejects many malformed URIs at schema validation time. The `_digest_from_content_uri()` helper provides a second, structural cross-field check after schema validation passes. Both are required; neither replaces the other.

GUG-125 owns live registry copy and destination digest readback.

## Build and tool constraints

- `scripts/microservices/build-push.sh` rejects every base image without `@sha256`, including local validation builds; the release gate additionally requires the runner and every service base image to match the externally approved trust policy.
- SBOM, scan, signing, and verification wrappers return non-zero when their tool or output is missing.
- `verify-image.sh` requires exact certificate identity and OIDC issuer and propagates the `cosign` failure status.
- The legacy release-graph command emits only a deterministic planning inventory with `eligible_for_promotion=false`.
- PR validation runs `make supply-chain-check` without OIDC or AWS credentials.
- The legacy cloud publication job remains an explicit terminal failure until GUG-125.

## Preparing an unsigned signing packet

The protected build and independent verifier provide `release.v2.json`,
`release-trust-policy.v1.json`, `release-verification-inputs.v1.json`,
`approved-signer.json`, `release-vsa-kms-authority.v1.json`, and the 40
originals under `evidence/sha256/<digest>`. Run the assembler with the actual
protected build checkout SHA and a new output directory:

```bash
python -B -m tooling.release_signing_packet \
  --input-dir "$verified_release_inputs" \
  --output-dir "$new_private_release_output" \
  --source-commit "$(git rev-parse HEAD)"
```

The output contains `packet/` and `release-candidate-hashes.json` as siblings.
After those inputs exist, the protected `main` build can add this step.
Its checkout needs full history and the repository's Python test dependencies.

```yaml
- name: Prepare PR 146 signing candidate
  id: signing-candidate
  uses: ./.github/actions/prepare-release-signing-packet
  with:
    verified-input-dir: ${{ steps.verified-inputs.outputs.directory }}
```

Use the directory output from the actual step that materializes verified
inputs. The action verifies the merge and requirements blob and uploads only
the candidate hash receipt. Transfer the `packet-dir` output to private release
custody before the runner exits.
The builder and verifier infrastructure must supply real evidence before this
step runs. The authenticated approval channel supplies the signer with a
separate `firma-approved-pins.json` after reviewing the candidate.

## Terraform boundary

`modules/services` rejects mutable service images. The GUG-125 orchestrator must construct tfvars from the verified deployment projection, compare destination registry digests with the source manifest, save the plan, and apply that exact reviewed plan. Terraform is not a cryptographic verifier and must never parse an unverified manifest directly.

## Evidence separation

| State | Meaning |
|---|---|
| Implemented | Code and contracts exist in the branch. |
| Locally validated | Offline tests passed against synthetic evidence. |
| CI validated | Required checks passed for the exact PR commit. |
| Live validated | Real protected builder, signer, registry, and destination readback passed. |
| Production | Separately approved production release. |

GUG-124 does not claim live validation. Production remains **NO-GO**.
