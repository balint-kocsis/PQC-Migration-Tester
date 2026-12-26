# Policy and results reference

[Quick start](../README.md#quick-start) · [Operator workflows](workflows.md) · [Schemas and readers](architecture.md#evidence-formats) · [Troubleshooting](#results-and-troubleshooting)

## Policy and decision model

Authorize a policy independently of the payload and its supplier. All JSON documents are UTF-8 objects up to 1 MiB. Duplicate keys, extra properties outside the schema, non-finite numbers and floating-point tokens in integer fields are rejected. Use lower-case hexadecimal SHA-256 digests of the **exact file bytes**. Even changing a line ending changes a pin.

[Artifact policy v1](../pqc_migration_tester/schemas/policy-v1.json) models storage. [V2](../pqc_migration_tester/schemas/policy-v2.json) requires `assessment_mode`, either `model-only` or `detached`. For example, this v2 model budgets exactly 4,627 bytes for an ML-DSA-87 signature and 1,024 bytes for the payload.

```json
{
  "schema_version": 2,
  "assessment_mode": "model-only",
  "profile": "firmware-slot",
  "source_algorithm": "Ed25519",
  "target_algorithm": "ML-DSA-87",
  "constraints": {
    "max_signature_bytes": 4627,
    "max_public_key_bytes": 2592,
    "max_verify_p95_ms": 100,
    "serialized_artifact": {"format": "detached", "max_bytes": 5651}
  },
  "requirements": {
    "negative_tests": true,
    "cross_provider_verification": false,
    "independent_implementation": false,
    "legacy_verification": false,
    "target_device_validation": false
  },
  "legacy_policy": {
    "allowed_algorithms": [],
    "allow_new_classical_only_artifacts": false
  }
}
```

- `profile` and optional `target_environment` are 1–96 ASCII characters. Start with a letter or digit. Later characters can also include periods, underscores and hyphens.
- `source_algorithm` declares Ed25519 or ECDSA-P256. The CLI proposes the policy's `target_algorithm` by default. A different `--algorithm` candidate blocks. It never silently changes the target to fit.
- All five `requirements` flags and the two example `legacy_policy` fields are required. Use JSON booleans. A model PASS is possible without detached, legacy or device verification when those checks are outside scope.

## Set the usable capacity

Byte limits are inclusive integers from 1 to 9,007,199,254,740,991. `max_verify_p95_ms` is a positive number up to the same maximum, in milliseconds. Decimal values must round-trip without changing value. Files still have separate [input limits](#inventory-limits).

| Policy field under `constraints` | What to enter |
|---|---|
| `max_signature_bytes` | Usable raw signature slot after reserving headers, alignment and metadata. |
| `max_public_key_bytes` | Separate raw key budget. ML-DSA-87 needs 2,592 bytes. Also set `serialized_public_key.format` and `.max_bytes` for a DER or PEM SPKI limit. |
| `serialized_artifact.max_bytes` | For format `detached`, usable total for payload plus raw signature. Excludes key and metadata. Without this limit the total is outside scope. |
| `max_verify_p95_ms` | Positive verification time limit in milliseconds. By default the local benchmark uses synthetic 1 KiB messages. |

For a 1,024-byte payload, a 5,120-byte slot and a 6,144-byte total, subtract each known reservation **once from every budget that contains it**. Keep the payload intact. ML-DSA-87 needs 4,627 signature bytes, so the maximum payload is the usable total minus 4,627 when the slot also fits.

| Reserved inside slot and total | Usable slot | Usable total | Storage result |
|---:|---:|---:|---|
| 493 B | 4,627 B | 5,651 B | Exact fit, no spare bytes |
| 494 B | 4,626 B | 5,650 B | BLOCKED by 1 byte |
| 512 B | 4,608 B | 5,632 B | BLOCKED by 19 bytes |

`serialized_public_key` and `serialized_artifact` are optional objects. Each needs both `format` and `max_bytes`. Use `container` for an unknown artifact layout. The tool reports **INCONCLUSIVE** for that check. Omitting the total limit leaves it unevaluated. Keep raw and encoded key limits separate.

### Signature storage comparison

| Target | Raw signature | Raw public key | DER SPKI | LF PEM SPKI |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 2,420 | 1,312 | 1,334 | 1,860 |
| ML-DSA-65 | 3,309 | 1,952 | 1,974 | 2,726 |
| ML-DSA-87 | 4,627 | 2,592 | 2,614 | 3,595 |

All sizes are bytes. ML-DSA uses pure mode. See [FIPS 204 Table 2](https://csrc.nist.gov/pubs/fips/204/final) and [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html). HashML-DSA, composite signatures and pre-standard Dilithium are outside these profiles.

## Required checks

| Field under `requirements` | Effect when true |
|---|---|
| `negative_tests` | Requires negative controls including altered inputs, wrong keys and context. Failures in supplied checks still count when false. |
| `cross_provider_verification` | Requires both directions between cryptography and the trusted `--openssl` executable. Omit the option for a single-adapter policy. |
| `independent_implementation` | Requires cross-provider verification in the policy. The shared OpenSSL backend leaves independence inconclusive. |
| `legacy_verification` | Requires an authorized historical artifact, key and signature. |
| `target_device_validation` | Requires matching device evidence. Only the device reading can satisfy the p95 limit. |

### Detached and legacy verification

In v2 detached mode supply the `detached` object. Omit it for model-only. Set `mode` to `pure`, `public_key_sha256` to the authorized canonical DER SPKI digest and `context_hex` to 0–255 public bytes in lowercase hex. Use `""` for an empty context. Supply `--public-key` and `--signature` together. See the [public-vector policy](../pqc_migration_tester/examples/wycheproof-65.json).

For historical verification, include the source in `legacy_policy.allowed_algorithms` (unique classical names). Independently pin `artifact_sha256` and `public_key_sha256` in `legacy_policy.authorization`. Supply `--legacy-key` (canonical DER SPKI) and `--legacy-signature` together. The cryptography adapter checks the same payload with empty context. `allow_new_classical_only_artifacts` controls the explicit classical-only prohibition. Setting it to true cannot satisfy the separate ML-DSA target requirement.

### Target-device evidence

Set `target_environment` to the approved device/configuration ID. Use `--target` only with target validation enabled. Supply an independently authenticated `--trusted-target-sha256` for the whole record. The tool does not contact the device.

| Record | Required bindings |
|---|---|
| [Target v1](../pqc_migration_tester/schemas/target-v1.json) | Model only. Match `artifact_sha256`, `policy_sha256`, `environment`, target `algorithm` and `mode` of `pure`. |
| [Target v2](../pqc_migration_tester/schemas/target-v2.json) | Detached only. Also match `profile`, `signature_sha256`, `public_key_sha256` and `context_hex`. |
| [Target v3](../pqc_migration_tester/schemas/target-v3.json) | Either binding set plus `timing_profile`. All four detached fields travel together for signed inputs. |

Set `schema_version` to the record version. For a bound result, `outcome` maps `valid` to successful verification, `invalid` to BLOCKED, `unsupported` to INCONCLUSIVE and `error` to ERROR. A valid verification still needs `verify_p95_ns` (integer nanoseconds, 1–9,007,199,254,740,991) to satisfy latency. A value above the ceiling blocks.

For [device comparisons](workflows.md#comparing-device-latency), independently review and authenticate the exact records identified by the three SHA-256 fields in `timing_profile`.

| Field | What the record must identify |
|---|---|
| `method_sha256` | Clock and timing boundaries, warm-ups, sample count and p95 estimator |
| `workload_sha256` | Verification operation, exact inputs including key, signature and context, algorithm and mode |
| `environment_sha256` | Device, firmware and OS build, verifier configuration, clock settings and load conditions |

`target-verify-p95` has origin `external` and unit `ns`. Local `verify-p95` has origin `measured` and unit `ns`. A target delta requires compatible report scope, verification coverage and identical profiles. Older evidence supports policy evaluation but cannot supply that profile. Comparisons keep available numeric readings and never extract numbers from prose.

### TLS session policy

The [TLS policy](../pqc_migration_tester/schemas/tls-policy-v1.json) is separate. Set `schema_version` to 1, `service_id` to an approved opaque identifier, `required_protocol` to `TLSv1.3` and `allowed_groups` to a nonempty unique subset of `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. Set `require_server_authentication` explicitly. True requires proof the current session format cannot provide. See [field mapping and scope](workflows.md#map-an-existing-observation).

## Inventory limits

Empty selections or directories, files without public objects, rejected, unreadable or malformed inputs and exceeded limits give **INCONCLUSIVE (2)**. Retry with corrected files or smaller selections. Limits are 128 input paths, 128 directory entries in total, 128 files, 128 blocks, 1 MiB per file, 8 MiB total and 128 KiB per DER object. Oversized directories are omitted. If JSON would exceed 1 MiB, only an empty inventory with the output limit is returned. Counts describe the records included.

## Artifact and provider limits

The payload limit is 64 MiB. Each detached or legacy key and signature file is limited to 8 KiB. Use trusted local regular files. An oversized artifact or invalid policy is invalid input, distinct from partial discovery. Sequential provider work shares a 120-second command budget. In-process deadline checks are cooperative. Standalone calls have a 30-second ceiling and a 32 KiB stdout limit.

## Results and troubleshooting

Read the [exit code](../README.md#results-and-troubleshooting), scope and leading finding together. For competing artifact findings the order is ERROR, BLOCKED, INCONCLUSIVE, PASS. An execution or publication failure can leave no JSON. Invalid input stops the command before a decision.

| Observation | Likely cause | Correct and verify |
|---|---|---|
| `FR-04 raw-signature`, 531 bytes excess | A 4,096-byte slot cannot hold ML-DSA-87 | Review the allocation and total. Repeat with measured usable limits. |
| `FR-05 detached-signature`, INCONCLUSIVE | Both files missing or required provider unavailable | Obtain both inputs from the release owner. Check the selected providers and retry. |
| `target-verification`, INCONCLUSIVE | Proof missing or bound to other bytes | Confirm the pin, policy bytes, artifact and environment with the device owner. |
| `timing`, INCONCLUSIVE | OS build, CPU identity or benchmark metadata differs or is incomplete | Compare functional outcomes separately. Collect matched measurements. |
| `discover` reports skipped files or incomplete coverage | Permissions, wrong format or limits | Review local paths privately, correct exports, split selections and account for every file. |
| CLI reports incompatible ASN.1 support | Incompatible cryptography installation | Reinstall the locked requirements in a clean environment and repeat discovery. |
| ERROR during report publication | Missing hard-link support or insufficient permissions | Use a private local directory on a compatible filesystem with a fresh name. |
| Invalid input (4) | Existing output, wrong schema, unknown field, quoted number, missing option pair or malformed digest | Check `python -m migration assess --help` and the linked schema. Correct the copy and obtain approval again. |

Use [security guidance](../SECURITY.md) before sharing diagnostics. Do not edit historical evidence to make it comparable.
