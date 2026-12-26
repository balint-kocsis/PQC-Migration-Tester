# Architecture

[Quick start](../README.md) · [Workflows](workflows.md) · [Policy reference](reference.md) · [Development](development.md)

## Assessment workflow

The CLI has five commands. Each run starts with an explicit selection. Provider operations and saved-evidence checks take different paths. The diagram shows successful input validation. Invalid input stops before publication.

```mermaid
flowchart TD
    A["Arguments and local paths"] --> B["Check scope and read bounded inputs"]
    B -->|discover| C["Parse public objects"]
    B -->|doctor or interoperability| D["Exercise selected providers"]
    B -->|artifact assess| E["Validate policy and bind payload"]
    E --> D
    E --> F["Evaluate artifact policy"]
    D -->|artifact controls| F
    B -->|session assess| G["Check TLS pin and scope"]
    B -->|compare| H["Check report pins and scope"]
    C --> V["Validate output against local schema"]
    D -->|provider results| V
    F --> V
    G --> V
    H --> V
    V --> W["Terminal and optional JSON"]
```

[Command dispatch](../migration.py) starts in `main` and `_arguments`. `_validate_paths` checks destinations and selected paths. `_read` checks regular-file identity and size around the read. `_parse` uses installed JSON Schema Draft 2020-12 contracts with strict integer tokens. Document validity alone cannot establish provenance.

| Route | Calls and boundaries |
|---|---|
| `doctor` | `_probe` tests signature profiles. An explicit ML-KEM algorithm selects `kem.run`. No payload is required. |
| `discover` | `_discover` bounds selection and passes file bytes to `inventory.Collection`. `inventory.terminal` renders the validated inventory without rereading files or testing providers. |
| `assess` with an artifact | `_assessment` reads policy, payload and optional proof. `_exercise` obtains fresh checks. `assess` binds inputs, checks supplied signatures and passes authorized evidence to `policy.evaluate`. |
| `assess --service-evidence` | `_service_assessment` validates the TLS policy and session. `tls.evaluate` checks digest, service, source and handshake before interpreting negotiated fields. No provider or endpoint probe occurs. |
| `interoperability` | `_exercise` tests the selected signature pair. `kem.run` exchanges disposable ML-KEM material in both directions for KEM profiles. |
| `compare` | `_compare` validates two reports and checks both digests. Signature coverage is checked against pinned cases and `regression.compare` compares snapshots. `kem.compare` checks functional evidence only. Neither path reruns providers. |

## Module responsibilities

| Module | Responsibility |
|---|---|
| [migration.py](../migration.py) | Argument checks, local I/O, schema dispatch, orchestration, signature findings and report publication |
| [policy.py](../policy.py) | Deterministic storage calculations, mandatory controls, legacy and target bindings, finding severity and decision precedence |
| [providers.py](../providers.py) | Signature adapters, public-key formats, provider identity, resource budgets and bounded OpenSSL execution |
| [regression.py](../regression.py) | Pinned vectors, synthetic controls, interoperability, benchmark metadata and comparison |
| [inventory.py](../pqc_migration_tester/inventory.py) | Certificate and SPKI parsing, identities, occurrences, algorithm roles and review reasons |
| [kem.py](../pqc_migration_tester/kem.py) | ML-KEM self-tests, key checks, exchanges and functional comparison |
| [tls.py](../pqc_migration_tester/tls.py) | Offline evaluation and display of one observed session |

### Artifact decision

```mermaid
flowchart TD
    A["Reviewed policy and exact payload"] --> E["Evaluate all applicable requirements"]
    B["Local provider checks and synthetic benchmark"] --> E
    C["Detached or legacy verification when selected"] --> E
    D["Authenticated target result when required"] --> E
    E --> F{"Highest priority finding"}
    F -->|Execution failure| G["ERROR"]
    F -->|Known violation| H["BLOCKED"]
    F -->|Evidence gap| I["INCONCLUSIVE"]
    F -->|All met| J["PASS"]
```

A target record is external evidence, never a provider test. A device requirement selects device p95 for the policy check. A local benchmark still describes the host. The evaluator preserves lower-priority findings, so resolving a storage failure can expose an outstanding verification requirement.

## Provider API

`CryptographyProvider()` uses the in-process library. `OpenSSLProvider(Path(...))` requires a trusted absolute executable path. `metadata()` tests capabilities. Use `capability_for(algorithm)` to request the exact profile. Both adapters share OpenSSL and public-key codecs.

| Signature profile | Encoding and mode | Public context |
|---|---|---|
| Ed25519 | Pure, 64-byte signature | Empty |
| ECDSA-P256 | SHA-256, DER signature | Empty |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | Pure, raw signature | 0–255 bytes |

Use original message bytes and explicit `context=` for signing disposable test messages and verifying signatures. Keep signing handles with their issuing adapter. Invalid signatures return `False`. Catch `UnsupportedOperation` before `ProviderError`. The OpenSSL 3.x CLI adapter rejects empty Ed25519 and ML-DSA messages. Public-key export supports raw, DER SPKI and LF PEM SPKI. A raw P-256 export uses an uncompressed point.

### Assessing a migration in Python

`migration.assess(policy_bytes, artifact, candidate=algorithm, current=snapshot)` needs trusted current checks and provider metadata. Supply a fresh `regression.Snapshot` for the policy scope. A saved baseline cannot substitute for current execution. Optional inputs are `DetachedSignature`, `LegacySignature`, `target_bytes` and `trusted_target_sha256`. Use the CLI for cross-provider detached verification. Invalid documents raise `DocumentError`. The returned `Assessment` carries a decision, findings and limitations.

### Running the regression API

`regression.verify_vectors` and `regression.interoperability` return checks. `benchmark(adapter, algorithm)` uses a fixed synthetic 1,024-byte message, empty context and `perf_counter_ns`. Defaults are 20 warm-ups and 200 measured calls per operation. It reports the median and nearest-rank p95 at one-based rank `ceil(0.95 × samples)`. Standalone API timings include process startup and temporary files. The CLI reports only in-process benchmarks. `regression.compare` expects two caller-authenticated snapshots. Use the [CLI comparison](workflows.md#interpreting-provider-upgrades) for serialized evidence.

## Evidence formats

Only comparable artifact assessments and interoperability runs can serve as regression inputs. Inventory, TLS session and doctor reports do not establish a regression baseline.

The [package](../pqc_migration_tester/__init__.py) resolves `RESOURCE_DIR` beside its installed code. The wheel includes [schemas](../pqc_migration_tester/schemas), [examples](../pqc_migration_tester/examples) and [pinned vectors and notices](../pqc_migration_tester/vectors/README.md). Python readers in `migration` accept bytes and validate structure. They do not authenticate the document.

| Format | Reader and compatibility |
|---|---|
| [Policy v1](../pqc_migration_tester/schemas/policy-v1.json), [v2](../pqc_migration_tester/schemas/policy-v2.json) | `parse_policy`. Historical v1 means model-only. V2 explicitly selects a mode. |
| [Evidence v1](../pqc_migration_tester/schemas/evidence-v1.json), [v2](../pqc_migration_tester/schemas/evidence-v2.json), [v3](../pqc_migration_tester/schemas/evidence-v3.json) | `parse_evidence`. Signature reports and comparison summaries normally use v2. V3 carries a bound device measurement profile. Older records remain readable. |
| [Target v1–v3](reference.md#target-device-evidence) | Validated within artifact assessment. The operator authenticates the exact record and confirms freshness. |
| [Inventory v1](../pqc_migration_tester/schemas/inventory-v1.json) | `parse_inventory`. Opaque file and block references link to deduplicated objects. |
| [KEM v1](../pqc_migration_tester/schemas/kem-v1.json) | `parse_kem`. Only same-profile interoperability runs support KEM comparison. |
| [TLS policy](../pqc_migration_tester/schemas/tls-policy-v1.json), [session](../pqc_migration_tester/schemas/tls-session-v1.json), [report](../pqc_migration_tester/schemas/tls-report-v1.json) | V1 inputs validated by `_service_assessment`. Read the result with `parse_tls_report`. |

### Report validation and publication

Signature evidence passes through `_enrich` for references, remediation and decision precedence. Each route serializes and validates its own report before `_emit`. Terminal-only runs write no report file. With `--output -` JSON goes to stdout and the summary to stderr. A file destination uses `_publish` to flush and sync a private temporary file, then hard-link it atomically under a **new** name. Existing names stay protected. A validation or publication error may leave no report.

## Trust boundaries

Treat imported JSON, paths and artifacts as untrusted. Independently authorize the policy, signer pins, service scope and evidence source. Review executable provenance and protect the interpreter, schemas, vector resources and temporary directories. The CLI does not isolate native code. Hard resource limits and network isolation belong to the host. Reports can identify assets even without paths. See [security and privacy](../SECURITY.md).
