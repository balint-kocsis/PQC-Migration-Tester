# PQC Migration Tester

Can a 4 KiB firmware slot hold an ML-DSA-87 signature? The raw signature needs 4,627 bytes, leaving a **531-byte shortfall** before metadata.

PQC Migration Tester is a local Python CLI for checking a proposed move from classical signatures to pure ML-DSA. It evaluates storage and verification requirements, verifies detached signatures and compares provider behavior across runs.

[Try the example](#quick-start) · [Storage calculator](https://balint-kocsis.github.io/PQC-Migration-Tester/) · [Run from a checkout](#run-from-a-checkout) · [Inventory public files](#inventory-selected-public-files) · [Security policy](SECURITY.md)

**[Alpha 0.1.0a1](https://github.com/balint-kocsis/PQC-Migration-Tester/releases/tag/v0.1.0-alpha.1).** An assessment PASS covers the selected policy. An inventory PASS covers the selected files. Device acceptance needs separate evidence. Both adapters use OpenSSL and cannot establish implementation independence.

## Quick start

Try the packaged 1 KiB synthetic sample. In Bash or PowerShell, start from a [reviewed source checkout](#run-from-a-checkout) and run these commands individually in the activated environment. Check each exit with `echo $?` in Bash or `$LASTEXITCODE` in PowerShell.

```text
python migration.py doctor                        # PASS (0)
python migration.py assess --example local-4096  # BLOCKED (1)
python migration.py assess --example local-5120  # PASS (0)
```

The second allocation leaves 493 bytes free. [Check overhead and test the actual device](#read-the-result) before relying on that margin.

### Offline wheel installation

Use CPython 3.11–3.14 and [pip 22.3 or later](https://pip.pypa.io/en/stable/topics/python-option/). Start in a private directory with a [prepared wheelhouse](#prepare-a-wheelhouse) for this OS and Python version. Verify the two lock files through a trusted channel. Install offline in Bash or PowerShell.

```text
python -m venv --without-pip "wheel env"
python -m pip --python "wheel env" install --no-index --no-cache-dir --require-hashes --only-binary=:all: --find-links wheelhouse -r wheelhouse/requirements.txt -r wheelhouse/application.txt
python -m pip --python "wheel env" check
```

### Bash

```bash
source "wheel env/bin/activate"
pqc-migration-tester doctor
status=0
pqc-migration-tester assess --example local-4096 || status=$?
test "$status" -eq 1
pqc-migration-tester assess --example local-5120
```

### PowerShell

```powershell
$tool = ".\wheel env\Scripts\pqc-migration-tester.exe"
& $tool doctor
if ($LASTEXITCODE -ne 0) { throw "Provider check failed" }
& $tool assess --example local-4096
if ($LASTEXITCODE -ne 1) { throw "Expected a blocked slot" }
& $tool assess --example local-5120
```

### Read the result

The [local policies](pqc_migration_tester/examples) model **detached storage**. A 1,024-byte payload plus a 4,627-byte raw signature needs 5,651 bytes. Each total budget is the payload size plus the slot. The 2,592-byte raw public key has a separate budget. Margin equals slot size minus signature size.

| Example | Slot (bytes) | Total budget (bytes) | Margin (bytes) | Expected result and exit | Next action |
|---|---:|---:|---:|---|---|
| `local-4096` | 4,096 | 5,120 | −531 | BLOCKED (1) | Increase the slot and total allocation. |
| `local-4626` | 4,626 | 5,650 | −1 | BLOCKED (1) | Add at least 1 byte before overhead. |
| `local-4627` | 4,627 | 5,651 | 0 | PASS (0) | Budget separately for encoding and metadata. |
| `local-5120` | 5,120 | 6,144 | +493 | PASS (0) | Measure the actual container and test the device. |

Zero margin excludes all overhead. Expected exits assume the cryptography adapter, pinned vectors, negative controls and local verification p95 limit of 100 ms pass. These local policies require no legacy, cross-provider, independent implementation or device evidence. A local PASS cannot establish bootloader compatibility. Use `--output -` for JSON on stdout and diagnostics on stderr. The installed command also accepts the documented arguments for `python migration.py`.

## Assessment workflow

This flow applies to `assess`. The [architecture](#architecture) below shows how the other commands produce their reports.

```mermaid
flowchart TD
 A["Validate policy and read-only inputs"] --> B["Probe selected providers"]
 B --> C["Run vectors, verification controls and local measurements"]
 C --> S["Verify detached and legacy signatures when requested"]
 S --> D["Evaluate budgets, authorizations and target evidence"]
 D --> E["Enrich findings and validate report"]
 E --> F["PASS / BLOCKED / INCONCLUSIVE / ERROR"]
```

Invalid input stops the command before assessment. See [SECURITY.md](SECURITY.md) for directory permissions, trust boundaries and provider isolation.

### Scope

| In scope | Out of scope |
|---|---|
| Inventory of selected local public certificates and keys | Machine scans, native stores, TLS probes and dependency analysis |
| Digital signature migration and serialization | Network discovery and general encryption |
| ML-KEM key establishment interoperability | Protocol negotiation, authentication and production key exchange |
| Software and firmware artifact constraints | Arbitrary firmware parsing or deployment |
| Provider interoperability and regression | Production key management, HSM administration |
| Legacy verification policy and CI evidence | Custom cryptography, AI decisions, cloud services |
| Local performance measurements | Side-channel or physical security certification |

### Reproduce a firmware migration

Run `python -m pytest -q -s tests/test_cli.py::test_firmware_migration` in the development environment. The test signs a synthetic 1,024-byte payload with a disposable ML-DSA-87 key and checks a detached layout. The [case](tests/test_cli.py) keeps the algorithm, payload, 2,592-byte raw key budget and local verification requirements fixed.

| Allocation | Signature slot | Payload plus slot | Result |
|---|---:|---:|---|
| Original | 4,096 B | 5,120 B | BLOCKED by 531 B on both limits |
| Corrected | 5,120 B | 6,144 B | PASS with 493 B free on both limits |

The test writes the 4,627-byte signature into the larger slot and verifies the stored bytes. Changing the policy makes the old baseline incomparable. Two corrected runs compare successfully. A simulated provider upgrade that loses Ed25519 then blocks comparison even though ML-DSA-87 still works.

This synthetic case isolates storage. The generous test latency ceiling avoids gating on host load. Container metadata, device acceptance and target latency need separate evidence. For the other two parameter sets, run `python -m pytest -q tests/test_policy.py -k storage` against the [4,096-byte fixture](tests/fixtures/storage-v1.json).

## Architecture

`migration.py` routes five commands. Each command validates its own report before displaying the result or writing JSON. Only `assess` evaluates a migration policy.

```mermaid
flowchart TD
 CLI["Python CLI · migration.py"] --> D["discover"]
 CLI --> A["assess"]
 CLI --> C["compare"]
 CLI --> P["doctor / interoperability"]
 D -->|Public files| IV["Inventory v1"]
 A -->|Migration policy| EV["Evidence v2"]
 C -->|Saved runs| EV
 P -->|Signatures| EV
 P -->|ML-KEM| KV["KEM v1"]
 IV --> O["Terminal, optional JSON and exit code"]
 EV --> O
 KV --> O
```

`doctor` runs signature self-tests by default. Select an ML-KEM profile with `--algorithm` to test key establishment instead. `interoperability` requires an explicit algorithm and both provider interfaces, and checks both directions.

`compare` reads two distinct runs of the same kind and scope without probing providers. It accepts assessment reports or interoperability reports. Inventory and doctor results cannot serve as regression baselines. ML-KEM comparisons cover functional outcomes only.

| Module | Responsibility |
|---|---|
| migration.py | CLI, validation, orchestration and evidence serialization |
| pqc_migration_tester/inventory.py | Selected public object parsing, identities, coverage and review findings |
| pqc_migration_tester/kem.py | ML-KEM exchanges, public key checks and comparison |
| providers.py | Capability discovery, sign/verify, public-key serialization, provider identity |
| regression.py | Known-answer and negative tests, bidirectional interoperability, benchmarking and baseline comparison |
| policy.py | Deterministic assessment of supplied evidence without cryptographic operations or external I/O |

The adapters keep disposable signing handles local to their issuer. Cross-provider checks transfer signatures and public verification material. The CLI assembles typed evidence, applies local references and validates JSON before publication.

### Provider API

Use `CryptographyProvider()` or `OpenSSLProvider(Path(...))` from `providers.py`. Supply a trusted absolute path to the standalone OpenSSL 3.5+ executable. Call `metadata()` for version information and live self-tests. Request an exact profile with `capability_for(algorithm)`. Both interfaces use OpenSSL and share cryptography public-key codecs.

| Algorithm | Mode | Signature | Context |
|---|---|---|---|
| Ed25519 | pure | 64 raw bytes | Empty |
| ECDSA-P256 | sha256-der | DER-encoded ECDSA with SHA-256 | Empty |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | pure | Raw FIPS 204 signature | 0–255 public bytes |

The OpenSSL 3.x CLI adapter rejects empty Ed25519 and ML-DSA messages with `UnsupportedOperation` because of the one-shot input buffer limitation in `pkeyutl`. The cryptography adapter and OpenSSL 4.1.0 CLI verified the empty-message Ed25519 reference case.

Pass original message bytes and an explicit `context=` to signing and verification. Keep the disposable signing handle with the issuing adapter. Verification returns `False` for invalid signatures. Catch `UnsupportedOperation` before its parent `ProviderError` to distinguish unsupported profiles from execution errors. Invalid key inputs raise `ValueError`.

Measure raw and serialized sizes separately with `len(adapter.export_public_key(public, encoding))`. The `raw` format uses uncompressed X9.62 points for P-256 (compressed points also accepted on input). The `der` and `pem` formats require canonical SubjectPublicKeyInfo encodings, including LF line endings for PEM.

## Validated environments and installation

| x86-64 environment | CPython versions tested | Standalone OpenSSL tested with Python 3.13 |
|---|---|---|
| Ubuntu 24.04 CI | 3.11.18, 3.12.16, 3.13.18, 3.14.10 | 3.5.10 |
| Windows Server 2025 CI | 3.11.9, 3.12.10, 3.13.17, 3.14.11 | 4.1.0 |
| Windows 11 local | 3.13.14 | 4.1.0 |

The cryptography 51.0.1 wheels reported OpenSSL 4.1.1. Python's `ssl` module and the standalone CLI can use different versions. Run `doctor` to check the installed adapters. The standalone executable is optional for single-adapter policies and required for interoperability. No macOS or ARM64 results are available.

### Prepare a wheelhouse

For a release install, authenticate the release commit and verify the wheel with `gh attestation verify pqc_migration_tester-0.1.0a1-py3-none-any.whl --repo balint-kocsis/PQC-Migration-Tester --source-digest COMMIT_SHA`. Use the full approved commit ID. Put the verified wheel and authenticated `application.txt` and `requirements.txt` in an empty `wheelhouse`. Fetch runtime wheels with `python -m pip download --only-binary=:all: --require-hashes -r wheelhouse/requirements.txt -d wheelhouse` before going offline.

To build your own wheel from the reviewed checkout, use a fresh development environment and an empty wheelhouse. These commands work in Bash and PowerShell. Network access is needed for dependency retrieval. The build uses the hash-locked development tools offline.

```text
python -m venv --without-pip .venv-build
python -m pip --python .venv-build install --require-hashes --only-binary=:all: -r requirements-dev.txt
python -m pip --python .venv-build wheel --no-index --no-build-isolation --no-deps --wheel-dir wheelhouse .
python -m pip download --only-binary=:all: --require-hashes -r requirements.txt -d wheelhouse
python -c "from pathlib import Path; import hashlib, shutil, sys; d=Path('wheelhouse'); shutil.copy('requirements.txt',d); w,=d.glob('pqc_migration_tester-*.whl'); w.name=='pqc_migration_tester-0.1.0a1-py3-none-any.whl' or sys.exit('Unexpected wheel'); (d/'application.txt').write_text('pqc-migration-tester==0.1.0a1 --hash=sha256:'+hashlib.sha256(w.read_bytes()).hexdigest()+'\n', encoding='ascii')"
```

Transfer the wheelhouse and authenticate the locks independently. A locally computed hash binds the build output but cannot identify its publisher. For another platform, retain the exact application wheel and its lock and download matching runtime wheels on that platform. Development tools stay outside the runtime installation.

### Run from a checkout

Clone the [source](https://github.com/balint-kocsis/PQC-Migration-Tester) and check out an independently verified commit with `git switch --detach COMMIT_SHA`. Start in that checkout with CPython 3.11–3.14 and [pip 22.3 or later](https://pip.pypa.io/en/stable/topics/python-option/). Use a new directory for the virtual environment. For development, substitute `requirements-dev.txt` in the install command. That lock includes the runtime packages and development tools.

```bash
python -m venv --without-pip .venv
python -m pip --python .venv install --require-hashes --only-binary=:all: -r requirements.txt
python -m pip --python .venv check
source .venv/bin/activate  # In Windows PowerShell use .\.venv\Scripts\Activate.ps1 instead
python migration.py doctor
```

The host pip installs the verified wheels. The runtime environment contains only the runtime lock. For offline installation, supply `--no-index --find-links` with a verified wheelhouse. Use the commands in the lock headers with uv 0.14.0 to regenerate the locks, then review and audit changes.

### Development checks

Set `PQC_TEST_OPENSSL` to the trusted absolute CLI path before pytest to include standalone tests. Without it, pytest collects the in-process suite and simulated failure cases only. The audits contact the advisory service separately from offline assessment.

```bash
python -m ruff format --check .
python -m ruff check .
python -m mypy
python -m pytest -q -s
python -m pip_audit --strict --require-hashes --disable-pip -r requirements.txt -f cyclonedx-json -o runtime.cdx.json
python -m pip_audit --strict --require-hashes --disable-pip -r requirements-dev.txt -f cyclonedx-json -o dev.cdx.json
```

[CI](.github/workflows/ci.yml) builds one wheel, verifies its digest and tests offline installs outside the checkout on Linux and Windows. CI audits each active pin, checks both CycloneDX dependency inventories against installed packages, inventories license metadata and scans Git history for secrets. Download the Python dependency SBOMs from the corresponding workflow run. They exclude the application itself, system libraries, the interpreter and the separately installed OpenSSL executable.

## Algorithms and standards

| Algorithm | Raw public key (B) | Supported signature |
|---|---:|---:|
| Ed25519 | 32 | 64 B |
| ECDSA P-256 | 33 compressed / 65 uncompressed | Variable-length DER |
| ML-DSA-44 | 1312 | 2420 B |
| ML-DSA-65 | 1952 | 3309 B |
| ML-DSA-87 | 2592 | 4627 B |

### Signature storage comparison

```mermaid
xychart-beta
 title "Raw signature storage — bytes"
 x-axis ["Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
 y-axis "Bytes" 0 --> 5000
 bar [64,2420,3309,4627]
 line [4096,4096,4096,4096]
```

The bars show fixed raw signature sizes. The line marks a 4,096-byte allocation. ML-DSA-65 leaves 787 bytes before encoding or metadata. The tool never selects a different algorithm to fit a budget. HashML-DSA, composite signatures and pre-standard Dilithium are outside the supported profiles.

### References
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) — ML-DSA, including applicable errata.
- [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) and [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) — classical signatures.
- [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) — ML-DSA X.509 encoding reference; certificate chain validation is not implied.
- [NIST CSWP 39 Update 1](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) — crypto agility.
- [SP 800-57](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final), [SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final), [SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final) — key management, firmware resilience, secure development.
- [FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final) — provider assurance metadata, not product certification.
- [Wycheproof](https://github.com/C2SP/wycheproof), [ACVP](https://github.com/usnistgov/ACVP) — applicable test vectors and validation methodology.
- [OpenSSL documentation](https://docs.openssl.org/), [Cryptography documentation](https://cryptography.io/en/latest/) — provider interfaces.

## Functional requirements

| ID | Contract |
|---|---|
| FR-01 | Accept local regular files, explicit algorithm, profile and policy; preserve input bytes. |
| FR-02 | Detect actual provider capabilities, version, backend, mode and context. |
| FR-03 | Measure raw and supported serialized key/signature sizes separately. |
| FR-04 | Evaluate explicit storage and latency constraints; unsupported containers remain unknown. |
| FR-05 | Check both directions for the same signature inputs or the selected ML-KEM profile. |
| FR-06 | Distinguish shared backend interface testing from independent implementation testing. |
| FR-07 | Execute applicable pinned positive and negative vectors and record coverage. |
| FR-08 | Verify authorized legacy artifacts using explicit public keys and policy; test keys cannot establish production authenticity. |
| FR-09 | Compare trusted baselines and identify changed behavior, capabilities and comparable performance. |
| FR-10 | Emit schema-valid evidence, finding IDs, requirement IDs and deterministic decisions. |
| FR-11 | Accept target-device evidence only with matching artifact, environment and trusted provenance; otherwise unknown. |
| FR-12 | Provide doctor diagnostics, assess, interoperability, compare and selected-file discovery. |

The tool models detached payloads and signatures. Proprietary container layouts remain inconclusive. Bootloader acceptance requires authenticated external target evidence.

## Running the CLI

Run `pqc-migration-tester --help` or add `--help` after a command. The following commands use the source checkout. Set `OPENSSL` to a trusted absolute executable path for Bash. In PowerShell, pass the quoted path directly.

### Verify a signed file

Use an independently approved [v2 policy](pqc_migration_tester/schemas/policy-v2.json) with `assessment_mode` set to `detached`. It selects the exact `target_algorithm` (ML-DSA-44, ML-DSA-65 or ML-DSA-87), `detached.mode` of `pure`, and `detached.context_hex` (0–255 public bytes as lowercase hex, explicitly `""` for empty). Pin the SHA-256 of the authorized canonical DER SubjectPublicKeyInfo in `detached.public_key_sha256` through a trusted channel. Never authorize a key by hashing a file supplied alongside a signature.

Try this installed example in Bash in a fresh private directory with the wheel environment active. It extracts [public Wycheproof case 3](pqc_migration_tester/vectors/README.md) and the [fixed example policy](pqc_migration_tester/examples/wycheproof-65.json). The example key is for tests only.

```bash
python - <<'PY'
from pathlib import Path
from pqc_migration_tester import RESOURCE_DIR
from regression import vector_cases

case = next(c for c in vector_cases("ML-DSA-65") if c.id == "wycheproof-ML-DSA-65-3")
folder = Path("signed")
folder.mkdir()
(folder / "payload.bin").write_bytes(bytes.fromhex(case.message))
(folder / "signer.der").write_bytes(bytes.fromhex(case.pk))
(folder / "payload.sig").write_bytes(bytes.fromhex(case.signature))
(folder / "policy.json").write_bytes((RESOURCE_DIR / "examples/wycheproof-65.json").read_bytes())
PY
pqc-migration-tester assess signed/payload.bin --policy signed/policy.json --public-key signed/signer.der --signature signed/payload.sig
```

Expect **PASS (0)** when the local controls also pass. The `detached-signature` finding reads “Detached signature verified over the exact payload with the authorized key.” Changing the payload or signature blocks (1) even with ample storage. Omitting both files leaves verification INCONCLUSIVE (2). Supplying only one is invalid input (4).

The cryptography adapter verifies the original bytes with the policy context. Cross-provider policies also require the selected OpenSSL CLI to verify the same input. Only synthetic controls are signed. The evidence records the payload, policy, key and signature digests, public context, parameter set, provider metadata and verification outcomes. A local signature check cannot establish device acceptance.

### Inventory selected public files

Use the public key from the signed-file example above. Each command inventories one file, zero certificates and one unique ML-DSA-65 public key. Expect **PASS (0)** for coverage.

```bash
pqc-migration-tester discover signed/signer.der
pqc-migration-tester discover signed/signer.der --output -
pqc-migration-tester discover signed/signer.der --show-paths
```

Pass one or more local files or directories. A directory selects **all immediate files** in name order. Subdirectories are never traversed. Select only PEM certificates, PEM SPKI public keys, bundles of those blocks, or single DER certificates or SPKIs. Private-key PEM blocks are counted and skipped without decoding their bodies.

The [inventory schema](pqc_migration_tester/schemas/inventory-v1.json) maps opaque file references and block positions to SHA-256 identities of the exact DER certificate and DER SubjectPublicKeyInfo (SPKI). Repeated objects share identities. Use `--show-paths` locally to map references to sanitized paths. JSON goes to stdout with `--output -` or to a new file with `--output inventory.json`. Names, SANs and raw contents are omitted.

Review the subject key, issuer signature and standalone key separately. The report retains algorithm OIDs, public parameters, key usage, extended usage and unfamiliar extension OIDs. It flags classical roles, unknown algorithms and unexpected ML-DSA or ML-KEM parameters and uses. See [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html#section-4), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#section-5) and [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html#section-5). Findings can coexist with complete coverage. Discovery cannot establish active use, TLS negotiation, chain validity or migration readiness.

Empty selections or directories, files without public objects, rejected, unreadable or malformed inputs and exceeded limits give **INCONCLUSIVE (2)**. Retry with corrected files or smaller selections. Limits are 128 input paths, 128 directory entries in total, 128 files, 128 blocks, 1 MiB per file, 8 MiB total and 128 KiB per DER object. Oversized directories are omitted. If JSON would exceed 1 MiB, only an empty inventory with the output limit is returned. Counts describe the records included.

### Test ML-KEM key establishment

Plain `doctor` keeps its signature checks. Select a KEM explicitly to self-test cryptography and, with `--openssl`, the standalone interface. For interoperability set `OPENSSL` to a trusted absolute OpenSSL 3.5+ executable. Run in a private directory with the installed wheel.

```bash
pqc-migration-tester doctor --algorithm ML-KEM-768 --openssl "$OPENSSL"
pqc-migration-tester interoperability --algorithm ML-KEM-768 --providers cryptography openssl --openssl "$OPENSSL" --output kem.json
```

Each recipient generates a disposable key. The other interface encapsulates using its canonical DER SPKI. The recipient decapsulates, and the tool checks agreement in memory. Both roles reverse. Expect **PASS (0)** only with complete evidence. Omit the executable from interoperability to see **INCONCLUSIVE (2)**. Select `ML-KEM-1024` for the same tests at the larger parameter set.

| Profile | Raw public key (B) | DER SPKI (B) | Ciphertext (B) | Shared secret (B) |
|---|---:|---:|---:|---:|
| ML-KEM-768 | 1184 | 1206 | 1088 | 32 |
| ML-KEM-1024 | 1568 | 1590 | 1568 | 32 |

Short and long ciphertexts must be rejected. Python checks through the native API. The CLI adapter checks lengths before starting OpenSSL. A modified full-length ciphertext must return a different 32-byte value through implicit rejection. Recovering the original value blocks (1). An execution exception gives ERROR (3).

The [KEM report](pqc_migration_tester/schemas/kem-v1.json) records the profile, providers, roles, sizes and outcomes. The shared cryptography codec runs ten [pinned ACVP public key checks](pqc_migration_tester/vectors/README.md) per profile. Use `compare` with independently authenticated SHA-256 pins for two distinct interoperability runs of the same profile. The v2 comparison summary covers functional outcomes only. No timing data, payload or signature is needed. The interfaces share OpenSSL and cannot establish implementation independence, TLS compatibility or authentication.

References include [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) Table 3 and Algorithms 18–21, [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final), [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html), [cryptography 51.0.1](https://cryptography.io/en/51.0.1/hazmat/primitives/asymmetric/mlkem/) and [OpenSSL pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/).

### Strict assessment

The separate [strict policy](tests/fixtures/policy-v1.json) uses ML-DSA-65. The following assessment returns INCONCLUSIVE (2) with the opaque fixture because mandatory evidence is missing. Supply a trusted OpenSSL CLI for cross-provider checks, obtain authorized legacy artifact and key digests from the issuer, and collect authenticated target results for the exact policy and payload. The [binding rules](#assessing-a-migration-in-python) describe the required fields. Both available adapters share OpenSSL. Independent implementation evidence remains unavailable with this provider pair, so this strict policy cannot pass.

The final command assumes two previously saved reports and independently authenticated digests in `BASELINE_PIN` and `CURRENT_PIN`.

```bash
python migration.py doctor
python migration.py assess tests/fixtures/storage-v1.json --policy tests/fixtures/policy-v1.json --output assessment.json
python migration.py doctor --openssl "$OPENSSL" --output -
python migration.py interoperability --algorithm ML-DSA-65 --providers cryptography openssl --openssl "$OPENSSL" --output interoperability.json
python migration.py compare baseline.json current.json --trusted-baseline-sha256 "$BASELINE_PIN" --trusted-current-sha256 "$CURRENT_PIN" --output regression.json
```

- `doctor` probes cryptography and, when selected, the CLI. It omits installation paths from terminal and JSON output by default. Use `doctor --show-paths` for local diagnosis. Historical version 1 reports with paths remain readable.
- `assess` uses the authorized policy's explicit ML-DSA target. Pass `--algorithm` to check a proposed release algorithm against that target. Supply `--openssl` when cross-provider verification is required. Version 1 policies and explicit v2 `model-only` policies model storage and run synthetic controls. Both modes retain separate authorized legacy verification.
- Supply `--legacy-key` and `--legacy-signature` together for historical verification. Use `--target` and `--trusted-target-sha256` for device evidence. The policy bindings below apply.
- For signatures, `interoperability` checks both directions, transfers raw/DER/PEM keys and runs the applicable pinned vectors for both interfaces. A missing standalone provider leaves the pair unconfirmed. Size controls and in-process benchmarks use cryptography.
- `compare` takes two distinct assessment or interoperability runs for the same scope. Obtain the lowercase SHA-256 pins independently from a trusted source. Missing or mismatched pins, incomplete size controls and unsupported checks yield INCONCLUSIVE in the absence of a stronger finding. Verification failures and capability losses block comparison. Execution errors take precedence. Only compatible runs yield timing deltas. Timing changes alone have no automatic threshold.

By default the terminal groups repeated advice. Use `--output -` for JSON on stdout and diagnostics on stderr. A file destination must be new, in an existing trusted local directory on a filesystem supporting hard links. Reports are validated before atomic publication. Existing files, links, special files, parent traversal and Windows device or stream paths are rejected. Use private directories and secure shell redirections.

| Exit code | Meaning |
|---:|---|
| 0 | All mandatory requirements for the command passed |
| 1 | Mandatory requirement failed |
| 2 | Inconclusive or missing mandatory evidence |
| 3 | Execution error |
| 4 | Invalid input/configuration |

### Interpreting provider upgrades

For signature runs, `compare` checks authenticated reports against local pinned vectors without probing installed providers. Comparing different assessment modes or signed inputs returns INCONCLUSIVE. Historical v1 assessments are model-only. Three finding IDs explain a provider upgrade. [ML-KEM comparisons](#test-ml-kem-key-establishment) use a separate `kem-comparison` finding.

| Finding ID | What it checks | Example after changing only the measured provider version |
|---|---|---|
| `functional` | Unique verification identities, directions, modes, contexts, vector revisions and expected outcomes | PASS · 2 reports · 27 matched checks |
| `capabilities` | Lost and gained provider profiles | PASS · No profile changes |
| `timing` | Measurement controls, workload, provider and backend versions, and environment | INCONCLUSIVE · Benchmark provider version changed |

This example remains **INCONCLUSIVE (2)** overall. No timing deltas are reported across incompatible measurements. Retain the old evidence and collect two authenticated runs with matching measurement metadata to compare latency. A lost capability still blocks (1), and an execution error takes precedence (3).

Run `python -m pytest -q tests/test_cli.py::test_provider_upgrade` to reproduce the synthetic upgrade. Live commands probe each adapter once and share immutable, hash-checked vector inputs within that command. Each verifier runs its own cases. The next command repeats verification from fresh inputs.

## Policy and decision model

```json
{
  "schema_version": 1,
  "profile": "firmware-signing",
  "source_algorithm": "Ed25519",
  "target_algorithm": "ML-DSA-65",
  "constraints": {
    "max_signature_bytes": 4096,
    "max_public_key_bytes": 2048,
    "max_verify_p95_ms": 5.0
  },
  "requirements": {
    "negative_tests": true,
    "cross_provider_verification": true,
    "independent_implementation": true,
    "legacy_verification": true,
    "target_device_validation": true
  },
  "legacy_policy": {
    "allowed_algorithms": ["Ed25519"],
    "allow_new_classical_only_artifacts": false
  }
}
```

This example deliberately leaves authorization pins and the target environment unspecified. Legacy verification requires both a pinned historical artifact and a pinned public key. An untrusted timestamp cannot establish eligibility. The parser rejects unknown fields, invalid types, non-finite numbers and ambiguous units.

```mermaid
flowchart TD
 A[Evidence] --> B{Execution error?}
 B -->|Yes| E[ERROR]
 B -->|No| C{Mandatory failure?}
 C -->|Yes| F[BLOCKED]
 C -->|No| D{All mandatory evidence valid?}
 D -->|No| G[INCONCLUSIVE]
 D -->|Yes| H[PASS]
```

Only PASS satisfies the scoped gate. The evaluator preserves lower-priority findings. Favorable performance cannot offset a security failure.

### Assessing a migration in Python

Call `migration.assess(policy_bytes, artifact, candidate=algorithm, current=snapshot)` with an operator-authorized policy, the exact payload bytes (up to 64 MiB), the proposed release algorithm and a trusted current `regression.Snapshot`. The caller establishes the source of the policy and run. Never substitute a baseline or a parsed report for a current run. Invalid documents raise `DocumentError`. The pure evaluator returns an `Assessment` with a decision, findings and limitations.

- Set a classical source and one exact pure ML-DSA target. Legacy permissions never override that target. Use `verification_checks(api, api, algorithm)` for the cryptography adapter or `interoperability(api, cli, algorithm)` when cross-provider verification is required. Include participating provider metadata. All supplied checks count toward the decision. Required negatives cover message, signature, truncation, key, encoding and context. Both adapters share OpenSSL, so mandatory independence remains inconclusive.
- Byte limits are inclusive. Raw sizes follow FIPS 204 Table 2. Optional `constraints.serialized_public_key` and `constraints.serialized_artifact` each take `format` and `max_bytes`. Key formats are canonical `der` or LF `pem` SPKI. The `detached` budget covers payload plus raw signature, excluding the key. A `container` budget stays inconclusive.
- The inclusive p95 limit is in milliseconds. Use `benchmark(api, algorithm)` for local 1 KiB in-process timing. Target validation instead requires target p95 in integer nanoseconds. Policy decimals must round-trip without changing their value.
- For historical verification, supply `legacy=LegacySignature(source_algorithm, public_key_der, signature)`. The source must be in `legacy_policy.allowed_algorithms`. Pin `artifact_sha256` and `public_key_sha256` under `legacy_policy.authorization` in the trusted policy. The cryptography adapter verifies the exact payload with the pinned DER SPKI and empty context. Synthetic keys only demonstrate test behavior.
- For detached mode pass `detached=migration.DetachedSignature(public_key_der, signature)`. The Python helper uses cryptography by default. Use the CLI with `--openssl` for both verifiers.
- For required device validation, set `target_environment` to the approved device/configuration identifier. Pass target JSON as `target_bytes` and an independently authenticated SHA-256 pin as `trusted_target_sha256`. The [model-only target](pqc_migration_tester/schemas/target-v1.json) binds the exact artifact and policy bytes, environment, algorithm and mode. The [detached target](pqc_migration_tester/schemas/target-v2.json) additionally binds `profile`, `signature_sha256`, `public_key_sha256` and `context_hex`. Obtain the signed-input result and verification p95 from the actual target. Missing or mismatched proof remains inconclusive. Use lowercase hexadecimal digests. The caller must establish provenance and freshness outside the tool.

## Test methodology

| Test family | Required evidence |
|---|---|
| Positive vectors | Applicable known-answer and valid verification outcomes |
| Negative vectors | Modified message/signature, wrong key/context, truncated or malformed encoding rejected |
| Policy | Unauthorized algorithm, mismatched identifiers, legacy prohibition, missing evidence |
| Serialization | Supported raw/DER/PEM public-key round trips |
| Interoperability | Self-tests and both directions across supported providers |
| Regression | Changed verification behavior, capability loss, baseline mismatch |
| Operational | Offline execution, input immutability, timeout, cleanup, report schema |
| Target environment | Authenticated target-specific evidence when required |

The [pinned suites](pqc_migration_tester/vectors/README.md) include 45 NIST ACVP external pure ML-DSA verification cases and 15 selected Wycheproof cases. Each interface checks 14 valid and 46 invalid cases across the five profiles. The integration suite also checks both transfer directions, including negative controls. Shared OpenSSL and public-key codecs limit the independence of these results.

### Running the regression API

Set `PQC_TEST_OPENSSL` to a trusted absolute CLI path. The following example runs the [pinned public vectors](pqc_migration_tester/vectors/README.md) offline and measures one profile. Repeat with the other algorithm names in the provider table for full coverage.

```python
import os
from pathlib import Path
from providers import CryptographyProvider, OpenSSLProvider
from regression import benchmark, independence, interoperability, verify_vectors

python_api = CryptographyProvider()
cli = OpenSSLProvider(Path(os.environ["PQC_TEST_OPENSSL"]))
print(independence(python_api.metadata(), cli.metadata()))
checks = verify_vectors(python_api) + verify_vectors(cli)
checks += interoperability(python_api, cli, "ML-DSA-65")
print([(check.test_id, check.status) for check in checks])
for adapter in (python_api, cli):
    print(benchmark(adapter, "ML-DSA-65"))
```

Checks distinguish passed, failed, unsupported, skipped and execution-error outcomes. Signing failures leave dependent checks skipped.

The benchmark uses a fixed 1,024-byte message, empty context and `perf_counter_ns`. Each operation uses 20 warm-up calls and 200 measured calls by default. It records median and nearest-rank p95 at one-based rank `ceil(0.95 × samples)`. In-process timings include adapter calls. CLI adapter timings include process startup, temporary files and cleanup. The CLI reports in-process benchmarks only.

Use `compare(baseline, current)` with caller-authenticated `Snapshot(checks, providers, benchmark)` records for the same scope. Supply metadata for every participating provider. Comparison reports changed observations, capability gains and losses, and current-minus-baseline timing deltas. Missing evidence or incompatible runs give an inconclusive comparison. The caller establishes baseline trust and decides which checks are mandatory.

## Security architecture

```mermaid
flowchart TD
 U["Selected files, policies and reports"] --> V["Path, size and format checks"]
 V --> L["Bounded local execution"]
 L -->|When required| P["Provider operations"]
 P -->|Check outcomes| R["Validated report"]
 L -->|Local checks| R
 R --> O["Terminal and optional JSON"]
```

| ID | Mandatory guardrail |
|---|---|
| SEC-01 | Established crypto providers only; no custom primitives. |
| SEC-02 | No production private keys; ephemeral test keys, restricted temporary files and cleanup on error. |
| SEC-03 | No private keys, artifact contents or secrets in reports/logs; no guaranteed Python memory zeroization claim. |
| SEC-04 | No application-initiated network traffic; enforce offline mode externally for untrusted provider processes. |
| SEC-05 | No execution or modification of input artifacts; reject unsafe paths, special files and input/output aliases. |
| SEC-06 | No shell interpretation, arbitrary commands or dynamic provider loading from policy; explicit executable paths and trusted provenance. |
| SEC-07 | Bounded subprocess time, output, concurrency and input size; OS-level isolation for untrusted native code. |
| SEC-08 | No silent algorithm, mode, context or provider fallback. |
| SEC-09 | Missing mandatory evidence fails closed; baseline hash alone does not authenticate provenance. |
| SEC-10 | Strict schemas, sanitized terminal output, atomic report writes and restrictive permissions. |
| SEC-11 | Pinned dependencies and vectors, integrity checks, SBOM, vulnerability and secret scanning, least-privilege CI. |
| SEC-12 | No certification, universal security or unsupported hardware assurance claims. |

Limits are 64 MiB per artifact, 1 MiB per JSON document and 8 KiB per detached or legacy key or signature. [Discovery](#inventory-selected-public-files) has separate collection limits. Sequential provider work shares a 120-second command budget with a 30-second ceiling per external invocation. Deadline checks are cooperative in-process. Use OS isolation for hard CPU, memory, filesystem and network limits. The application performs no network assessment or automatic downloads.

## Assessment output and evidence enrichment

The [versioned contracts](pqc_migration_tester/schemas) use JSON Schema Draft 2020-12. Choose the reader in `migration.py` by command and profile.

| Report | Schema written | Python reader |
|---|---|---|
| `discover` | [Inventory v1](pqc_migration_tester/schemas/inventory-v1.json) | `parse_inventory` |
| ML-KEM `doctor` or `interoperability` | [KEM v1](pqc_migration_tester/schemas/kem-v1.json) | `parse_kem` |
| Signature `doctor` or `interoperability`, `assess` and all `compare` summaries | [Evidence v2](pqc_migration_tester/schemas/evidence-v2.json) | `parse_evidence` |

All three report formats include `tool_version`. Evidence v2 also includes `assessment_mode` (null outside an identified assessment scope). `parse_evidence` still reads [historical v1 reports](pqc_migration_tester/schemas/evidence-v1.json). The readers enforce a 1 MiB UTF-8 input limit, unique keys, finite numbers and integer tokens for integer fields. Schema validation checks document structure only.

Fields depend on the command. Assessment reports include artifact and policy digests, local environment, provider versions, algorithm profiles, test outcomes, vector revisions, measurements, findings, limitations and the decision. Comparison binds the input reports by digest. Reports exclude private keys and payload bytes.

### Evidence enrichment

The CLI uses versioned local references and keeps the highest-priority result for each finding ID. Findings distinguish measured lengths, standardized sizes, calculated storage and external results. Non-passing findings include impact, remediation and a verification step. The tool never authorizes automatic downgrade or deployment.

### Example finding

```json
{
  "finding_id": "raw-signature",
  "requirement_id": "FR-04",
  "severity": "high",
  "status": "BLOCKED",
  "origin": "standardized",
  "observation": "Raw signature slot uses 4627 of 4096 bytes, 531 bytes excess.",
  "reference": "FIPS 204 (2024), Table 2 and section 5",
  "impact": "The ML-DSA-87 signature cannot fit even before encoding.",
  "remediation": "Review the signature region and metadata allocation.",
  "verification": "Recheck the raw limit, serialized footprint and target acceptance."
}
```

Critical severity marks blocked SEC-08 and FR-07 findings. Other non-passing findings are high severity. Passing observations are informational. The decision follows the precedence above.

## Quality and release acceptance

| ID | Acceptance criterion |
|---|---|
| AC-01 | All applicable mandatory vectors produce expected outcomes; no unexpected invalid signature acceptance. |
| AC-02 | All mandatory provider pairs pass; unsupported pairs explicitly reported. |
| AC-03 | All policy decision fixtures match expected outcomes; missing mandatory evidence never passes. |
| AC-04 | Input hash unchanged, no private keys in persistent outputs, no assessment network traffic. |
| AC-05 | Resource limits, malformed inputs and provider failures handled without false passes. |
| AC-06 | JSON schema validation and equivalent evidence yields equivalent decisions. |
| AC-07 | Primary and secondary OS CI matrix passes before claiming support; publish exact Python/provider versions. |
| AC-08 | No unaccepted high/critical dependency findings; documented exceptions and signed release provenance where supported. |
| AC-09 | Reproducible migration case study demonstrates incompatibility, correction and regression protection. |
| AC-10 | Traceability from FR/SEC requirements to tests and evidence; publish skipped tests and limitations. |

The [security policy](SECURITY.md) describes owner review and branch controls. Original project code and documentation are licensed under [Apache-2.0](LICENSE). The vector data has [separate notices](pqc_migration_tester/vectors/README.md). See [Contributing](CONTRIBUTING.md) for feedback and change requests.

Desktop measurements cannot establish firmware, HSM or real-time performance. The checks provide no certification, independent human security review, side-channel assessment or guarantee of vulnerability-free operation. Release provenance and approval require separate verification by the owner.
