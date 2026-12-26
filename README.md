# PQC Migration Tester

An offline command-line tool for PKI administrators, release engineers and security teams planning a post-quantum migration. Inventory public keys, check whether a signature fits a firmware slot, verify a signed release, or compare providers before an upgrade.

**A PASS applies only to the selected checks.** A complete inventory can contain classical keys. Local tests cannot approve a device, authenticate an entire service or certify a deployment. Both provider interfaces use OpenSSL.

[Try the example](#quick-start) · [Storage calculator](https://balint-kocsis.github.io/PQC-Migration-Tester/) · [Run from a checkout](#run-from-a-checkout) · [Inventory public files](#inventory-selected-public-files) · [Security policy](SECURITY.md)

**Published release** · [Alpha 0.1.0a1](https://github.com/balint-kocsis/PQC-Migration-Tester/releases/tag/v0.1.0-alpha.1). This guide covers the current source checkout. For a released wheel, use the guide at its release tag.

## Choose a workflow

| You have | Command and automatic checks | You provide or decide |
|---|---|---|
| A new installation | [`doctor`](#quick-start) probes local signature profiles | Verify the software and provider provenance |
| Public exports from a PKI or device | [`discover`](docs/workflows.md#inventory-selected-public-files) groups algorithms, key sizes, roles and review findings | Select files and confirm ownership, trust and use |
| A firmware image | [`assess`](docs/workflows.md#test-your-own-software-or-firmware) checks storage and latency | Review usable capacity, overhead and device requirements |
| A signed release | [`assess`](docs/workflows.md#verify-a-signed-file) verifies detached ML-DSA | Authorize the signer, payload scope and context |
| Two provider interfaces | [`interoperability`](docs/workflows.md#provider-interoperability) tests signatures or ML-KEM in both directions | Choose the profile and trusted executable |
| Before and after reports | [`compare`](docs/workflows.md#interpreting-provider-upgrades) checks coverage, behavior and comparable timing | Authenticate both reports and decide acceptable changes |
| Target measurements | [`assess` and `compare`](docs/workflows.md#comparing-device-latency) separate device p95 from local timing | Validate the measurement conditions and evidence |
| A recorded TLS connection | [`assess`](docs/workflows.md#assess-one-recorded-tls-session) checks one negotiated protocol and group | Authenticate the record, service mapping and freshness |
| A CI job | [`assess` with JSON](docs/workflows.md#gate-a-ci-job) returns a scoped decision | Enforce the exit code and protect the report |

## Quick start

Use **64-bit x86 CPython 3.11–3.14**. CI covers Ubuntu 24.04 and Windows Server 2025. Windows 11 is also tested locally. Use a private working directory and [pip 22.3 or later](https://pip.pypa.io/en/stable/topics/python-option/) on the host. The examples call it with `python`. Use `python3` if needed on Linux.

<a name="validated-environments-and-installation"></a>
<a name="prepare-a-wheelhouse"></a>

### Offline wheel installation

Start outside the checkout with a [prepared wheelhouse](docs/development.md#prepare-a-wheelhouse) for your platform and interpreter. Authenticate both lock files independently. In Bash or PowerShell, create a **new** environment and stop if any installation command fails.

```text
python -m venv --without-pip .venv
python -m pip --python .venv install --no-index --no-cache-dir --require-hashes --only-binary=:all: --find-links wheelhouse -r wheelhouse/requirements.txt -r wheelhouse/application.txt
python -m pip --python .venv check
```

### Run from a checkout

Alternatively, clone the [source](https://github.com/balint-kocsis/PQC-Migration-Tester) and select the independently verified revision with `git switch --detach COMMIT_SHA`. Start at the repository root. This path downloads pinned runtime wheels. For development, use [the development lock](docs/development.md#development-checks).

```text
python -m venv --without-pip .venv
python -m pip --python .venv install --require-hashes --only-binary=:all: -r requirements.txt
python -m pip --python .venv check
```

Both installations support the commands below. The wheel also installs `pqc-migration-tester` with the same arguments as `python -m migration`. No separate OpenSSL executable is needed here.

### Bash

```bash
source .venv/bin/activate
python -m migration doctor
status=0
python -m migration assess --example local-4096 || status=$?
test "$status" -eq 1
python -m migration assess --example local-5120
```

### PowerShell

```powershell
$python = ".\.venv\Scripts\python.exe"
& $python -m migration doctor
if ($LASTEXITCODE -ne 0) { throw "Provider check failed" }
& $python -m migration assess --example local-4096
if ($LASTEXITCODE -ne 1) { throw "Expected a blocked slot" }
& $python -m migration assess --example local-5120
```

### Read the result

Expect `PASS  doctor` (0) with provider versions and profiles. The two examples keep the 1,024-byte synthetic payload and ML-DSA-87 signature fixed. A raw signature needs 4,627 bytes.

| Example | Expected result | What to do |
|---|---|---|
| `local-4096` | BLOCKED (1), 531 bytes short | Increase both the slot and the total budget |
| `local-5120` | PASS (0), 493 bytes free | Subtract metadata and test the actual device |

These results assume the local controls pass and verification p95 stays within 100 ms. The examples model detached storage. They do not authenticate the sample.

## Results and troubleshooting

| Exit | Result | Response |
|---:|---|---|
| 0 | PASS | Review what was covered and what remains outside scope |
| 1 | BLOCKED | Correct a known violation and repeat the check |
| 2 | INCONCLUSIVE | Supply missing, trusted or comparable evidence |
| 3 | ERROR | Investigate execution, resources or report publication |
| 4 | Invalid input | Correct the command, paths or document before retrying |

Use `--output -` for JSON on stdout and the summary on stderr, or `--output report.json` for a **new** private file. A failed command may produce no report. Check the exit code first. See [findings and fixes](docs/reference.md#results-and-troubleshooting).

## Documentation
<a name="running-the-cli"></a><a name="review-public-files-locally"></a><a name="inventory-selected-public-files"></a>
<a name="verify-a-signed-file"></a><a name="test-ml-kem-key-establishment"></a><a name="interpreting-provider-upgrades"></a>
<a name="test-your-own-software-or-firmware"></a><a name="reproduce-a-firmware-migration"></a><a name="assess-one-recorded-tls-session"></a><a name="comparing-device-latency"></a>

**[Operator workflows](docs/workflows.md)** · [Inventory](docs/workflows.md#inventory-selected-public-files) · [Firmware](docs/workflows.md#test-your-own-software-or-firmware) · [Signed files](docs/workflows.md#verify-a-signed-file) · [Provider upgrades](docs/workflows.md#interpreting-provider-upgrades)

<a name="algorithms-and-standards"></a><a name="signature-storage-comparison"></a><a name="policy-and-decision-model"></a><a name="strict-assessment"></a><a name="example-finding"></a>

**[Configuration](docs/reference.md)** · [Storage sizes](docs/reference.md#signature-storage-comparison) · [Required checks](docs/reference.md#required-checks) · [Target evidence](docs/reference.md#target-device-evidence)

<a name="architecture"></a><a name="assessment-workflow"></a><a name="scope"></a><a name="provider-api"></a>
<a name="assessment-output-and-evidence-enrichment"></a><a name="evidence-enrichment"></a><a name="assessing-a-migration-in-python"></a><a name="running-the-regression-api"></a>

**[Architecture](docs/architecture.md)** · [Data flow](docs/architecture.md#assessment-workflow) · [Provider API](docs/architecture.md#provider-api) · [Schemas and readers](docs/architecture.md#evidence-formats)

<a name="functional-requirements"></a><a name="quality-and-release-acceptance"></a><a name="development-checks"></a><a name="test-methodology"></a><a name="references"></a>

**[Development](docs/development.md)** · [Validation](docs/development.md#development-checks) · [Contributions](docs/development.md#contribution-guidelines) · [Standards](docs/development.md#standards-and-references)

<a name="security-architecture"></a>

**[Security and privacy](SECURITY.md)** · The CLI reads selected local files. It does not scan networks, contact services, execute payloads or upload data. Keep inputs, temporary files and reports in trusted private directories. Authorize policies, signer keys and evidence through independent channels.

The [security policy](SECURITY.md) describes owner review and branch controls. Original project code and documentation are licensed under [Apache-2.0](LICENSE). The vector data has [separate notices](pqc_migration_tester/vectors/README.md). See [Contributing](CONTRIBUTING.md) for feedback and change requests.
