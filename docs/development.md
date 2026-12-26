# Installation, development and validation

[Quick start](../README.md#quick-start) · [Architecture](architecture.md) · [Security](../SECURITY.md)

## Validated environments and installation

CI runs on x86-64 Ubuntu 24.04 and Windows Server 2025 with CPython 3.11, 3.12, 3.13 and 3.14. Standalone checks use Python 3.13, OpenSSL 3.5.10 on Ubuntu and the Git for Windows CLI on Windows. Local Windows 11 checks use Python 3.13.14 and OpenSSL 4.1.0. No macOS or ARM64 coverage is claimed.

The [project metadata](../pyproject.toml) pins cryptography 51.0.1 and jsonschema 4.26.0. The Python SSL module, cryptography wheel and standalone executable can use different OpenSSL builds. Check the actual versions with `doctor` and an explicitly selected `--openssl` path. A separate executable is optional for single-adapter signature checks.

## Prepare a wheelhouse

For a release install, authenticate the release commit and verify the wheel with `gh attestation verify pqc_migration_tester-0.1.0a1-py3-none-any.whl --repo balint-kocsis/PQC-Migration-Tester --source-digest COMMIT_SHA`. Use the full approved commit ID. Put the verified wheel and authenticated `application.txt` and `requirements.txt` in an empty `wheelhouse`. Fetch runtime wheels with `python -m pip download --only-binary=:all: --require-hashes -r wheelhouse/requirements.txt -d wheelhouse` before going offline.

### Build from source

Start in a reviewed checkout on a connected build host with the destination OS, architecture and Python version. Use a new build environment and empty wheelhouse. Use [host pip 22.3+](https://pip.pypa.io/en/stable/topics/python-option/) and stop on any error. The commands work in Bash and PowerShell.

```text
python -m venv --without-pip .venv-build
python -m pip --python .venv-build install --require-hashes --only-binary=:all: -r requirements-dev.txt
python -m pip --python .venv-build wheel --no-index --no-build-isolation --no-deps --wheel-dir wheelhouse .
python -m pip download --only-binary=:all: --require-hashes -r requirements.txt -d wheelhouse
python -c "from pathlib import Path
import hashlib, shutil, tomllib
d = Path('wheelhouse')
shutil.copy('requirements.txt', d)
version = tomllib.loads(Path('pyproject.toml').read_text(encoding='utf-8'))['project']['version']
wheel, = d.glob('pqc_migration_tester-*.whl')
if wheel.name != 'pqc_migration_tester-' + version + '-py3-none-any.whl':
    raise SystemExit('Unexpected wheel')
digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
(d / 'application.txt').write_text('pqc-migration-tester==' + version + ' --hash=sha256:' + digest + '\n', encoding='ascii')"
```

The wheelhouse contains the application wheel, runtime wheels and two lock files. The digest identifies the build output. It does not identify its publisher. Transfer the directory through an authorized channel and authenticate the locks independently before [installing offline](../README.md#offline-wheel-installation). Keep build tools out of the runtime environment.

## Development checks

Use a fresh checkout. Follow [source installation](../README.md#run-from-a-checkout) with [requirements-dev.txt](../requirements-dev.txt) in place of [requirements.txt](../requirements.txt). Activate that environment or invoke its interpreter directly. For local standalone tests set the environment variable `PQC_TEST_OPENSSL` to a trusted absolute CLI path. Without it pytest collects the in-process suite and simulated failures. The two audits contact the advisory service separately from offline assessment.

```text
python -m ruff format --check .
python -m ruff check .
python -m mypy
python -m pytest -q
python -m pip_audit --strict --require-hashes --disable-pip -r requirements.txt -f cyclonedx-json -o runtime.cdx.json
python -m pip_audit --strict --require-hashes --disable-pip -r requirements-dev.txt -f cyclonedx-json -o dev.cdx.json
```

[CI](../.github/workflows/ci.yml) builds the source archive, builds a wheel from it, [checks packaged files and licensing](../tests/check_dist.py), verifies the wheel digest and checks offline installation outside the checkout with [the launcher tests](../tests/check_wheel.py). It exercises Bash on Linux and PowerShell on Windows, audits active pins, checks dependency inventories, inventories licenses and scans Git history for secrets. The dependency SBOMs exclude the application, interpreter, system libraries and separate OpenSSL CLI.

### Test methodology

The [pinned suites](../pqc_migration_tester/vectors/README.md) contain 45 ACVP and 15 Wycheproof signature cases across five profiles. Verification includes both valid and invalid inputs. Each supported ML-KEM profile has ten ACVP public-key checks. Generated controls use disposable material. Reproduce the storage, upgrade and device examples with the development environment.

```text
python -m pytest -q tests/test_cli.py::test_firmware_migration tests/test_cli.py::test_provider_upgrade tests/test_target_timing.py
```

Expect three passing tests. The firmware test covers the small slot, a corrected allocation and verification of the stored bytes. The upgrade test changes provider metadata in synthetic reports. The timing test controls both local and target readings without depending on wall-clock speed.

## Contribution guidelines

Follow the [contribution requirements](../CONTRIBUTING.md). Scope each change to one behavior. Start with a failing acceptance case, use public or synthetic inputs and keep existing controls intact. Update the operator example and applicable schema when behavior changes. Review lock changes and vector provenance separately. Include tested versions, actual commands, expected failures, skipped checks and remaining limitations in the pull request. Report vulnerabilities [privately](../SECURITY.md).

### Requirements and acceptance evidence

| Contract | What to verify | Representative tests |
|---|---|---|
| FR-01, FR-10–12 · SEC-05/10 · AC-04/06 | Bounded local inputs, unchanged bytes, CLI scope, authenticated external evidence and validated private output | [CLI](../tests/test_cli.py), [inventory](../tests/test_inventory.py), [TLS](../tests/test_tls.py) |
| FR-02/03/05–07 · SEC-01–04/06–08 · AC-01/02/05 | Explicit providers, sizes, both directions, vectors, shared backend limits, cleanup and failure handling | [Adapters](../tests/test_adapters.py), [providers](../tests/test_providers.py), [KEM](../tests/test_kem.py) |
| FR-04/08 · SEC-08/09 · AC-03/09 | Storage and time budgets, historical authorization, signer and device bindings, decision precedence | [Policy](../tests/test_policy.py), [detached](../tests/test_detached.py) |
| FR-09 · SEC-09/12 · AC-06/09 | Authenticated comparisons, capabilities and compatible timing only | [Regression](../tests/test_regression.py), [target timing](../tests/test_target_timing.py) |
| SEC-11/12 · AC-07/08/10 | OS matrix, pinned inputs, advisory and secret scans, traceability, documented exceptions and limits | CI results, dependency inventories and [wheel checks](../tests/check_wheel.py) |

## Standards and references

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) specify ML-KEM and ML-DSA. [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) covers KEM use.
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) and [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935.html) cover certificate and public-key formats.
- [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) and [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) specify TLS 1.3 and hybrid groups. See the [negotiation field mapping](workflows.md#map-an-existing-observation).
- [OpenSSL pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/), [cryptography](https://cryptography.io/en/51.0.1/) and [NIST SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final) cover provider behavior and secure development.
