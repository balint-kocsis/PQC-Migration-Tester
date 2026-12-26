# Operator workflows

[Quick start](../README.md#quick-start) · [Policies and results](reference.md) · [Architecture](architecture.md) · [Security](../SECURITY.md)

Use the Python environment from the quick start. In PowerShell, replace `python` with `& $python` when using the unactivated environment. Commands work in both shells unless marked otherwise. Use a private local working directory, substitute your own paths and choose a **new** output name for every run. Only pass trusted absolute executable paths.

## Inventory selected public files

### Review public files locally

To identify public keys that need migration review, select an exported X.509 certificate or SubjectPublicKeyInfo (SPKI). PEM bundles may contain multiple certificate and public-key blocks. DER files hold one object. For a known public SPKI, first run the [signed example](#try-a-test-only-signed-release).

```text
python -m migration discover signed/signer.der --output -
```

Expect **PASS (0)**, zero certificates, one unique SPKI and `F001#1  standalone-key  ML-DSA-65`. The terminal summarizes the selected files automatically. Read the [Inventory v1 JSON](../pqc_migration_tester/schemas/inventory-v1.json) for all recorded occurrences. Confirm how the owner uses the key before assigning a migration priority.

### Internal PKI and device certificates

For a renewal review, put **only public exports** in `public-exports`, including `device.pem` and `issuer.cer`. If only those two files are authorized, run only the second command.

```text
python -m migration discover public-exports --show-paths
python -m migration discover public-exports/device.pem public-exports/issuer.cer --output inventory.json
```

A directory authorizes the first read of **every eligible immediate file** in name order. Subdirectories are skipped. The narrower run is a new selection with new references. Its success cannot resolve gaps in the folder run. Omit `--show-paths` for sharing. It exposes sanitized local paths in both the terminal and JSON.

For example, two distinct certificates sharing one P-256 key and signed with Ed25519 produce these summary rows.

```text
  subject-key  EC-PUBLIC-KEY secp256r1 256 bits  x2
  issuer-signature  ED25519  x2
```

The unique SPKI count is **one**. Subject keys and issuer signatures count once per distinct certificate. Standalone keys count once per distinct SPKI. Read `F002#3` as block 3 of file 2 in this selection. The summary shows recorded bit lengths or curves, links review reasons to blocks and gives one next action per reason. For a `classical-signature` finding, confirm the signing purpose and plan migration with the signer. Complete coverage can still **PASS (0)** with classical keys.

The terminal shows up to 24 role and algorithm groups, 24 file rows (incomplete first) and 48 block and role rows. It reports omitted row counts. Use JSON for all recorded occurrences. A missing file alongside a valid export gives **INCONCLUSIVE (2)**. Check its path and permissions or select the valid subset for a new run. References are local to each run.

Compare the device's subject key with its issuer's signing algorithm. Coordinate renewal with the CA and test the device trust store. SHA-256 identities cover certificate DER and SPKI DER separately. Discovery records public parameters, usage and unfamiliar OIDs, omitting names, SANs and raw bytes. It neither validates a chain nor establishes active use or TLS negotiation.

Do not supply private keys, PFX/P12, Java keystores, native OpenSSH lines or store paths. Private PEM blocks are skipped but still enter the file buffer. See [limits and partial coverage](reference.md#inventory-limits).

## Test your own software or firmware

Model a read-only payload before changing a bootloader or release layout. You need the actual payload, a reviewed model policy and usable capacities for that layout. Model-only checks do not verify a signature on the file.

### Copy the reviewed templates

Review the [model](../pqc_migration_tester/examples/local-5120.json) and [detached demo](../pqc_migration_tester/examples/wycheproof-65.json). Copy them to a **new** directory. Edit the copies only. The commands below start at the checkout root. For a wheel, replace the first assignment with the corresponding installed path. On Linux, use the matching `python3.X` directory if more than one exists.

| Installation | First assignment |
|---|---|
| Linux wheel, Bash | `examples=(.venv/lib/python*/site-packages/pqc_migration_tester/examples)` |
| Windows wheel, PowerShell | `$examples = ".\.venv\Lib\site-packages\pqc_migration_tester\examples"` |

```bash
examples=pqc_migration_tester/examples
umask 077
mkdir assessment &&
cp "$examples/local-5120.json" assessment/model.json &&
cp "$examples/wycheproof-65.json" assessment/detached.json &&
python -m migration assess "$examples/sample.bin" --policy assessment/model.json
```

```powershell
$examples = ".\pqc_migration_tester\examples"
New-Item -ItemType Directory -Path assessment -ErrorAction Stop
Copy-Item "$examples\local-5120.json" assessment/model.json -ErrorAction Stop
Copy-Item "$examples\wycheproof-65.json" assessment/detached.json -ErrorAction Stop
& $python -m migration assess "$examples\sample.bin" --policy assessment/model.json
```

Expect `PASS  assess  model-only` (0) and `FR-04 raw-signature` with 493 bytes remaining. For your image, set the source and proposed target, [subtract reservations](reference.md#set-the-usable-capacity) and review all evidence requirements first.

```text
python -m migration assess firmware.bin --policy assessment/model.json --output storage.json
```

Check raw key, signature and total storage separately. For a 1,024-byte image and the unchanged example limits, the detached total is 5,651 of 6,144 bytes. A known overflow blocks. Unknown container overhead stays inconclusive. Measure the encoded layout and obtain [device evidence](#comparing-device-latency). The CLI never runs, flashes or signs the image.

## Verify a signed file

Keep signing in your authorized release process. Obtain the exact signed bytes, raw detached ML-DSA signature, canonical DER SPKI and independently reviewed [v2 detached policy](reference.md#detached-and-legacy-verification). Authorize the signer digest and public context through a trusted channel. A key distributed beside a signature cannot authorize itself.

```text
python -m migration assess release.bin --policy approved.json --public-key signer.der --signature release.sig --output release.json
```

Look for `PASS FR-05 detached-signature` or the same finding as the leading observation. Check the overall decision before release review. A changed payload, wrong key or invalid signature blocks. Recover the exact signed inputs from the release authority and repeat. This check covers the supplied bytes and context. It cannot detect an embedded signature or authorize deployment.

### Try a test-only signed release

Use the unmodified `assessment/detached.json` from [the copy step](#copy-the-reviewed-templates). The following commands extract only the public inputs of [Wycheproof case 3](../pqc_migration_tester/vectors/README.md) to a new directory and verify the ML-DSA-65 signature. Never reuse this demo key or pin for a release.

```text
python -c "from pathlib import Path
from regression import vector_cases
case = next(c for c in vector_cases('ML-DSA-65') if c.id == 'wycheproof-ML-DSA-65-3')
folder = Path('signed')
folder.mkdir()
(folder / 'payload.bin').write_bytes(bytes.fromhex(case.message))
(folder / 'signer.der').write_bytes(bytes.fromhex(case.pk))
(folder / 'payload.sig').write_bytes(bytes.fromhex(case.signature))"
python -m migration assess signed/payload.bin --policy assessment/detached.json --public-key signed/signer.der --signature signed/payload.sig
```

Expect **PASS (0)** when the local controls also pass. `FR-05 detached-signature` confirms verification over the exact payload with the authorized key. A changed payload, invalid signature or unauthorized signer blocks (1). Omitting both signature inputs leaves verification INCONCLUSIVE (2). Supplying only one or an invalid policy gives invalid input (4). A policy error identifies the affected schema field when available. Correct the local copy and review it again.

## Provider interoperability

Before changing a library, check that each interface verifies the other's signatures. Set the shell variable `OPENSSL` to an independently verified absolute path to the standalone OpenSSL 3.5+ executable. Use `$OPENSSL` as the variable name in PowerShell. A path to Python's SSL library is unsuitable.

```text
python -m migration doctor --openssl "$OPENSSL"
python -m migration interoperability --algorithm ML-DSA-65 --providers cryptography openssl --openssl "$OPENSSL" --output pair.json
```

Expect **PASS (0)** and 54 verification cases for this pair with complete controls. Review both directions and the pinned positive and negative cases. Missing standalone coverage yields **INCONCLUSIVE (2)**. Verify the executable version and repeat. The two adapters share OpenSSL. Agreement cannot establish independent implementation assurance.

### Test ML-KEM key establishment

Select a KEM explicitly to test key establishment with disposable keys. Use the same trusted `OPENSSL` path as above. Plain `doctor` checks signature profiles.

```bash
python -m migration doctor --algorithm ML-KEM-768 --openssl "$OPENSSL"
python -m migration interoperability --algorithm ML-KEM-768 --providers cryptography openssl --openssl "$OPENSSL" --output kem.json
```

Each recipient generates a disposable key. The other interface encapsulates using its canonical DER SPKI. The recipient decapsulates, and the tool checks agreement in memory. Both roles reverse. Expect **PASS (0)** only with complete evidence. Omit the executable from interoperability to see **INCONCLUSIVE (2)**. Select `ML-KEM-1024` for the same tests at the larger parameter set.

| Profile | Raw public key (B) | DER SPKI (B) | Ciphertext (B) | Shared secret (B) |
|---|---:|---:|---:|---:|
| ML-KEM-768 | 1184 | 1206 | 1088 | 32 |
| ML-KEM-1024 | 1568 | 1590 | 1568 | 32 |

Short and long ciphertexts must be rejected. Python checks through the native API. The CLI adapter checks lengths before starting OpenSSL. A modified full-length ciphertext must return a different 32-byte value through implicit rejection. Recovering the original value blocks (1). An execution exception gives ERROR (3).

The [KEM report](../pqc_migration_tester/schemas/kem-v1.json) records the profile, providers, roles, sizes and outcomes. The shared cryptography codec runs ten [pinned ACVP public key checks](../pqc_migration_tester/vectors/README.md) per profile. Use `compare` with independently authenticated SHA-256 pins for two distinct interoperability runs of the same profile. The v2 comparison summary covers functional outcomes only. Investigate any failed direction before adopting a provider. No timing data, payload or signature is needed. The interfaces share OpenSSL and cannot establish implementation independence, TLS compatibility or authentication.

## Interpreting provider upgrades

Run the first command before a change and the second afterward on the same host. Preserve the reports in a controlled evidence store. Set the shell variables `BASELINE_PIN` and `CURRENT_PIN` to independently authenticated lowercase SHA-256 digests of the exact report files. The device workflow uses the same comparison options.

```text
python -m migration assess --example local-5120 --output baseline.json
python -m migration assess --example local-5120 --output current.json
python -m migration compare baseline.json current.json --trusted-baseline-sha256 "$BASELINE_PIN" --trusted-current-sha256 "$CURRENT_PIN" --output comparison.json
```

Expect **PASS (0)** for comparable, complete runs without failed controls. The files must represent distinct runs. Missing or wrong pins give **INCONCLUSIVE (2)**. Hashing unknown reports locally cannot establish provenance.

`compare` reads authenticated reports and checks their coverage against local pinned vectors without probing installed providers. Comparing different assessment modes or signed inputs returns INCONCLUSIVE. Historical v1 assessments are model-only. The following example changes only the provider version.

| Finding ID | What it checks | Example after changing only the measured provider version |
|---|---|---|
| `functional` | Unique verification identities, directions, modes, contexts, vector revisions and expected outcomes | PASS · 2 reports · 27 matched checks |
| `capabilities` | Lost and gained provider profiles | PASS · No profile changes |
| `timing` | Measurement controls, workload, provider and backend versions, and environment | INCONCLUSIVE · Benchmark provider version changed |

This example remains **INCONCLUSIVE (2)** overall. No local timing deltas are reported across incompatible measurements. Retain the old evidence and collect two authenticated runs with matching measurement metadata to compare latency. A lost capability still blocks (1), and an execution error takes precedence (3).

## Comparing device latency

Check an actual device against a latency ceiling. Obtain the approved model policy, the exact firmware and a [bound target record](reference.md#target-device-evidence). Set the shell variable `TARGET_PIN` to its independently authenticated digest. For a detached policy also pass the signer and signature options above.

```text
python -m migration assess firmware.bin --policy device-policy.json --target target.json --trusted-target-sha256 "$TARGET_PIN" --output device.json
```

Expect `target-verification` and `verification-p95` to pass when the verification is valid, the bindings match and the reading fits the inclusive limit. Missing required proof stays inconclusive. Review the measurement with the device owner, including firmware, workload and clock conditions.

Repeat with the second measurement, a new pin and a fresh output name. [Compare the reports](#interpreting-provider-upgrades) using the corresponding filenames and report pins. For example, both readings below pass a 100 ms limit. The [deterministic test](../tests/test_target_timing.py) shows a local improvement alongside an 89 ms device slowdown.

```text
Local synthetic 1 KiB in-process verify median +0 ns, p95 -1000000 ns versus baseline.
Target verify p95  1 ms -> 90 ms  delta +89 ms.
```

The change is current minus baseline. Review increases against your latency budget. No implicit regression threshold applies. A different local OS build can invalidate the local delta independently. An unknown device method leaves the device delta unavailable.

## Assess one recorded TLS session

Use this workflow for one previously recorded, authorized connection at a known TLS termination point. The same format applies to a web server, IIS, an API gateway, a proxy, a database or mail transport if the recording provides the fields below. A front-end connection says nothing about a back-end connection, another client or the entire service.

Try the [synthetic session](../pqc_migration_tester/examples/tls-session.json) and [reviewed example policy](../pqc_migration_tester/examples/tls-policy.json) from the checkout root in Bash or PowerShell. The pin below covers only the exact bundled example.

```text
python -m migration assess --service-evidence pqc_migration_tester/examples/tls-session.json --policy pqc_migration_tester/examples/tls-policy.json --trusted-service-sha256 30bd512bb0f4e385606d414cdf1c13a9dd0d7d59d9a51fda3431afbf9be5d456
```

Expect **PASS (0)** for `TLSv1.3` and `X25519MLKEM768`, with server authentication outside scope. Add `--output -` for the [TLS report](../pqc_migration_tester/schemas/tls-report-v1.json) on stdout and the summary on stderr. The installed command accepts the same arguments with local paths to the two JSON files. TLS reports have their own reader, `migration.parse_tls_report`, and cannot be used with `compare`.

### Map an existing observation

An authorized evidence producer can project a single HTTPS connection from the [AWS ALB connection log field definitions](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-connection-logs.html) into the [session schema](../pqc_migration_tester/schemas/tls-session-v1.json). The [synthetic mapping test](../tests/test_tls.py) uses these one-based positions. The CLI accepts only sanitized JSON.

| Source in the same record | JSON mapping |
|---|---|
| Approved load balancer and listener, fields 14 and 4 | Resolve the exact termination scope through an independently reviewed mapping to an opaque `service_id` (`svc-` and 16 lowercase hex digits). Omit ambiguous records. |
| Connection record, status 11 and handshake latency 7 | Set `source` to `session`. Map `Success` with recorded handshake latency to `handshake: "success"`, failure to `failed` and incomplete proof to `incomplete`. |
| `tls_protocol` (5) | Copy the observed version into `protocol`, for example `TLSv1.3`. |
| `tls_keyexchange` (13) | Copy the explicit negotiated group into `negotiated_group` using its exact [IANA name](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8). |

Omit unavailable fields, including a group recorded as `-` or absent from an older entry. Never fill gaps from a certificate, cipher suite, offered list, provider support or listener configuration. A `configuration` source cannot establish a session. Exclude addresses, credentials, trace IDs, certificate data and raw logs.

For your service, review a [TLS policy](../pqc_migration_tester/schemas/tls-policy-v1.json) separately. Pin the intended service ID, require TLS 1.3 and explicitly allow one or more of the three [RFC 10024 hybrid groups](https://www.rfc-editor.org/rfc/rfc10024.html). Obtain the lowercase SHA-256 of the **exact sanitized JSON bytes** through an independently authenticated channel. Confirm the producer, mapping and freshness outside the CLI. Hashing an untrusted file yourself cannot establish its origin.

Run `assess --service-evidence session.json --policy reviewed.json --trusted-service-sha256 DIGEST` with that pin. A recognized disallowed group such as `x25519` or an older recognized TLS version **blocks (1)** on an applicable connection. Missing or mismatched proof, a different service, incomplete handshakes and unknown values are **inconclusive (2)** unless a known applicable violation blocks. Invalid documents or mixed artifact options return **4**.

**Server authentication is separate.** A successful connection, including mutual TLS, does not establish how the client verified the server identity. This format carries no such proof. If `require_server_authentication` is true the check stays inconclusive even with an allowed group. No network connection, provider probe or configuration change is made.

## Gate a CI job

Run this Bash step from a private checkout with the locked environment active and a fresh job directory. This example gates a synthetic storage model. For real releases use the reviewed detached inputs above. Supply any required evidence through a protected channel.

```bash
set -eu
umask 077
rc=0
python -m migration assess --example local-5120 --output gate.json || rc=$?
if [ "$rc" -ne 0 ]; then
  printf 'Assessment stopped with exit %s\n' "$rc" >&2
  exit "$rc"
fi
python -c "from pathlib import Path
from migration import parse_evidence
report = parse_evidence(Path('gate.json').read_bytes())
print(report['decision'])
raise SystemExit(0 if report['decision'] == 'PASS' else 1)"
```

Expect a final `PASS` and exit 0. Changing the example to `local-4096` stops the job with 1. Treat every nonzero exit as a stop, even if a report exists. Investigate the decisive finding, restrict access to retained evidence and rerun with a fresh path. A passing model leaves signature verification and deployment approval separate.
