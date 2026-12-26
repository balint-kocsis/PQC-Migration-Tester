"""Verify the offline command surface, report semantics and filesystem boundary."""

import hashlib
import json
import os
import platform
import socket
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

import migration as m
import providers as p
import regression as r
from pqc_migration_tester import RESOURCE_DIR

FIXTURE = Path(__file__).parent / "fixtures" / "policy-v1.json"
CLI = os.getenv("PQC_TEST_OPENSSL")
PAIR = [
    "interoperability",
    "--algorithm",
    "ML-DSA-65",
    "--providers",
    "cryptography",
    "openssl",
]


def digest(path: Path) -> str:
    """Identify exact bytes for synthetic trust bindings."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def local(tmp_path: Path) -> list[str]:
    """Prepare a local single-interface policy and an opaque synthetic input."""
    policy = json.loads(FIXTURE.read_bytes())
    policy["requirements"] = {
        key: key == "negative_tests" for key in policy["requirements"]
    }
    policy["constraints"]["max_verify_p95_ms"] = 10000
    config = tmp_path / "policy.json"
    config.write_text(json.dumps(policy), encoding="utf-8")
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"synthetic-confidential-data\x00\x1b[31m")
    return ["assess", str(artifact), "--policy", str(config)]


@pytest.mark.parametrize(
    "command", ["doctor", "assess", "compare", "interoperability", "discover"]
)
def test_help(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    """Provide command-specific usage without provider execution."""
    with pytest.raises(SystemExit) as exc:
        m.main([command, "--help"])
    assert exc.value.code == 0
    assert "--output" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["unknown\x1b[31m"],
        ["doctor", "--out", "-"],
        ["doctor", "--output", "-", "--output", "-"],
        ["assess", "missing"],
        ["assess", "--example", "../local-4096"],
        ["assess", "file", "--example", "local-4096"],
        ["assess", "--example", "local-4096", "--policy", str(FIXTURE)],
        ["assess", "--example", "local-4096", "--show-paths"],
        ["compare", "missing", "missing", "--trusted-current-sha256", "bad"],
        [*PAIR[:-1], "cryptography"],
        ["doctor", "--openssl", "relative"],
        ["doctor", "--output", "../unsafe"],
        ["doctor", "--output", "bad\nname"],
    ],
)
def test_bad_arguments(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """Fail with code four and suppress untrusted diagnostic content."""
    assert m.main(argv) == 4
    captured = capsys.readouterr()
    assert not captured.out and "Invalid input" in captured.err
    assert "\x1b" not in captured.err and "unknown" not in captured.err


@pytest.mark.parametrize("show_paths", [False, True])
def test_process(show_paths: bool) -> None:
    """Run the actual interpreter entry point with clean machine-readable stdout."""
    result = subprocess.run(  # noqa: S603
        [
            sys.executable,
            m.__file__,
            "doctor",
            "--output",
            "-",
            *(["--show-paths"] if show_paths else []),
        ],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0
    report = m.parse_evidence(result.stdout)
    assert report["decision"] == "PASS"
    if show_paths:
        assert report["environment"]["cryptography_path"]
        assert Path(report["environment"]["cryptography_path"]).is_absolute()
    else:
        assert "cryptography_path" not in report["environment"]
        assert str(Path(sys.prefix)).encode() not in result.stderr
    assert report["providers"][0]["capabilities"]
    assert b"PASS" in result.stderr


@pytest.mark.parametrize(
    "slot,margin", [(4096, -531), (4626, -1), (4627, 0), (5120, 493)]
)
def test_local_example(
    slot: int, margin: int, capsys: pytest.CaptureFixture[str]
) -> None:
    """Keep local detached budgets bound to the exact packaged input."""
    examples = RESOURCE_DIR / "examples"
    sample = examples / "sample.bin"
    policy = examples / f"local-{slot}.json"
    assert sample.read_bytes() == bytes(range(256)) * 4
    before = digest(sample), digest(policy)
    limits = m.parse_policy(policy.read_bytes())["constraints"]
    assert limits["max_signature_bytes"] == slot
    assert limits["max_public_key_bytes"] == 2592
    assert limits["serialized_artifact"] == {
        "format": "detached",
        "max_bytes": 1024 + slot,
    }
    assert m.main(["assess", "--example", f"local-{slot}", "--output", "-"]) == int(
        margin < 0
    )
    streams = capsys.readouterr()
    report = m.parse_evidence(streams.out.encode())
    assert report["artifact"] == {"sha256": before[0], "size_bytes": 1024}
    assert report["policy_sha256"] == before[1]
    assert report["decision"] == ("BLOCKED" if margin < 0 else "PASS")
    assert before == (digest(sample), digest(policy))
    lines = streams.err.splitlines()
    assert "local-detached" in lines[0] and "ML-DSA-87" in lines[0]
    assert f"4627 of {slot} bytes" in lines[1]
    unit = "byte" if abs(margin) == 1 else "bytes"
    direction = "excess" if margin < 0 else "remaining"
    assert f"{abs(margin)} {unit} {direction}" in lines[1]
    assert ", 1 bytes excess" not in streams.err
    if not margin:
        assert "before overhead" in lines[1]
    assert lines[2].startswith("Next")
    assert "Detached payload plus raw signature" in streams.err


@pytest.mark.parametrize(
    "reserved,margin",
    [(493, "0 bytes remaining"), (494, "1 byte excess"), (512, "19 bytes excess")],
)
def test_reserved_storage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], reserved: int, margin: str
) -> None:
    """Deduct known metadata once from each applicable budget before assessment."""
    examples = RESOURCE_DIR / "examples"
    payload = examples / "sample.bin"
    config = tmp_path / "model.json"
    policy = json.loads((examples / "local-5120.json").read_bytes())
    limits = policy["constraints"]
    limits["max_signature_bytes"] -= reserved
    limits["serialized_artifact"]["max_bytes"] -= reserved
    config.write_text(json.dumps(policy), encoding="utf-8")
    before = digest(payload), digest(config)
    args = ["assess", str(payload), "--policy", str(config), "--output", "-"]
    assert m.main(args) == (0 if reserved == 493 else 1)
    out, err = capsys.readouterr()
    report = m.parse_evidence(out.encode())
    lines = err.splitlines()
    assert "model-only" in lines[0] and "Ed25519 to ML-DSA-87" in lines[0]
    assert "FR-04 raw-signature" in lines[1] and margin in lines[1]
    assert lines[2].startswith("Next")
    assert "Raw public key uses 2592 of 2592 bytes" in err
    assert "Outside scope  detached signature, device validation" in err
    assert f"5651 of {6144 - reserved} bytes, {margin}" in err
    assert before == (digest(payload), digest(config))
    assert report["artifact"] == {"sha256": before[0], "size_bytes": 1024}
    assert report["policy_sha256"] == before[1]


def test_unknown_container(
    local: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """Keep unknown overhead separate from passing raw storage checks."""
    config = Path(local[3])
    policy = json.loads(config.read_bytes())
    policy["constraints"]["serialized_artifact"] = {
        "format": "container",
        "max_bytes": 8192,
    }
    config.write_text(json.dumps(policy), encoding="utf-8")
    assert m.main(local) == 2
    lines = capsys.readouterr().out.splitlines()
    assert "FR-04 container" in lines[1] and "unknown" in lines[1]
    assert "Measure" in lines[2]


@pytest.mark.parametrize(
    "field,value,expected",
    [
        ("constraints.max_signature_bytes", "private-value", "integer"),
        ("constraints.max_public_key_bytes", False, "integer"),
        ("constraints.max_verify_p95_ms", 0, "greater than 0"),
        ("constraints.max_verify_p95_ms", -0.5, "greater than 0"),
        ("constraints.max_signature_bytes", 9007199254740992, "1 to 9007199254740991"),
        ("constraints.serialized_artifact.max_bytes", -1, "1 to 9007199254740991"),
        ("constraints.serialized_artifact.format", "private-value", "detached"),
        ("requirements.negative_tests", "private-value", "boolean"),
        ("profile", "private-value\x1b", "1 to 96"),
        ("schema_version", 42, "integer 1 or 2"),
        ("target_algorithm", "private-value", "ML-DSA-87"),
        ("legacy_policy.allowed_algorithms", ["private-value"], "Ed25519"),
        ("constraints.private-name\x1b", "private-value", "unexpected"),
    ],
)
def test_policy_diagnostic(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    field: str,
    value: object,
    expected: str,
) -> None:
    """Name only trusted schema fields, including when a property is unknown."""
    examples = RESOURCE_DIR / "examples"
    policy = json.loads((examples / "local-5120.json").read_bytes())
    parent = policy
    *parts, name = field.split(".")
    for part in parts:
        parent = parent[part]
    parent[name] = value
    config = tmp_path / "private-path"
    config.write_text(json.dumps(policy), encoding="utf-8")
    args = [
        "assess",
        str(examples / "sample.bin"),
        "--policy",
        str(config),
        "--output",
        "-",
    ]
    with patch.object(m, "_exercise", side_effect=AssertionError):
        assert m.main(args) == 4
    out, err = capsys.readouterr()
    assert not out and expected in err
    assert field.split(".private")[0] in err
    assert "private" not in err and "\x1b" not in err and len(err) < 200


@pytest.mark.parametrize("proposed", ["Ed25519", "ML-DSA-44"])
def test_mismatch(proposed: str, capsys: pytest.CaptureFixture[str]) -> None:
    """Prioritize a mismatch over simultaneous allocation failures."""
    assert m.main(["assess", "--example", "local-4096", "--algorithm", proposed]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert f"Proposed {proposed}, required ML-DSA-87" in lines[1]
    assert lines[2].startswith("Next")
    assert any("531 bytes excess" in line for line in lines)


def test_changed_sample(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject a replaced sample even when its length is unchanged."""
    read = m._read

    def altered(path: Path, limit: int = m.MAX_DOCUMENT_BYTES) -> bytes:
        return bytes(1024) if path.name == "sample.bin" else read(path, limit)

    monkeypatch.setattr(m, "_read", altered)
    assert m.main(["assess", "--example", "local-5120"]) == 3


def test_offline_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    """Collect real host metadata without invoking a shell or external provider."""
    monkeypatch.setattr(subprocess, "Popen", Mock(side_effect=AssertionError))
    if sys.platform == "win32":
        # Older Windows Python shells out to ver on an uncached uname lookup.
        monkeypatch.setattr(platform, "uname", Mock(side_effect=AssertionError))
    assert m.main(["doctor"]) == 0


def test_assess(
    local: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify offline operation, confidentiality, stable findings and preservation."""
    artifact = Path(local[1])
    before = digest(artifact)
    monkeypatch.setattr(socket, "socket", Mock(side_effect=AssertionError))
    monkeypatch.setattr(socket, "getaddrinfo", Mock(side_effect=AssertionError))
    popen = Mock(side_effect=AssertionError)
    monkeypatch.setattr(subprocess, "Popen", popen)
    # Both the report and the benchmark must use the same host identity.
    monkeypatch.setattr(r, "system_version", lambda: "fixture OS")
    monkeypatch.setattr(r, "cpu_model", lambda: "fixture CPU")
    results = []
    for name in ("first", "second"):
        path = tmp_path / name
        assert m.main([*local, "--output", str(path)]) == 0
        data = path.read_bytes()
        doc = m.parse_evidence(data)
        assert doc["environment"]["os"] == "fixture OS"
        assert doc["environment"]["cpu"] == "fixture CPU"
        assert doc["artifact"] == {
            "sha256": before,
            "size_bytes": artifact.stat().st_size,
        }
        assert doc["policy_sha256"] == digest(Path(local[3]))
        assert doc["decision"] == "PASS"
        assert len(doc["tests"]) == 27
        assert sum(t["vector"] is not None for t in doc["tests"]) == 18
        assert {f["origin"] for f in doc["findings"]} >= {
            "standardized",
            "calculated",
            "measured",
        }
        assert all(f["reference"] for f in doc["findings"])
        assert b"synthetic-confidential" not in data and b"PRIVATE KEY" not in data
        assert "synthetic-confidential" not in capsys.readouterr().out
        assert digest(artifact) == before
        if os.name != "nt":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        results.append(
            [f for f in doc["findings"] if f["finding_id"] != "verification-p95"]
        )
    popen.assert_not_called()
    assert results[0] == results[1]


def test_blocked(local: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """Report exact storage impact and every independent policy failure."""
    config = Path(local[3])
    policy = json.loads(config.read_bytes())
    policy["target_algorithm"] = "ML-DSA-87"
    config.write_text(json.dumps(policy), encoding="utf-8")
    assert m.main([*local, "--algorithm", "Ed25519", "--output", "-"]) == 1
    streams = capsys.readouterr()
    report = m.parse_evidence(streams.out.encode())
    blocked = {
        f["finding_id"]: f for f in report["findings"] if f["status"] == "BLOCKED"
    }
    assert blocked.keys() == {"candidate", "raw-signature", "raw-public-key"}
    assert "531 bytes excess" in streams.err
    assert "531 bytes excess" in blocked["raw-signature"]["observation"]
    assert "FIPS 204" in blocked["raw-signature"]["reference"]
    assert "ML-DSA-87" in blocked["raw-signature"]["impact"]
    assert all(
        f["impact"] and f["remediation"] and f["verification"] for f in blocked.values()
    )


def test_missing(local: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """Retain missing device, independence and legacy evidence with no downgrade."""
    assert m.main([*local[:3], str(FIXTURE), "--output", "-"]) == 2
    streams = capsys.readouterr()
    report = m.parse_evidence(streams.out.encode())
    ids = [f["finding_id"] for f in report["findings"]]
    assert len(set(ids)) == len(ids)
    assert {
        "target-verification",
        "legacy-authorization",
        "independence",
        "probe-openssl",
    } <= set(ids)
    assert len(streams.err.splitlines()) < 20
    assert report["limitations"]
    assert m.main(PAIR) == 2


def test_firmware_migration(
    local: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resize a synthetic detached slot and detect a subsequent capability loss."""
    payload, config = Path(local[1]), Path(local[3])
    payload.write_bytes(bytes(range(256)) * 4)
    original = digest(payload)
    policy = json.loads(config.read_bytes())
    policy["target_algorithm"] = "ML-DSA-87"
    policy["constraints"]["max_public_key_bytes"] = 2592
    api = p.CryptographyProvider()
    cap = p.capability_for("ML-DSA-87")
    key, public = api.generate_test_key(cap)
    signature = api.sign(key, payload.read_bytes(), cap, context=b"")
    assert len(signature) == 4627

    def assess_slot(slot: int, name: str, expected: int) -> Path:
        policy["constraints"]["max_signature_bytes"] = slot
        policy["constraints"]["serialized_artifact"] = {
            "format": "detached",
            "max_bytes": payload.stat().st_size + slot,
        }
        config.write_bytes(json.dumps(policy, sort_keys=True).encode())
        path = tmp_path / name
        assert m.main([*local, "--output", str(path)]) == expected
        doc = m.parse_evidence(path.read_bytes())
        assert doc["policy_sha256"] == digest(config)
        assert doc["artifact"] == {"sha256": original, "size_bytes": 1024}
        assert doc["candidate"] == "ML-DSA-87"
        return path

    def compare(base: Path, current: Path) -> int:
        return m.main(
            [
                "compare",
                str(base),
                str(current),
                "--trusted-baseline-sha256",
                digest(base),
                "--trusted-current-sha256",
                digest(current),
            ]
        )

    small = assess_slot(4096, "small", 1)
    failures = [
        f
        for f in m.parse_evidence(small.read_bytes())["findings"]
        if f["status"] == "BLOCKED"
    ]
    assert {f["finding_id"] for f in failures} == {
        "raw-signature",
        "payload-and-signature",
    }
    assert all("531 bytes excess" in f["observation"] for f in failures)
    slot = memoryview(bytearray(5120))
    slot[: len(signature)] = signature
    assert api.verify(
        public, payload.read_bytes(), bytes(slot[: len(signature)]), cap, context=b""
    )
    baseline = assess_slot(len(slot), "corrected", 0)
    assert compare(small, baseline) == 2  # Different policy hashes.
    assert compare(baseline, assess_slot(len(slot), "repeat", 0)) == 0

    # Model an upgrade losing Ed25519 while the ML-DSA-87 controls still pass.
    reduced = [c for c in api.capabilities() if c["algorithm"] != "Ed25519"]
    monkeypatch.setattr(p.CryptographyProvider, "capabilities", lambda self: reduced)
    assert compare(baseline, assess_slot(len(slot), "regression", 0)) == 1
    assert digest(payload) == original


def test_legacy_and_target(
    local: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Check all public material and device pins through the CLI."""
    payload = Path(local[1])
    config = Path(local[3])
    api = p.CryptographyProvider()
    cap = p.capability_for("Ed25519")
    private, public = api.generate_test_key(cap)
    key, signature, target = [tmp_path / name for name in ("key", "sig", "target")]
    key.write_bytes(api.export_public_key(public, "der"))
    signature.write_bytes(api.sign(private, payload.read_bytes(), cap, context=b""))
    policy = json.loads(config.read_bytes())
    policy["requirements"].update(
        legacy_verification=True, target_device_validation=True
    )
    policy["legacy_policy"]["authorization"] = dict(
        artifact_sha256=digest(payload), public_key_sha256=digest(key)
    )
    policy["target_environment"] = "synthetic-v1"
    config.write_text(json.dumps(policy), encoding="utf-8")
    target.write_text(
        json.dumps(
            dict(
                schema_version=1,
                artifact_sha256=digest(payload),
                policy_sha256=digest(config),
                environment="synthetic-v1",
                algorithm="ML-DSA-65",
                mode="pure",
                outcome="valid",
                verify_p95_ns=1000,
            )
        ),
        encoding="utf-8",
    )
    args = [
        *local,
        "--legacy-key",
        str(key),
        "--legacy-signature",
        str(signature),
        "--target",
        str(target),
    ]
    assert m.main(args) == 2
    capsys.readouterr()
    args += ["--trusted-target-sha256", digest(target), "--output", "-"]
    assert m.main(args) == 0
    result = m.parse_evidence(capsys.readouterr().out.encode())
    assert result["target_sha256"] == digest(target)
    assert any(
        f["origin"] == "external" and "1000 ns" in f["observation"]
        for f in result["findings"]
    )
    signature.write_bytes(b"invalid")
    assert m.main(args) == 1
    target.write_bytes(b"{}")
    assert m.main(args) == 4


@pytest.mark.parametrize("pair", [False, True] if CLI else [False])
def test_command_resources(
    pair: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Share only verified inputs, and recheck all resources on the next command."""
    suites = [tmp_path / name for name in ("acvp.json", "wycheproof.json")]
    for path in suites:
        path.write_bytes((r._VECTOR_DIR / path.name).read_bytes())
    monkeypatch.setattr(r, "_VECTOR_DIR", tmp_path)
    if pair:
        assert CLI
        args = [*PAIR, "--openssl", str(Path(CLI).resolve(strict=True))]
    else:
        args = ["assess", "--example", "local-5120"]
    for code in (0, 3):
        with (
            patch.object(Path, "open", autospec=True, side_effect=Path.open) as opened,
            patch.object(
                p.CryptographyProvider,
                "metadata",
                autospec=True,
                side_effect=p.CryptographyProvider.metadata,
            ) as api,
            patch.object(
                p.OpenSSLProvider,
                "metadata",
                autospec=True,
                side_effect=p.OpenSSLProvider.metadata,
            ) as cli,
            patch.object(r, "_verify", wraps=r._verify) as verify,
        ):
            assert m.main([*args, "--output", "-"]) == code
        report = m.parse_evidence(capsys.readouterr().out.encode())
        assert api.call_count == 1
        assert cli.call_count == int(pair)
        paths = [call.args[0] for call in opened.call_args_list]
        assert [paths.count(path) for path in suites] == [1, 1]
        if code == 0:
            ids = [call.args[0] for call in verify.call_args_list]
            assert len(ids) == len(set(ids)) == (54 if pair else 27)
            assert set(ids) == {test["test_id"] for test in report["tests"]}
            assert report["decision"] == "PASS"
            suites[1].write_bytes(b"[]")
        else:
            assert report["decision"] == "ERROR"
            assert any(f["finding_id"] == "vectors" for f in report["findings"])


def test_compare(
    tmp_path: Path, local: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """Require pins, consistent complete scope, units, versions and actual outcomes."""
    first, second = tmp_path / "base", tmp_path / "current"
    for path in (first, second):
        assert m.main([*local, "--output", str(path)]) == 0
    args = ["compare", str(first), str(second), "--output", "-"]
    assert m.main(args) == 2
    args += ["--trusted-baseline-sha256", digest(first), "--trusted-current-sha256"]
    assert m.main([*args, "0" * 64]) == 2
    untrusted = capsys.readouterr()
    assert "authenticated digests" in untrusted.err
    assert "matched checks" not in untrusted.out + untrusted.err
    assert m.main([*args, digest(second)]) == 0
    report = m.parse_evidence(capsys.readouterr().out.encode())
    assert report["baseline_sha256"] == digest(first)
    assert report["current_sha256"] == digest(second)
    assert any(f["finding_id"] == "delta-verify" for f in report["findings"])
    assert any(
        "2 reports · 27 matched checks" in f["observation"] for f in report["findings"]
    )
    original = second.read_bytes()
    for change in (
        "cpu",
        "version",
        "unit",
        "missing-sizes",
        "wrong-size",
        "size-origin",
        "unsupported",
        "error",
        "declared-error",
        "missing",
        "duplicate-check",
        "duplicate-measurement",
        "duplicate-profile",
        "architecture",
        "invalid-median",
        "policy",
        "expected",
        "mode",
        "artifact",
        "status",
        "context",
        "findings",
        "duplicated",
        "pin",
        "lost",
        "lost-target",
        "verification",
    ):
        doc = json.loads(original)
        if change == "cpu":
            doc["environment"]["cpu"] = "other"
        elif change == "version":
            doc["providers"][0]["version"] = "other"
        elif change == "unit":
            doc["measurements"][-1]["unit"] = "ms"
        elif change == "missing-sizes":
            del doc["measurements"][:4]
        elif change == "wrong-size":
            doc["measurements"][0]["value"] = 1
        elif change == "size-origin":
            doc["measurements"][1]["origin"] = "external"
        elif change in ("unsupported", "error"):
            doc["tests"][0]["observed"] = change
        elif change == "declared-error":
            doc["decision"] = "ERROR"
        elif change == "missing":
            doc["tests"].pop()
        elif change == "duplicate-check":
            doc["tests"].append(doc["tests"][0])
        elif change == "duplicate-measurement":
            doc["measurements"].append(doc["measurements"][0])
        elif change == "duplicate-profile":
            capabilities = doc["providers"][0]["capabilities"]
            capabilities.append(capabilities[0])
        elif change == "architecture":
            doc["environment"]["architecture"] = "other"
        elif change == "invalid-median":
            doc["measurements"][-2]["value"] = doc["measurements"][-1]["value"] + 1
        elif change == "policy":
            doc["policy_sha256"] = "a" * 64
        elif change == "expected":
            control = doc["tests"][-1]
            control["expected"] = control["observed"] = "valid"
        elif change == "mode":
            doc["tests"][0]["mode"] = "prehash"
        elif change == "artifact":
            doc["artifact"]["sha256"] = "f" * 64
        elif change == "status":
            doc["decision"] = "INCONCLUSIVE"
        elif change == "context":
            doc["tests"][-1]["context_hex"] = ""
        elif change == "findings":
            doc["findings"] = [doc["findings"][0]]
        elif change == "duplicated":
            doc["findings"].append(doc["findings"][0])
        elif change == "pin":
            doc["tests"][0]["vector"]["sha256"] = "d" * 64
        elif change == "lost":
            doc["providers"][0]["capabilities"].pop(0)
        elif change == "lost-target":
            provider = doc["providers"][0]
            provider["version"] = "synthetic-upgrade"
            provider["capabilities"] = [
                c
                for c in provider["capabilities"]
                if c["algorithm"] != doc["algorithm"]
            ]
        else:
            doc["tests"][-1]["observed"] = "valid"
        second.write_text(json.dumps(doc), encoding="utf-8")
        expected = {
            "lost": 1,
            "lost-target": 1,
            "verification": 1,
            "error": 3,
            "declared-error": 3,
        }
        assert m.main([*args, digest(second)]) == expected.get(change, 2), change
        captured = capsys.readouterr()
        result = m.parse_evidence(captured.out.encode())
        if change == "lost-target":
            assert "lost ML-DSA-65" in captured.err
            assert "provider version changed" in captured.err
        assert (
            result["decision"]
            == {1: "BLOCKED", 2: "INCONCLUSIVE", 3: "ERROR"}[expected.get(change, 2)]
        )
        if change in {
            "missing",
            "duplicate-check",
            "mode",
            "artifact",
            "policy",
            "context",
            "pin",
            "expected",
        }:
            assert "matched checks" not in captured.err + captured.out
        if change in {
            "version",
            "cpu",
            "architecture",
            "unit",
            "duplicate-measurement",
            "invalid-median",
        }:
            assert not any(
                f["finding_id"].startswith("delta-") for f in result["findings"]
            )
    second.write_bytes(b"[]")
    assert m.main([*args, digest(second)]) == 4


def test_identical_invalid_controls(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two identical substitutions cannot establish coverage by matching each other."""
    paths = [tmp_path / "old", tmp_path / "new"]
    for path in paths:
        assert m.main(["assess", "--example", "local-5120", "--output", str(path)]) == 0
        doc = json.loads(path.read_bytes())
        doc["tests"][0]["vector"]["revision"] = "unrecognized"
        path.write_bytes(json.dumps(doc).encode())
    capsys.readouterr()
    args = [
        "compare",
        *map(str, paths),
        "--trusted-baseline-sha256",
        digest(paths[0]),
        "--trusted-current-sha256",
        digest(paths[1]),
        "--output",
        "-",
    ]
    assert m.main(args) == 2
    captured = capsys.readouterr()
    assert "vector identity" in captured.err
    assert "matched checks" not in captured.err + captured.out
    assert m.parse_evidence(captured.out.encode())["decision"] == "INCONCLUSIVE"


def test_provider_upgrade(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explain a version-only upgrade without live probes or relaxed timing."""
    first, second = tmp_path / "baseline", tmp_path / "current"
    for path in (first, second):
        assert m.main(["assess", "--example", "local-5120", "--output", str(path)]) == 0
    capsys.readouterr()
    monkeypatch.setattr(m, "CryptographyProvider", Mock(side_effect=AssertionError))
    monkeypatch.setattr(m, "OpenSSLProvider", Mock(side_effect=AssertionError))
    monkeypatch.setattr(subprocess, "Popen", Mock(side_effect=AssertionError))
    monkeypatch.setattr(socket, "socket", Mock(side_effect=AssertionError))
    doc = json.loads(second.read_bytes())
    provider = doc["providers"][0]
    provider["version"] = "synthetic-upgrade"
    doc["tests"].reverse()
    baseline_pin = digest(first)
    for code, decision in ((2, "INCONCLUSIVE"), (1, "BLOCKED"), (3, "ERROR")):
        if code == 1:
            provider["capabilities"] = [
                c for c in provider["capabilities"] if c["algorithm"] != "Ed25519"
            ]
        if code == 3:
            doc["tests"][0]["observed"] = "error"
        second.write_bytes(json.dumps(doc).encode())
        current_pin = digest(second)
        args = [
            "compare",
            str(first),
            str(second),
            "--trusted-baseline-sha256",
            baseline_pin,
            "--trusted-current-sha256",
            current_pin,
        ]
        with patch.object(Path, "open", autospec=True, side_effect=Path.open) as opened:
            assert m.main([*args, "--output", "-"]) == code
        paths = [call.args[0] for call in opened.call_args_list]
        assert all(
            paths.count(r._VECTOR_DIR / name) == 1
            for name in ("acvp.json", "wycheproof.json")
        )
        captured = capsys.readouterr()
        report = m.parse_evidence(captured.out.encode())
        by_id = {f["finding_id"]: f for f in report["findings"]}
        assert report["decision"] == decision
        assert by_id["functional"]["status"] == ("ERROR" if code == 3 else "PASS")
        assert by_id["capabilities"]["status"] == ("PASS" if code == 2 else "BLOCKED")
        assert by_id["timing"]["status"] == "INCONCLUSIVE"
        assert "provider version changed" in by_id["timing"]["observation"]
        assert not any(name.startswith("delta-") for name in by_id)
        if code != 2:
            assert "lost-cryptography-Ed25519-pure-0" in by_id
        assert m.main(args) == code
        terminal = capsys.readouterr().out
        assert terminal == captured.err
        assert "Timing:" in terminal and "Capabilities:" in terminal
        assert "0 verification cases" not in terminal
        if code == 2:
            assert "2 reports · 27 matched checks" in terminal
        assert (digest(first), digest(second)) == (baseline_pin, current_pin)


def test_paths(local: list[str], tmp_path: Path) -> None:
    """Reject aliases, malformed documents, special files and oversized inputs."""
    payload = Path(local[1])
    link = tmp_path / "hardlink"
    os.link(payload, link)
    for existing in (payload, link, Path(local[3]), tmp_path):
        assert m.main([*local, "--output", str(existing)]) == 4
    assert m.main([*local, "--legacy-key", str(payload)]) == 4
    assert m.main([*local, "--openssl", str(payload)]) == 4
    assert m.main(["assess", str(tmp_path), "--policy", local[3]]) == 4
    if sys.platform == "win32":
        for name in ("NUL", "con.txt", str(payload) + ":data", r"\\example\share\file"):
            assert m.main(["assess", name, "--policy", local[3]]) == 4
    else:
        symbolic = tmp_path / "link"
        symbolic.symlink_to(payload)
        assert m.main(["assess", str(symbolic), "--policy", local[3]]) == 4
        assert m.main([*local, "--output", str(symbolic)]) == 4
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        assert m.main(["assess", str(fifo), "--policy", local[3]]) == 4
        payload.chmod(0o700)
        assert m.main([*local, "--openssl", str(link)]) == 4
    assert m._read(payload, payload.stat().st_size) == payload.read_bytes()
    with pytest.raises(m.DocumentError):
        m._read(payload, payload.stat().st_size - 1)
    with payload.open("wb") as stream:
        stream.truncate(64 * 1024 * 1024 + 1)
    assert m.main(local) == 4
    for data in (
        b"\xff",
        b'{"schema_version":1,"schema_version":1}',
        b"[]" + b" " * m.MAX_DOCUMENT_BYTES,
    ):
        Path(local[3]).write_bytes(data)
        assert m.main(local) == 4


def test_resource_errors(
    local: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Distinguish deadline, provider and vector errors from invalid results."""
    with p.execution_budget(0):
        with pytest.raises(p.ProviderError):
            p.remaining_time()
    assert p.remaining_time() == 30
    for target, attr, failure in (
        (p.CryptographyProvider, "metadata", p.ProviderError),
        (r, "vector_cases", ValueError),
        (r, "benchmark", p.ProviderError),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(target, attr, Mock(side_effect=failure("sensitive")))
            assert m.main([*local, "--output", "-"]) == 3
            captured = capsys.readouterr()
            assert "sensitive" not in captured.err + captured.out
            report = m.parse_evidence(captured.out.encode())
            assert report["decision"] == "ERROR"
            assert any(f["finding_id"] == "raw-signature" for f in report["findings"])
    monkeypatch.setattr(m, "_RUN_SECONDS", 0)
    assert m.main(["doctor"]) == 3


def test_size_control(local: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    """A malformed provider encoding must invalidate an otherwise passing run."""
    api = p.CryptographyProvider()
    monkeypatch.setattr(api, "export_public_key", Mock(return_value=b""))
    report = m._new_report(m._arguments(local))
    with pytest.raises(p.ProviderError, match="encoding size"):
        m._measure(report, api, "ML-DSA-65")


@pytest.mark.parametrize("operation", ["fsync", "link"])
def test_cleanup(
    operation: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Leave no temporary file or partial report after publication failure."""
    monkeypatch.setattr(os, operation, Mock(side_effect=OSError))
    assert m.main(["doctor", "--output", str(tmp_path / "out")]) == 3
    assert not list(tmp_path.iterdir())


def test_no_replace(tmp_path: Path) -> None:
    """An existing name is protected even after preflight."""
    path = tmp_path / "out"
    path.write_bytes(b"untouched")
    with pytest.raises(FileExistsError):
        m._publish(path, b"new")
    assert path.read_bytes() == b"untouched"
    assert list(tmp_path.iterdir()) == [path]


if CLI:

    def test_pair(tmp_path: Path, local: list[str]) -> None:
        """Exercise all provider CLI paths with an explicit reference executable."""
        assert CLI
        binary = str(Path(CLI).resolve())
        args = ["--openssl", binary]
        assert m.main(["doctor", *args]) == 0
        path = tmp_path / "pair"
        assert m.main([*PAIR, *args, "--output", str(path)]) == 0
        doc = m.parse_evidence(path.read_bytes())
        assert len(doc["tests"]) == 54
        assert doc["limitations"] == ["Both interfaces share OpenSSL."]
        config = Path(local[3])
        policy = json.loads(config.read_bytes())
        policy["requirements"]["cross_provider_verification"] = True
        config.write_text(json.dumps(policy), encoding="utf-8")
        assert m.main([*local, *args]) == 0
