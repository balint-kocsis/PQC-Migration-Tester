"""Separate synthetic local latency from authenticated device observations."""

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import migration as m
import regression as r
from pqc_migration_tester import RESOURCE_DIR
from providers import CryptographyProvider


def digest(path: Path) -> str:
    """Pin only the exact synthetic fixture."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_target_timing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Compare a slower device independently of a faster local benchmark."""
    examples = RESOURCE_DIR / "examples"
    payload = examples / "sample.bin"
    policy = json.loads((examples / "local-5120.json").read_bytes())
    policy["requirements"]["target_device_validation"] = True
    policy["target_environment"] = "board-a"
    config, target = tmp_path / "policy", tmp_path / "target"
    config.write_text(json.dumps(policy), encoding="utf-8")
    profile = {
        "method_sha256": "1" * 64,
        "workload_sha256": "2" * 64,
        "environment_sha256": "3" * 64,
    }
    proof = dict(
        schema_version=3,
        environment="board-a",
        mode="pure",
        algorithm="ML-DSA-87",
        artifact_sha256=digest(payload),
        policy_sha256=digest(config),
        outcome="valid",
        timing_profile=profile,
    )
    provider = CryptographyProvider().metadata()

    def assess(
        local: int,
        code: int = 0,
        *,
        trusted: bool = True,
        supply: bool = True,
        **changes: object,
    ) -> m.EvidenceReport:
        timing = r.Benchmark(
            "ML-DSA-87",
            "cryptography",
            provider["version"],
            provider["backend"],
            provider["backend_version"],
            "in-process-api",
            "test OS",
            "test CPU",
            "3.13",
            1024,
            20,
            200,
            (
                r.Timing("keygen", 100, 200),
                r.Timing("sign", 100, 200),
                r.Timing("verify", 100, local),
            ),
        )
        data = {**proof, **changes}
        if data["schema_version"] == 1:
            data.pop("timing_profile")
        target.write_text(json.dumps(data), encoding="utf-8")
        args = [
            "assess",
            str(payload),
            "--policy",
            str(config),
            "--output",
            "-",
        ]
        if supply:
            args.extend(
                [
                    "--target",
                    str(target),
                    "--trusted-target-sha256",
                    digest(target) if trusted else "0" * 64,
                ]
            )
        with (
            patch.object(r, "benchmark", return_value=timing),
            patch.object(r, "cpu_model", return_value="test CPU"),
        ):
            assert m.main(args) == code
        out, err = capsys.readouterr()
        report = m.parse_evidence(out.encode())
        if code in (0, 1):
            assert f"Local synthetic 1 KiB in-process verify p95 {local} ns" in err
        else:
            assert "reference only" not in err
        return report

    first = assess(2_000_000, verify_p95_ns=1_000_000)
    second = assess(1_000_000, verify_p95_ns=90_000_000)
    assert first["decision"] == second["decision"] == "PASS"
    expected = dict(
        metric="target-verify-p95", origin="external", unit="ns", value=90_000_000
    )
    assert expected in second["measurements"]
    assert second["timing_profile"] == profile
    baseline, current = tmp_path / "before", tmp_path / "after"
    baseline.write_text(json.dumps(first), encoding="utf-8")

    def compare(doc: m.EvidenceReport, code: int, *, trusted: bool = True) -> str:
        current.write_text(json.dumps(doc), encoding="utf-8")
        args = [
            "compare",
            str(baseline),
            str(current),
            "--trusted-baseline-sha256",
            digest(baseline),
            "--trusted-current-sha256",
            digest(current) if trusted else "0" * 64,
            "--output",
            "-",
        ]
        assert m.main(args) == code
        out, err = capsys.readouterr()
        result = m.parse_evidence(out.encode())
        assert result["decision"] == ("PASS", "BLOCKED", "INCONCLUSIVE", "ERROR")[code]
        if not trusted:
            assert not result["measurements"]
        elif code == 0:
            assert [
                v["value"] for v in result["measurements"] if v["origin"] == "external"
            ] == [
                1_000_000,
                next(
                    v["value"]
                    for v in doc["measurements"]
                    if v["metric"] == "target-verify-p95"
                ),
            ]
        return err

    for finding in second["findings"]:
        if finding["finding_id"] == "verification-p95":
            finding["observation"] = "No numeric prose."
    summary = compare(second, 0)
    assert "Target verify p95  1 ms -> 90 ms  delta +89 ms" in summary
    assert (
        "Local synthetic 1 KiB in-process verify" in summary
        and "p95 -1000000 ns" in summary
    )
    assert "Target verify p95" not in compare(second, 2, trusted=False)
    assert "delta -0.5 ms" in compare(assess(1000, verify_p95_ns=500_000), 0)
    for field in profile:
        changed = json.loads(json.dumps(second))
        changed["timing_profile"][field] = "4" * 64
        summary = compare(changed, 2)
        assert "1 ms -> 90 ms  delta unavailable" in summary
        assert field.removesuffix("_sha256") in summary

    other_device = json.loads(json.dumps(second))
    other_device["target_environment"] = "board-b"
    assert "1 ms -> 90 ms  delta unavailable" in compare(other_device, 2)
    duplicate = json.loads(json.dumps(second))
    duplicate["measurements"].append(expected)
    assert "1 ms -> unavailable" in compare(duplicate, 2)

    other_host = json.loads(json.dumps(second))
    other_host["environment"]["os"] = "other build"
    summary = compare(other_host, 2)
    assert "delta +89 ms" in summary and "p95 -1000000 ns" not in summary
    legacy = assess(1000, schema_version=1, verify_p95_ns=90_000_000)
    assert "1 ms -> 90 ms  delta unavailable" in compare(legacy, 2)
    legacy["measurements"] = [
        v for v in legacy["measurements"] if v["metric"] != "target-verify-p95"
    ]
    assert "1 ms -> unavailable" in compare(legacy, 2)
    for change in (
        {"unit": "ms"},
        {"origin": "measured"},
        {"value": 1.5},
        {"value": 0},
    ):
        broken = json.loads(json.dumps(second))
        next(
            v for v in broken["measurements"] if v["metric"] == "target-verify-p95"
        ).update(change)
        assert "delta unavailable" in compare(broken, 2)
    for missing in (
        assess(1000, 2, supply=False),
        assess(1000, 2),
        assess(1000, 2, trusted=False, verify_p95_ns=1),
        assess(1000, 2, environment="other", verify_p95_ns=1),
        assess(1000, 2, artifact_sha256="f" * 64, verify_p95_ns=1),
        assess(1000, 2, policy_sha256="f" * 64, verify_p95_ns=1),
    ):
        assert not any(
            v["metric"] == "target-verify-p95" for v in missing["measurements"]
        )
        assert "delta unavailable" in compare(missing, 2)
    over = assess(1000, 1, verify_p95_ns=100_000_001)
    assert "100.000001 ms" in compare(over, 1)
    over["timing_profile"]["method_sha256"] = "5" * 64
    assert "delta unavailable" in compare(over, 1)
    failed = assess(1000, 3, outcome="error", verify_p95_ns=1)
    assert "1 ms -> unavailable" in compare(failed, 3)
    with pytest.raises(m.DocumentError):
        m.parse_evidence(json.dumps({**first, "timing_profile": {}}).encode())
