"""Verify migration-specific comparisons, vector coverage and interoperability."""

import json
import os
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import get_args
from unittest.mock import Mock

import pytest

import regression as r
from migration import parse_evidence
from providers import (
    Algorithm,
    CryptographyProvider,
    OpenSSLProvider,
    ProviderError,
    UnsupportedOperation,
)

CLI = os.getenv("PQC_TEST_OPENSSL")
ADAPTERS: list[r.Adapter] = [CryptographyProvider()]
if CLI:
    ADAPTERS.append(OpenSSLProvider(Path(CLI)))


@pytest.mark.parametrize("provider", ADAPTERS)
def test_vectors(provider: r.Adapter) -> None:
    """Check all public vectors and compatibility with the evidence schema."""
    results = r.verify_vectors(provider)
    assert len({c.test_id for c in results}) == len(results) == 60
    assert all(c.status == "passed" for c in results)
    evidence = [c.evidence for c in results if c.evidence]
    assert len(evidence) == 60
    assert sum(e["observed"] == "invalid" for e in evidence) == 46
    assert all(e["vector"] for e in evidence)
    report = json.loads(
        (Path(__file__).parent / "fixtures/evidence-v1.json").read_bytes()
    )
    report.update(tests=evidence, providers=[provider.metadata()])
    assert parse_evidence(json.dumps(report).encode())["tests"] == evidence


def test_integrity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject an altered vector suite before evaluating it."""
    monkeypatch.setattr(r, "_VECTOR_DIR", tmp_path)
    (tmp_path / "acvp.json").write_bytes(b"[]")
    with pytest.raises(ValueError, match="integrity"):
        r.verify_vectors(CryptographyProvider())


def test_unexpected_acceptance(monkeypatch: pytest.MonkeyPatch) -> None:
    """Record every false acceptance even when other checks succeed."""
    provider = CryptographyProvider()
    monkeypatch.setattr(provider, "verify", Mock(return_value=True))
    assert sum(c.status == "failed" for c in r.verify_vectors(provider)) == 46


@pytest.mark.parametrize(
    "failure,status", [(UnsupportedOperation, "unsupported"), (ProviderError, "error")]
)
def test_unavailable_direction(failure: type[ProviderError], status: str) -> None:
    """Retain the reverse direction and distinguish unexecuted checks."""
    cli = Mock(spec=OpenSSLProvider)
    cli.generate_test_key.side_effect = failure
    cli.import_public_key.side_effect = failure
    checks = r.interoperability(cli, CryptographyProvider(), "Ed25519")
    assert checks[0].status == status
    assert [c.status for c in checks[1:9]] == ["skipped"] * 8
    assert [c.status for c in checks[9:]] == [status] * 8


if CLI:

    @pytest.mark.parametrize("algorithm", get_args(Algorithm))
    def test_interoperability(algorithm: Algorithm) -> None:
        """Require both directions and all negative cases on the reference CLIs."""
        checks = r.interoperability(ADAPTERS[0], ADAPTERS[1], algorithm)
        assert len(checks) == (18 if algorithm.startswith("ML-DSA") else 16)
        assert all(c.status == "passed" for c in checks)
        assert {
            (c.evidence["signer_provider_id"], c.evidence["verifier_provider_id"])
            for c in checks
            if c.evidence
        } == {("cryptography", "openssl"), ("openssl", "cryptography")}


def test_provenance() -> None:
    """Different adapter names and versions cannot demonstrate independence."""
    first = CryptographyProvider().metadata()
    second = first.copy()
    second["provider_id"] = "openssl"
    second["backend_version"] = "another version"
    assert r.independence(first, second) == "shared"
    second["backend"] = "unverified"
    assert r.independence(first, second) == "unknown"


def test_statistics(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exclude warm-up and use nearest-rank p95 with an even sample count."""
    ticks = iter(t for duration in [500, *range(1, 21)] for t in (0, duration))
    monkeypatch.setattr(time, "perf_counter_ns", lambda: next(ticks))
    assert r._measure("sign", lambda: True, 1, 20) == r.Timing("sign", 10.5, 19)
    with pytest.raises(ValueError):
        r.benchmark(CryptographyProvider(), "Ed25519", samples=0)


@pytest.fixture
def baseline() -> r.Snapshot:
    """Build a short comparable run with an explicit CPU identity."""
    provider = CryptographyProvider()
    timing = r.benchmark(provider, "ML-DSA-44", warmup=1, samples=3)
    assert timing.method == "in-process-api"
    assert timing.message_bytes == 1024
    return r.Snapshot(
        r.verify_vectors(provider),
        [provider.metadata()],
        replace(timing, cpu="test CPU"),
    )


def test_comparison(baseline: r.Snapshot) -> None:
    """Report changed outcomes, capability loss and signed timing deltas."""
    assert baseline.benchmark
    checks = list(baseline.checks)
    evidence = checks[0].evidence
    assert evidence
    changed = evidence.copy()
    changed["observed"] = "invalid" if evidence["observed"] == "valid" else "valid"
    checks[0] = replace(checks[0], status="failed", evidence=changed)
    provider = baseline.providers[0].copy()
    provider["capabilities"] = provider["capabilities"][1:]
    timings = tuple(replace(t, p95_ns=t.p95_ns + 1) for t in baseline.benchmark.timings)
    current = r.Snapshot(
        checks, [provider], replace(baseline.benchmark, timings=timings)
    )
    comparison = r.compare(baseline, current)
    assert comparison.changed_tests == (checks[0].test_id,)
    assert comparison.lost == (("cryptography", "Ed25519", "pure", False),)
    assert comparison.lost == r.compare(current, baseline).gained
    assert [t.p95_ns for t in comparison.timing_deltas] == [1, 1, 1]
    assert r.compare(baseline, baseline).status == "comparable"


def test_version_change(baseline: r.Snapshot) -> None:
    """Keep matching identities independent of benchmark version compatibility."""
    timing = baseline.benchmark
    assert timing
    provider = baseline.providers[0].copy()
    provider["version"] = "synthetic-upgrade"
    upgraded = replace(timing, version=provider["version"])
    current = replace(baseline, benchmark=upgraded, providers=[provider])
    assert not r._deltas(timing, upgraded)
    diff = r.compare(baseline, current)
    assert diff.status == "inconclusive"
    assert diff.matched_checks == 60
    assert not (diff.changed_tests or diff.lost or diff.gained or diff.timing_deltas)
    assert diff.timing_issue == "Benchmark provider version changed."


def test_windows_build(monkeypatch: pytest.MonkeyPatch, baseline: r.Snapshot) -> None:
    """Keep distinct Windows builds apart even when kernel32 is unchanged."""
    timing = baseline.benchmark
    assert timing
    monkeypatch.setattr(sys, "platform", "win32")
    version = Mock(platform_version=(10, 0, 26100))
    version.__getitem__ = Mock(return_value=(10, 0, 26200))
    monkeypatch.setattr(sys, "getwindowsversion", lambda: version, raising=False)
    assert r.system_version() == "Windows 10.0.26200"
    first = replace(baseline, benchmark=replace(timing, os="Windows 10.0.26100"))
    second = replace(baseline, benchmark=replace(timing, os=r.system_version()))
    result = r.compare(first, second)
    assert result.status == "inconclusive" and not result.timing_deltas


def test_incomparable(baseline: r.Snapshot) -> None:
    """Missing, duplicate, skipped or incompatible evidence is inconclusive."""
    timing = baseline.benchmark
    assert timing
    for checks in (
        [],
        baseline.checks[:-1],
        list(baseline.checks) * 2,
        [r.Check("missing", "skipped")],
    ):
        comparison = r.compare(baseline, replace(baseline, checks=checks))
        assert comparison.status == "inconclusive"
        assert comparison.matched_checks is None
    for other in (
        None,
        replace(timing, cpu=""),
        replace(timing, method="cli-end-to-end"),
        replace(timing, samples=10),
        replace(timing, timings=()),
        replace(timing, version="other"),
    ):
        result = r.compare(baseline, replace(baseline, benchmark=other))
        assert result.status == "inconclusive"
        assert not result.timing_deltas


def test_mismatched_evidence(baseline: r.Snapshot) -> None:
    """Reject altered vector provenance and missing benchmark provider data."""
    checks = list(baseline.checks)
    evidence = checks[0].evidence
    assert evidence and evidence["vector"]
    changed = evidence.copy()
    changed["vector"] = {**evidence["vector"], "revision": "different"}
    checks[0] = replace(checks[0], evidence=changed)
    assert (
        r.compare(baseline, replace(baseline, checks=checks)).status == "inconclusive"
    )
    assert not r.compare(baseline, replace(baseline, providers=[])).timing_deltas


def test_bad_benchmark_control() -> None:
    """Prevent a rejected control signature from becoming a timing result."""
    with pytest.raises(ProviderError, match="control signature"):
        r._measure("verify", lambda: False, 1, 2)
