"""Exercise scoped migration decisions with synthetic artifacts and public vectors."""

import json
import os
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest

import regression as r
from migration import (
    DocumentError,
    LegacySignature,
    assess,
    parse_evidence,
    parse_policy,
)
from policy import Assessment, PolicyDocument
from providers import (
    Algorithm,
    CryptographyProvider,
    OpenSSLProvider,
    ProviderError,
    UnsupportedOperation,
    capability_for,
)

FIXTURES = Path(__file__).parent / "fixtures"
MESSAGE = b"\x72"


def encode(value: object) -> bytes:
    """Encode the exact document used in a test."""
    return json.dumps(value).encode()


@pytest.fixture
def policy() -> PolicyDocument:
    """Select an explicit single-provider scope with mandatory negatives."""
    doc = parse_policy((FIXTURES / "policy-v1.json").read_bytes())
    doc["requirements"] = {
        "cross_provider_verification": False,
        "independent_implementation": False,
        "target_device_validation": False,
        "legacy_verification": False,
        "negative_tests": True,
    }
    return doc


@pytest.fixture(scope="module")
def current() -> r.Snapshot:
    """Use actual self-verification with a synthetic exact-boundary timing."""
    adapter = CryptographyProvider()
    checks = r.verification_checks(adapter, adapter, "ML-DSA-65")
    timing = r.benchmark(adapter, "ML-DSA-65", warmup=0, samples=2)
    timing = replace(
        timing,
        cpu="fixture CPU",
        timings=(*timing.timings[:2], r.Timing("verify", 1, 5_000_000)),
    )
    return r.Snapshot(checks, [adapter.metadata()], timing)


def run(
    policy: PolicyDocument,
    current: r.Snapshot,
    candidate: Algorithm | None = "ML-DSA-65",
) -> Assessment:
    """Evaluate the same synthetic payload with explicit current evidence."""
    return assess(encode(policy), MESSAGE, candidate=candidate, current=current)


def test_determinism(policy: PolicyDocument, current: r.Snapshot) -> None:
    """Reordering observations preserves all findings and report validity."""
    result = run(policy, current)
    assert result.decision == "PASS"
    assert result == run(policy, replace(current, checks=current.checks[::-1]))
    report = json.loads((FIXTURES / "evidence-v1.json").read_bytes())
    report.update(
        findings=result.findings,
        limitations=result.limitations,
        decision=result.decision,
    )
    assert parse_evidence(encode(report))["decision"] == "PASS"


def test_storage(policy: PolicyDocument) -> None:
    """Reproduce the 4096-byte example and check sizes against real encodings."""
    adapter = CryptographyProvider()
    for case in json.loads((FIXTURES / "storage-v1.json").read_bytes()):
        algorithm = case["algorithm"]
        cap = capability_for(algorithm)
        private, public = adapter.generate_test_key(cap)
        signature = adapter.sign(private, MESSAGE, cap, context=b"")
        assert len(signature) == case["signature_bytes"]
        policy["target_algorithm"] = algorithm
        limits = policy["constraints"]
        limits["max_signature_bytes"] = case["budget_bytes"]
        limits["max_public_key_bytes"] = len(adapter.export_public_key(public, "raw"))
        for fmt in ("der", "pem"):
            size = len(adapter.export_public_key(public, fmt))
            limits["serialized_public_key"] = {"format": fmt, "max_bytes": size}
            result = run(policy, r.Snapshot([], [], None), algorithm)
            raw, key, encoded = result.findings[:3]
            margin = case["margin_bytes"]
            assert raw["status"] == ("BLOCKED" if margin < 0 else "PASS")
            assert (
                f"{abs(margin)} bytes " + ("excess" if margin < 0 else "remaining")
                in raw["observation"]
            )
            assert key["status"] == encoded["status"] == "PASS"
            assert all("0 bytes remaining" in f["observation"] for f in (key, encoded))
            assert result.decision == ("BLOCKED" if margin < 0 else "INCONCLUSIVE")


@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_limits(policy: PolicyDocument, current: r.Snapshot, delta: int) -> None:
    """Check each side of the inclusive raw, encoded, detached and p95 budgets."""
    policy["constraints"] = {
        "max_signature_bytes": 3309 + delta,
        "max_public_key_bytes": 1952 + delta,
        "max_verify_p95_ms": (5_000_000 + delta) / 1_000_000,
        "serialized_public_key": {"format": "der", "max_bytes": 1974 + delta},
        "serialized_artifact": {"format": "detached", "max_bytes": 3310 + delta},
    }
    result = run(policy, current)
    budgets = [f for f in result.findings if f["requirement_id"] == "FR-04"]
    assert len(budgets) == 5
    assert (
        {f["status"] for f in budgets}
        == {result.decision}
        == {"BLOCKED" if delta < 0 else "PASS"}
    )
    policy["constraints"]["serialized_artifact"] = {
        "format": "container",
        "max_bytes": 999999,
    }
    assert run(policy, current).findings[3]["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_algorithm", "ML-DSA-44"),
        ("target_algorithm", "Ed25519"),
        ("legacy_policy.allowed_algorithms", ["ML-DSA-44"]),
        ("legacy_policy.allowed_algorithms", ["Ed25519", "Ed25519"]),
        ("legacy_policy.authorization", {"timestamp": "2020"}),
        (
            "legacy_policy.authorization",
            {"artifact_sha256": "a" * 64, "public_key_sha256": "f" * 63},
        ),
        ("legacy_policy.allow_new_classical_only_artifacts", 1),
        ("requirements.independent_implementation", True),
        ("target_environment", "board\n"),
        ("constraints.max_public_key_bytes", 0),
        ("constraints.max_signature_bytes", 2**53),
        ("constraints.max_verify_p95_ms", 2**53),
        ("constraints.serialized_public_key", {"format": "raw", "max_bytes": 16}),
        ("constraints.serialized_artifact", {"format": "detached", "max_bytes": 1.0}),
        ("constraints.serialized_artifact", {"format": "detached", "max_bits": 1}),
        ("constraints.serialized_artifact", {"format": "container", "max_bytes": 0}),
        ("constraints.serialized_public_key", {"format": "pem", "max_bytes": 2**53}),
    ],
)
def test_invalid_policy(policy: PolicyDocument, field: str, value: object) -> None:
    """Reject invalid migration profiles, ambiguous budgets and provenance."""
    doc = json.loads(encode(policy))
    parent, _, key = field.rpartition(".")
    (doc[parent] if parent else doc)[key] = value
    with pytest.raises(DocumentError):
        parse_policy(encode(doc))


def test_precedence(policy: PolicyDocument, current: r.Snapshot) -> None:
    """Execution errors outrank prohibitions, which outrank missing evidence."""
    missing = replace(current, benchmark=None)
    assert run(policy, missing).decision == "INCONCLUSIVE"
    assert run(policy, missing, "Ed25519").decision == "BLOCKED"
    failed = replace(missing, checks=[*current.checks, r.Check("additional", "error")])
    result = run(policy, failed, "Ed25519")
    assert result.decision == "ERROR"
    assert {f["status"] for f in result.findings} == {
        "PASS",
        "BLOCKED",
        "ERROR",
        "INCONCLUSIVE",
    }
    assert (
        run(
            policy,
            replace(current, checks=[*current.checks, r.Check("other", "failed")]),
        ).decision
        == "BLOCKED"
    )


def test_no_fallback(policy: PolicyDocument, current: r.Snapshot) -> None:
    """A permissive issuance flag cannot change the mandatory migration target."""
    assert run(policy, current, None).decision == "INCONCLUSIVE"
    assert run(policy, current, "ECDSA-P256").decision == "BLOCKED"
    policy["legacy_policy"]["allow_new_classical_only_artifacts"] = True
    assert run(policy, current, "Ed25519").decision == "BLOCKED"
    assert run(policy, current, "ML-DSA-44").decision == "BLOCKED"


def test_required_checks(policy: PolicyDocument, current: r.Snapshot) -> None:
    """Each positive and required negative needs complete evidence."""
    for index, check in enumerate(current.checks):
        for status in ("unsupported", "skipped", "passed", "error", "failed"):
            checks = list(current.checks)
            checks[index] = r.Check(check.test_id, status)
            result = run(policy, replace(current, checks=checks))
            assert result.decision == {"error": "ERROR", "failed": "BLOCKED"}.get(
                status, "INCONCLUSIVE"
            )
    positives = replace(current, checks=current.checks[:3])
    assert run(policy, positives).decision == "INCONCLUSIVE"
    policy["requirements"]["negative_tests"] = False
    assert run(policy, positives).decision == "PASS"
    assert (
        run(policy, replace(current, checks=list(current.checks) * 2)).decision
        == "ERROR"
    )
    assert (
        run(policy, replace(current, providers=list(current.providers) * 2)).decision
        == "ERROR"
    )


def test_consistency(policy: PolicyDocument, current: r.Snapshot) -> None:
    """Reject mismatched scope, false acceptance and unsupported profiles."""
    last = current.checks[-1]
    assert last.evidence
    for field, value in (
        ("algorithm", "ML-DSA-44"),
        ("context_hex", ""),
        ("mode", "prehash"),
        ("signer_provider_id", None),
        ("verifier_provider_id", "openssl"),
        ("test_id", "other"),
        ("observed", "unsupported"),
        ("observed", "valid"),
        ("observed", "error"),
        ("expected", "valid"),
    ):
        evidence = json.loads(encode(last.evidence))
        evidence[field] = value
        checks = [*current.checks[:-1], replace(last, evidence=evidence)]
        result = run(policy, replace(current, checks=checks))
        assert result.decision == {"error": "ERROR", "valid": "BLOCKED"}.get(
            str(value), "INCONCLUSIVE"
        )
    provider = current.providers[0].copy()
    provider["capabilities"] = []
    assert (
        run(policy, replace(current, providers=[provider])).decision == "INCONCLUSIVE"
    )


def test_local_p95(policy: PolicyDocument, current: r.Snapshot) -> None:
    """Require compatible local verification timings with provenance."""
    t = current.benchmark
    assert t
    for timing in (
        None,
        replace(t, cpu="unknown"),
        replace(t, backend_version="changed"),
        replace(t, provider="openssl"),
        replace(t, method="cli-end-to-end"),
        replace(t, algorithm="ML-DSA-44"),
        replace(t, message_bytes=1),
        replace(t, samples=0),
        replace(t, warmup=-1),
        replace(t, timings=t.timings[:2]),
        replace(t, timings=(*t.timings[:2], r.Timing("verify", 0, 0))),
    ):
        assert (
            run(policy, replace(current, benchmark=timing)).decision == "INCONCLUSIVE"
        )


def test_cross_provider(policy: PolicyDocument, current: r.Snapshot) -> None:
    """A same-provider check cannot stand in for two directions."""
    policy["requirements"]["cross_provider_verification"] = True
    assert run(policy, current).decision == "INCONCLUSIVE"


if cli := os.getenv("PQC_TEST_OPENSSL"):

    def test_interoperability(policy: PolicyDocument, current: r.Snapshot) -> None:
        """Both real directions satisfy interface testing only."""
        assert cli
        api, other = CryptographyProvider(), OpenSSLProvider(Path(cli))
        checks = r.interoperability(api, other, "ML-DSA-65")
        policy["requirements"]["cross_provider_verification"] = True
        pair = r.Snapshot(checks, [api.metadata(), other.metadata()], current.benchmark)
        assert run(policy, pair).decision == "PASS"
        for half in (checks[:9], checks[9:]):
            assert run(policy, replace(pair, checks=half)).decision == "INCONCLUSIVE"
        policy["requirements"]["independent_implementation"] = True
        assert run(policy, pair).decision == "INCONCLUSIVE"


@pytest.fixture
def legacy(policy: PolicyDocument) -> LegacySignature:
    """Authorize the public RFC 8032 section 7.1 TEST 2 only for this fixture."""
    adapter = CryptographyProvider()
    key = adapter.import_public_key(
        bytes.fromhex(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        ),
        capability_for("Ed25519"),
        "raw",
    )
    der = adapter.export_public_key(key, "der")
    policy["requirements"]["legacy_verification"] = True
    policy["legacy_policy"]["authorization"] = {
        "artifact_sha256": sha256(MESSAGE).hexdigest(),
        "public_key_sha256": sha256(der).hexdigest(),
    }
    return LegacySignature(
        "Ed25519",
        der,
        bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ),
    )


def test_legacy(
    policy: PolicyDocument, current: r.Snapshot, legacy: LegacySignature
) -> None:
    """A valid historical signature requires trusted material and cannot authorize issuance."""

    def verify(
        material: LegacySignature,
        artifact: bytes = MESSAGE,
        candidate: Algorithm = "ML-DSA-65",
    ) -> str:
        return assess(
            encode(policy),
            artifact,
            candidate=candidate,
            current=current,
            legacy=material,
        ).decision

    assert verify(legacy) == "PASS"
    assert verify(legacy, candidate="Ed25519") == "BLOCKED"
    assert verify(legacy, b"other") == "BLOCKED"
    assert verify(replace(legacy, public_key_der=b"bad")) == "BLOCKED"
    assert verify(replace(legacy, signature=b"bad")) == "BLOCKED"
    assert verify(replace(legacy, algorithm="ECDSA-P256")) == "BLOCKED"
    assert run(policy, current).decision == "INCONCLUSIVE"
    with pytest.raises(DocumentError):
        verify(replace(legacy, public_key_der=b"a" * 8193))
    policy["legacy_policy"].pop("authorization")
    assert verify(legacy) == "INCONCLUSIVE"
    policy["legacy_policy"]["allowed_algorithms"] = []
    assert verify(legacy) == "BLOCKED"


@pytest.mark.parametrize(
    "error,expected", [(UnsupportedOperation, "INCONCLUSIVE"), (ProviderError, "ERROR")]
)
def test_legacy_errors(
    policy: PolicyDocument,
    current: r.Snapshot,
    legacy: LegacySignature,
    monkeypatch: pytest.MonkeyPatch,
    error: type[Exception],
    expected: str,
) -> None:
    """Distinguish unavailable verification from execution failure."""
    monkeypatch.setattr(CryptographyProvider, "verify", Mock(side_effect=error))
    assert (
        assess(
            encode(policy),
            MESSAGE,
            candidate="ML-DSA-65",
            current=current,
            legacy=legacy,
        ).decision
        == expected
    )


def test_target_binding(policy: PolicyDocument, current: r.Snapshot) -> None:
    """Require a separately authenticated result bound to the exact assessment."""
    policy["requirements"]["target_device_validation"] = True
    policy["target_environment"] = "board-v2"
    doc = encode(policy)
    target = dict(
        schema_version=1,
        artifact_sha256=sha256(MESSAGE).hexdigest(),
        policy_sha256=sha256(doc).hexdigest(),
        environment="board-v2",
        algorithm="ML-DSA-65",
        mode="pure",
        outcome="valid",
        verify_p95_ns=5_000_000,
    )

    def verify(data: bytes, pin: str | None) -> str:
        return assess(
            doc,
            MESSAGE,
            candidate="ML-DSA-65",
            current=current,
            target_bytes=data,
            trusted_target_sha256=pin,
        ).decision

    def authenticated(**changes: object) -> str:
        data = encode({**target, **changes})
        return verify(data, sha256(data).hexdigest())

    assert authenticated() == "PASS"
    assert run(policy, current).decision == "INCONCLUSIVE"
    assert verify(encode(target), None) == "INCONCLUSIVE"
    assert (
        verify(encode(target) + b" ", sha256(encode(target)).hexdigest())
        == "INCONCLUSIVE"
    )
    assert authenticated(environment="board-v1") == "INCONCLUSIVE"
    assert authenticated(algorithm="ML-DSA-87") == "INCONCLUSIVE"
    assert authenticated(artifact_sha256="b" * 64) == "INCONCLUSIVE"
    assert authenticated(policy_sha256="f" * 64) == "INCONCLUSIVE"
    assert authenticated(outcome="unsupported") == "INCONCLUSIVE"
    assert authenticated(outcome="invalid") == "BLOCKED"
    assert authenticated(outcome="error") == "ERROR"
    assert authenticated(verify_p95_ns=5_000_001) == "BLOCKED"
    for extra in (
        {"trusted": True},
        {"timestamp": 1},
        {"mode": "hash"},
        {"verify_p95_ns": 0},
        {"verify_p95_ns": True},
        {"verify_p95_ms": 1},
        {"outcome": "pass"},
    ):
        with pytest.raises(DocumentError):
            authenticated(**extra)
    del target["verify_p95_ns"]
    assert authenticated() == "INCONCLUSIVE"
    profile = {
        "method_sha256": "1" * 64,
        "workload_sha256": "2" * 64,
        "environment_sha256": "3" * 64,
    }
    for invalid_profile in (
        {"timing_profile": profile},
        {"schema_version": 3},
        {"schema_version": 3, "timing_profile": {"method_sha256": "1" * 64}},
        {"schema_version": 3, "timing_profile": {**profile, "workload_sha256": ""}},
        {"schema_version": 3, "timing_profile": profile, "context_hex": ""},
    ):
        with pytest.raises(DocumentError):
            authenticated(verify_p95_ns=1, **invalid_profile)
    policy.pop("target_environment")
    doc = encode(policy)
    assert (
        authenticated(policy_sha256=sha256(doc).hexdigest(), verify_p95_ns=1)
        == "INCONCLUSIVE"
    )


def test_policy_precision(policy: PolicyDocument) -> None:
    """Refuse a sub-boundary decimal that binary float rounds up to 5 ms."""
    data = encode(policy)
    with pytest.raises(DocumentError):
        parse_policy(data.replace(b"5.0", b"4.999999999999999999"))
    policy["constraints"]["max_signature_bytes"] = 2**53 - 1
    assert parse_policy(encode(policy)) == policy


def test_scope_and_bounds(policy: PolicyDocument, current: r.Snapshot) -> None:
    """Reject off-scope device reports and oversized evidence before evaluation."""
    with pytest.raises(DocumentError):
        assess(
            encode(policy),
            MESSAGE,
            candidate="ML-DSA-65",
            current=current,
            target_bytes=b"{}",
        )
    with pytest.raises(DocumentError):
        run(policy, replace(current, checks=[current.checks[0]] * 4097))
    with pytest.raises(DocumentError):
        run(policy, replace(current, providers=[current.providers[0]] * 33))


def test_unapproved_key(
    policy: PolicyDocument,
    current: r.Snapshot,
    legacy: LegacySignature,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Avoid passing unauthorized material to native key parsers."""
    parse = Mock(side_effect=AssertionError)
    monkeypatch.setattr(CryptographyProvider, "import_public_key", parse)
    result = assess(
        encode(policy),
        MESSAGE,
        candidate="ML-DSA-65",
        current=current,
        legacy=replace(legacy, public_key_der=b"untrusted"),
    )
    assert result.decision == "BLOCKED"
    parse.assert_not_called()


def test_legacy_p256(policy: PolicyDocument, current: r.Snapshot) -> None:
    """Exercise an explicit synthetic P-256 source and reject malformed pinned DER."""
    api = CryptographyProvider()
    cap = capability_for("ECDSA-P256")
    private, public = api.generate_test_key(cap)
    signature = api.sign(private, MESSAGE, cap, context=b"")
    policy["source_algorithm"] = "ECDSA-P256"
    policy["legacy_policy"]["allowed_algorithms"] = ["ECDSA-P256"]
    policy["requirements"]["legacy_verification"] = True
    for der, expected in (
        (api.export_public_key(public, "der"), "PASS"),
        (b"malformed", "BLOCKED"),
    ):
        policy["legacy_policy"]["authorization"] = {
            "artifact_sha256": sha256(MESSAGE).hexdigest(),
            "public_key_sha256": sha256(der).hexdigest(),
        }
        result = assess(
            encode(policy),
            MESSAGE,
            candidate="ML-DSA-65",
            current=current,
            legacy=LegacySignature("ECDSA-P256", der, signature),
        )
        assert result.decision == expected
