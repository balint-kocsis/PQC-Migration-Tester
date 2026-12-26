"""Offline signature verification, interoperability and regression evidence."""

import hashlib
import json
import os
import platform
import statistics
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, fields
from functools import partial
from pathlib import Path
from typing import Literal, TypedDict, get_args

from pqc_migration_tester import RESOURCE_DIR
from providers import (
    Algorithm,
    CryptographyProvider,
    OpenSSLProvider,
    ProviderError,
    ProviderEvidence,
    PublicKeyFormat,
    UnsupportedOperation,
    capability_for,
    remaining_time,
)

EvidenceOrigin = Literal["measured", "standardized", "calculated", "external"]
Outcome = Literal["valid", "invalid", "error", "unsupported"]


class VectorReference(TypedDict):
    """Identify the exact upstream vector revision and digest."""

    source: str
    revision: str
    sha256: str


class TestEvidence(TypedDict):
    """Record the expected and observed outcome for a named check."""

    test_id: str
    algorithm: Algorithm
    mode: str
    context_hex: str
    signer_provider_id: str | None
    verifier_provider_id: str
    vector: VectorReference | None
    expected: Outcome
    observed: Outcome


class Measurement(TypedDict):
    """Record a bounded numeric observation in an explicit unit."""

    metric: str
    value: int | float
    unit: Literal["bytes", "ms", "ns", "count"]
    origin: EvidenceOrigin


Adapter = CryptographyProvider | OpenSSLProvider
Status = Literal["passed", "failed", "unsupported", "skipped", "error"]
_VECTOR_DIR = RESOURCE_DIR / "vectors"
_SUITES = (
    VectorReference(
        source="acvp",
        revision="3adf0837732eab0f801b387692b2db2166687208",
        sha256="4b966765f52deee580678b3ce29732446415b0b87ceb659331afbb36038e77fc",
    ),
    VectorReference(
        source="wycheproof",
        revision="cb2308fa39a7451e03405ef4796d62dc9924d82d",
        sha256="70caa44b5d366e2b36b854e5d0baa1a5e87fa719600adef1606e7dd2f53a4036",
    ),
)


@dataclass(frozen=True)
class Check:
    """Keep skipped work separate from observed verification evidence."""

    test_id: str
    status: Status
    evidence: TestEvidence | None = None


def independence(
    first: ProviderEvidence, second: ProviderEvidence
) -> Literal["shared", "unknown"]:
    """Classify known common implementations conservatively across versions."""
    if first["backend"] == second["backend"] == "OpenSSL":
        return "shared"
    return "unknown"


def _identity(adapter: Adapter) -> str:
    if isinstance(adapter, OpenSSLProvider):
        return "openssl"
    if isinstance(adapter, CryptographyProvider):
        return "cryptography"
    raise UnsupportedOperation("Unknown provider interface")


def _verify(
    test_id: str,
    algorithm: Algorithm,
    verifier: Adapter,
    context: bytes,
    expected: Outcome,
    operation: Callable[[], bool],
    *,
    signer: Adapter | None = None,
    vector: VectorReference | None = None,
) -> Check:
    observed: Outcome
    status: Status
    try:
        observed = "valid" if operation() else "invalid"
        status = "passed" if observed == expected else "failed"
    except UnsupportedOperation:
        observed, status = "unsupported", "unsupported"
    except (ProviderError, ValueError):
        observed, status = "error", "error"
    evidence = TestEvidence(
        test_id=test_id,
        algorithm=algorithm,
        mode=capability_for(algorithm)["mode"],
        context_hex=context.hex(),
        signer_provider_id=_identity(signer) if signer else None,
        verifier_provider_id=_identity(verifier),
        vector=vector,
        expected=expected,
        observed=observed,
    )
    return Check(test_id, status, evidence)


@dataclass(frozen=True)
class VectorCase:
    """Keep immutable pinned inputs separate from each verifier's results."""

    source: str
    revision: str
    sha256: str
    id: str
    algorithm: Algorithm
    context: str
    pk: str
    message: str
    signature: str
    expected: Outcome

    def reference(self) -> VectorReference:
        """Return a fresh evidence record for this case."""
        return VectorReference(
            source=self.source, revision=self.revision, sha256=self.sha256
        )


def vector_cases(algorithm: Algorithm | None) -> tuple[VectorCase, ...]:
    """Read and authenticate the pinned suites once for this operation."""
    cases = []
    for suite in _SUITES:
        source = suite["source"]
        with (_VECTOR_DIR / f"{source}.json").open("rb") as stream:
            raw = stream.read(1_100_001)
        data = raw.replace(b"\r\n", b"\n")
        if len(raw) > 1_100_000 or hashlib.sha256(data).hexdigest() != suite["sha256"]:
            raise ValueError("Vector integrity check failed")
        for case in json.loads(data):
            if algorithm is None or case["algorithm"] == algorithm:
                cases.append(VectorCase(**suite, **case))
    return tuple(cases)


def verify_vectors(adapter: Adapter, algorithm: Algorithm | None = None) -> list[Check]:
    """Run the pinned offline public verification set after integrity checks."""
    return [verify_case(adapter, case) for case in vector_cases(algorithm)]


def verify_case(adapter: Adapter, case: VectorCase) -> Check:
    """Execute a loaded public vector with the selected adapter."""
    cap = capability_for(case.algorithm)
    context = bytes.fromhex(case.context)

    def verify() -> bool:
        key = adapter.import_public_key(
            bytes.fromhex(case.pk),
            cap,
            "raw" if case.source == "acvp" else "der",
        )
        return adapter.verify(
            key,
            bytes.fromhex(case.message),
            bytes.fromhex(case.signature),
            cap,
            context=context,
        )

    return _verify(
        f"{_identity(adapter)}-{case.id}",
        case.algorithm,
        adapter,
        context,
        case.expected,
        verify,
        vector=case.reference(),
    )


def verification_labels(algorithm: Algorithm) -> list[str]:
    """Identify every required transfer and negative control in a direction."""
    labels = [
        "raw",
        "der",
        "pem",
        "message",
        "signature",
        "truncated",
        "key",
        "encoding",
    ]
    if capability_for(algorithm)["supports_context"]:
        labels.append("context")
    return labels


def verification_checks(
    signer: Adapter, verifier: Adapter, algorithm: Algorithm
) -> list[Check]:
    """Run a single verification direction, including a same-adapter control."""
    cap = capability_for(algorithm)
    context = b"\x00migration" if cap["supports_context"] else b""
    message = b"synthetic migration check\x00"
    prefix = f"{algorithm}-{_identity(signer)}-{_identity(verifier)}"
    labels = verification_labels(algorithm)
    try:
        private, public = signer.generate_test_key(cap)
        signature = signer.sign(private, message, cap, context=context)
    except (ProviderError, ValueError) as error:
        status: Status = (
            "unsupported" if isinstance(error, UnsupportedOperation) else "error"
        )
        return [
            Check(prefix + "-sign", status),
            *(Check(prefix + "-" + label, "skipped") for label in labels),
        ]

    def check(label: str, verification_context: bytes) -> bool:
        encoding: PublicKeyFormat = "raw"
        if label == "der" or label == "encoding":
            encoding = "der"
        elif label == "pem":
            encoding = "pem"
        encoded = signer.export_public_key(public, encoding)
        if label == "encoding":
            try:
                verifier.import_public_key(encoded + b"\x00", cap, encoding)
            except ValueError:
                return False
            return True
        key = verifier.import_public_key(encoded, cap, encoding)
        if label == "key":
            _, key = verifier.generate_test_key(cap)
        candidate = signature
        if label == "signature":
            candidate = signature[:-1] + bytes([signature[-1] ^ 1])
        elif label == "truncated":
            candidate = signature[:-1]
        return verifier.verify(
            key,
            message + b"!" if label == "message" else message,
            candidate,
            cap,
            context=verification_context,
        )

    results = []
    for label in labels:
        verification_context = b"changed" if label == "context" else context
        results.append(
            _verify(
                prefix + "-" + label,
                algorithm,
                verifier,
                verification_context,
                "valid" if label in get_args(PublicKeyFormat) else "invalid",
                partial(check, label, verification_context),
                signer=signer,
            )
        )
    return results


def interoperability(
    first: Adapter, second: Adapter, algorithm: Algorithm
) -> list[Check]:
    """Transfer public material in both directions and retain every outcome."""
    if _identity(first) == _identity(second):
        raise ValueError("Two distinct provider interfaces required")
    return verification_checks(first, second, algorithm) + verification_checks(
        second, first, algorithm
    )


@dataclass(frozen=True)
class Timing:
    """Summarize one operation, including the nearest-rank 95th percentile."""

    operation: Literal["keygen", "sign", "verify"]
    median_ns: float
    p95_ns: int


@dataclass(frozen=True)
class Benchmark:
    """Bind adapter measurements to the exact workload and environment."""

    algorithm: Algorithm
    provider: str
    version: str
    backend: str
    backend_version: str
    method: Literal["in-process-api", "cli-end-to-end"]
    os: str
    cpu: str
    python: str
    message_bytes: int
    warmup: int
    samples: int
    timings: tuple[Timing, ...]
    architecture: str | None = None


def _measure(
    operation: Literal["keygen", "sign", "verify"],
    call: Callable[[], object],
    warmup: int,
    samples: int,
) -> Timing:
    durations = []
    for index in range(warmup + samples):
        remaining_time()
        start = time.perf_counter_ns()
        result = call()
        elapsed = time.perf_counter_ns() - start
        if result is False:
            raise ProviderError("Benchmark verification rejected its control signature")
        if index >= warmup:
            durations.append(elapsed)
    durations.sort()
    return Timing(
        operation, statistics.median(durations), durations[(95 * samples - 1) // 100]
    )


def cpu_model() -> str:
    """Identify the local benchmark CPU when available."""
    if sys.platform == "win32":
        return os.environ.get("PROCESSOR_IDENTIFIER", "")
    if sys.platform == "linux":
        try:
            with Path("/proc/cpuinfo").open(encoding="utf-8") as cpuinfo:
                for line in cpuinfo.read(8192).splitlines():
                    if line.startswith("model name"):
                        return line.partition(":")[2].strip()
        except OSError:
            return ""
    return ""


def system_version() -> str:
    """Avoid implicit ver and uname subprocesses during local assessments."""
    if sys.platform == "win32":
        # platform_version is the kernel32 DLL version, which may lag the OS.
        return "Windows " + ".".join(map(str, sys.getwindowsversion()[:3]))
    if sys.platform == "linux":
        return " ".join(
            ("Linux", platform.release(), platform.machine(), *platform.libc_ver())
        )
    return sys.platform


def benchmark(
    adapter: Adapter,
    algorithm: Algorithm,
    *,
    warmup: int = 20,
    samples: int = 200,
    _metadata: ProviderEvidence | None = None,
) -> Benchmark:
    """Time the adapter API on a fixed 1 KiB synthetic message and empty context."""
    if (
        type(samples) is not int
        or type(warmup) is not int
        or not (1 <= samples <= 1000 and 0 <= warmup <= 100)
    ):
        raise ValueError("Invalid benchmark iteration counts")
    cap = capability_for(algorithm)
    metadata = adapter.metadata() if _metadata is None else _metadata
    if (
        metadata["provider_id"] != _identity(adapter)
        or cap not in metadata["capabilities"]
    ):
        raise UnsupportedOperation("Benchmark profile unavailable")
    message = bytes(range(256)) * 4
    private, public = adapter.generate_test_key(cap)
    signature = adapter.sign(private, message, cap, context=b"")
    timings = (
        _measure("keygen", partial(adapter.generate_test_key, cap), warmup, samples),
        _measure(
            "sign",
            partial(adapter.sign, private, message, cap, context=b""),
            warmup,
            samples,
        ),
        _measure(
            "verify",
            partial(adapter.verify, public, message, signature, cap, context=b""),
            warmup,
            samples,
        ),
    )
    return Benchmark(
        algorithm,
        metadata["provider_id"],
        metadata["version"],
        metadata["backend"],
        metadata["backend_version"],
        "cli-end-to-end" if isinstance(adapter, OpenSSLProvider) else "in-process-api",
        system_version(),
        cpu_model(),
        platform.python_version(),
        len(message),
        warmup,
        samples,
        timings,
    )


@dataclass(frozen=True)
class Snapshot:
    """Group a caller-trusted baseline or current run for the same test scope."""

    checks: Sequence[Check]
    providers: Sequence[ProviderEvidence]
    benchmark: Benchmark | None

    def local_verify_p95(self, algorithm: Algorithm) -> int | None:
        """Return nanoseconds only for a bound in-process verification benchmark."""
        timing = self.benchmark
        if (
            timing
            and timing.algorithm == algorithm
            and timing.provider == "cryptography"
            and timing.method == "in-process-api"
            and _valid_timings(timing)
            and _bound(self)
        ):
            return timing.timings[2].p95_ns
        return None


@dataclass(frozen=True)
class Comparison:
    """Report differences without assigning release eligibility."""

    status: Literal["comparable", "inconclusive"]
    changed_tests: tuple[str, ...]
    lost: tuple[tuple[str, Algorithm, str, bool], ...]
    gained: tuple[tuple[str, Algorithm, str, bool], ...]
    timing_deltas: tuple[Timing, ...]
    matched_checks: int | None
    timing_issue: str | None


def _profiles(
    providers: Sequence[ProviderEvidence],
) -> set[tuple[str, Algorithm, str, bool]]:
    return {
        (p["provider_id"], c["algorithm"], c["mode"], c["supports_context"])
        for p in providers
        for c in p["capabilities"]
    }


def _bound(run: Snapshot) -> bool:
    timing = run.benchmark
    if not timing or not all(
        (
            timing.cpu,
            timing.os,
            timing.python,
            timing.backend_version,
            timing.version,
            timing.backend,
        )
    ):
        return False
    if (
        timing.cpu.lower() in {"unknown", "x86_64", "amd64", "aarch64"}
        or timing.message_bytes != 1024
    ):
        return False
    return any(
        provider["provider_id"] == timing.provider
        and provider["version"] == timing.version
        and provider["backend"] == timing.backend
        and provider["backend_version"] == timing.backend_version
        and capability_for(timing.algorithm) in provider["capabilities"]
        for provider in run.providers
    )


def _valid_timings(run: Benchmark) -> bool:
    return (
        type(run.samples) is int
        and 1 <= run.samples <= 1000
        and type(run.warmup) is int
        and 0 <= run.warmup <= 100
        and tuple(t.operation for t in run.timings) == ("keygen", "sign", "verify")
        and all(
            type(t.p95_ns) is int
            and 0 < t.p95_ns <= 2**53 - 1
            and type(t.median_ns) in (float, int)
            and 0 <= t.median_ns <= t.p95_ns
            for t in run.timings
        )
    )


def _timing_issue(old: Benchmark | None, new: Benchmark | None) -> str | None:
    if not old or not new:
        return "Missing or inconsistent size or timing measurements."
    if not _valid_timings(old) or not _valid_timings(new):
        return "Invalid sample counts or inconsistent median and p95 measurements."
    for field in fields(Benchmark):
        name = field.name
        if name != "timings" and getattr(old, name) != getattr(new, name):
            label = "provider version" if name == "version" else name.replace("_", " ")
            return f"Benchmark {label} changed."
    return None


def _deltas(old: Benchmark | None, new: Benchmark | None) -> tuple[Timing, ...]:
    if not old or not new or _timing_issue(old, new):
        return ()
    return tuple(
        Timing(a.operation, b.median_ns - a.median_ns, b.p95_ns - a.p95_ns)
        for a, b in zip(old.timings, new.timings, strict=True)
    )


def _consistent(
    run: Snapshot,
    profiles: set[tuple[str, Algorithm, str, bool]],
    index: dict[str, Check],
) -> bool:
    """Reject duplicate identities, missing evidence and inconsistent profiles."""
    if len({p["provider_id"] for p in run.providers}) != len(run.providers) or len(
        index
    ) != len(run.checks):
        return False
    for check in run.checks:
        evidence = check.evidence
        if not evidence or evidence["test_id"] != check.test_id:
            return False
        observed, expected = evidence["observed"], evidence["expected"]
        if observed not in ("valid", "invalid") or expected not in ("valid", "invalid"):
            return False
        if check.status != ("passed" if observed == expected else "failed"):
            return False
        for interface in (
            evidence["signer_provider_id"],
            evidence["verifier_provider_id"],
        ):
            if interface is not None and not any(
                (name, algorithm, mode)
                == (interface, evidence["algorithm"], evidence["mode"])
                and (supports_context or not evidence["context_hex"])
                for name, algorithm, mode, supports_context in profiles
            ):
                return False
    return True


def compare(baseline: Snapshot, current: Snapshot) -> Comparison:
    """Compare like-for-like checks and timings while retaining capability changes."""
    before = _profiles(baseline.providers)
    after = _profiles(current.providers)
    old = {c.test_id: c for c in baseline.checks}
    new = {c.test_id: c for c in current.checks}
    complete = bool(before and after and old and old.keys() == new.keys())
    complete = (
        complete
        and _consistent(baseline, before, old)
        and _consistent(current, after, new)
    )
    changed = []
    for name in sorted(old.keys() & new.keys()):
        left, right = old[name].evidence, new[name].evidence
        if not left or not right or {**left, "observed": right["observed"]} != right:
            complete = False
        elif left["observed"] != right["observed"]:
            changed.append(name)
    deltas = (
        _deltas(baseline.benchmark, current.benchmark)
        if _bound(baseline) and _bound(current)
        else ()
    )
    issue = None
    if not deltas:
        issue = _timing_issue(baseline.benchmark, current.benchmark) or (
            "Benchmark provider, profile, CPU or workload binding is incomplete."
        )
    return Comparison(
        "comparable" if complete and deltas else "inconclusive",
        tuple(changed),
        tuple(sorted(before - after)),
        tuple(sorted(after - before)),
        deltas,
        len(old) if complete else None,
        issue,
    )
