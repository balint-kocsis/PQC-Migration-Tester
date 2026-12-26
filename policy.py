"""Evaluate validated migration policies without provider execution or I/O."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict

if TYPE_CHECKING:
    from migration import ArtifactIdentity, Finding
    from providers import Algorithm
    from regression import Check, EvidenceOrigin, Outcome, Snapshot

Decision = Literal["PASS", "BLOCKED", "INCONCLUSIVE", "ERROR"]
AssessmentMode = Literal["model-only", "detached"]


class KeyBudget(TypedDict):
    """Constrain a canonical SubjectPublicKeyInfo encoding."""

    format: Literal["der", "pem"]
    max_bytes: int


class ArtifactBudget(TypedDict):
    """Constrain total storage for the selected artifact format."""

    format: Literal["detached", "container"]
    max_bytes: int


class Constraints(TypedDict):
    """Define explicit size and verification latency budgets."""

    max_signature_bytes: int
    max_public_key_bytes: int
    max_verify_p95_ms: int | float
    serialized_artifact: NotRequired[ArtifactBudget]
    serialized_public_key: NotRequired[KeyBudget]


class Requirements(TypedDict):
    """Identify the evidence required by the operator."""

    negative_tests: bool
    cross_provider_verification: bool
    independent_implementation: bool
    legacy_verification: bool
    target_device_validation: bool


class Authorization(TypedDict):
    """Pin one historical artifact and the authorized DER public key."""

    artifact_sha256: str
    public_key_sha256: str


class LegacyPolicy(TypedDict):
    """State the explicitly allowed legacy algorithms and issuance policy."""

    allowed_algorithms: list[Algorithm]
    allow_new_classical_only_artifacts: bool
    authorization: NotRequired[Authorization]


class DetachedPolicy(TypedDict):
    """Authorize a canonical DER public key and exact public context."""

    mode: Literal["pure"]
    public_key_sha256: str
    context_hex: str


class DetachedEvidence(TypedDict):
    """Bind the submitted material and each verifier to the assessment."""

    mode: Literal["pure"]
    context_hex: str
    authorized_key_sha256: str
    public_key_sha256: str | None
    signature_sha256: str | None
    outcomes: dict[str, Outcome]


class PolicyDocument(TypedDict):
    """Represent a validated migration policy. Version 1 is model-only."""

    schema_version: Literal[1, 2]
    assessment_mode: NotRequired[AssessmentMode]
    detached: NotRequired[DetachedPolicy]
    profile: str
    source_algorithm: Algorithm
    target_algorithm: Algorithm
    target_environment: NotRequired[str]
    constraints: Constraints
    requirements: Requirements
    legacy_policy: LegacyPolicy


class TimingProfile(TypedDict):
    """Bind the device procedure, workload and configuration by trusted digest."""

    method_sha256: str
    workload_sha256: str
    environment_sha256: str


class TargetEvidence(TypedDict):
    """Describe an authenticated target verification result."""

    schema_version: Literal[1, 2, 3]
    timing_profile: NotRequired[TimingProfile]
    signature_sha256: NotRequired[str]
    public_key_sha256: NotRequired[str]
    context_hex: NotRequired[str]
    profile: NotRequired[str]
    artifact_sha256: str
    policy_sha256: str
    environment: str
    algorithm: Algorithm
    mode: Literal["pure"]
    outcome: Outcome
    verify_p95_ns: NotRequired[int]


@dataclass(frozen=True)
class Assessment:
    """Retain every applicable finding in deterministic order."""

    decision: Decision
    findings: tuple[Finding, ...]
    limitations: tuple[str, ...]
    detached: DetachedEvidence | None = None
    target_p95_ns: int | None = None
    timing_profile: TimingProfile | None = None


# FIPS 204 Table 2, followed by canonical RFC 9881 SPKI sizes (DER, LF PEM).
ML_DSA_SIZES = {
    "ML-DSA-44": (2420, 1312, 1334, 1860),
    "ML-DSA-65": (3309, 1952, 1974, 2726),
    "ML-DSA-87": (4627, 2592, 2614, 3595),
}
_PRIORITY: tuple[Decision, ...] = ("ERROR", "BLOCKED", "INCONCLUSIVE", "PASS")
_OUTCOME: dict[str, Decision] = {
    "valid": "PASS",
    "invalid": "BLOCKED",
    "unsupported": "INCONCLUSIVE",
    "error": "ERROR",
}


def make_finding(
    name: str,
    requirement: str,
    status: Decision,
    origin: EvidenceOrigin,
    observation: str,
) -> Finding:
    """Build a bounded observation with consistent status and severity."""
    return {
        "finding_id": name,
        "requirement_id": requirement,
        "status": status,
        "origin": origin,
        "observation": observation,
        "severity": "informational"
        if status == "PASS"
        else "critical"
        if status == "BLOCKED" and requirement in ("SEC-08", "FR-07")
        else "high",
    }


def decision_for(findings: list[Finding]) -> Decision:
    """Apply the same fail-closed precedence to every command."""
    return min(
        (f["status"] for f in findings), key=_PRIORITY.index, default="INCONCLUSIVE"
    )


def _budget(name: str, size: int, maximum: int, origin: EvidenceOrigin) -> Finding:
    margin = maximum - size
    unit = "byte" if abs(margin) == 1 else "bytes"
    detail = f"{abs(margin)} {unit} " + ("remaining" if margin >= 0 else "excess")
    limit_unit = "byte" if maximum == 1 else "bytes"
    model = {
        "raw-signature": "Raw signature slot",
        "raw-public-key": "Raw public key",
        "payload-and-signature": "Detached payload plus raw signature (key and metadata excluded)",
    }.get(name, "Serialized public key")
    if margin == 0 and name == "raw-signature":
        detail += " before overhead"
    return make_finding(
        name,
        "FR-04",
        "PASS" if margin >= 0 else "BLOCKED",
        origin,
        f"{model} uses {size} of {maximum} {limit_unit}, {detail}.",
    )


def _storage(policy: PolicyDocument, artifact: ArtifactIdentity) -> list[Finding]:
    signature, public, der, pem = ML_DSA_SIZES[policy["target_algorithm"]]
    limits = policy["constraints"]
    results = [
        _budget(
            "raw-signature", signature, limits["max_signature_bytes"], "standardized"
        ),
        _budget(
            "raw-public-key", public, limits["max_public_key_bytes"], "standardized"
        ),
    ]
    if key := limits.get("serialized_public_key"):
        encoding = key["format"]
        results.append(
            _budget(
                f"spki-{encoding}",
                der if encoding == "der" else pem,
                key["max_bytes"],
                "calculated",
            )
        )
    if budget := limits.get("serialized_artifact"):
        if budget["format"] == "detached":
            results.append(
                _budget(
                    "payload-and-signature",
                    artifact["size_bytes"] + signature,
                    budget["max_bytes"],
                    "calculated",
                )
            )
        else:
            results.append(
                make_finding(
                    "container",
                    "FR-04",
                    "INCONCLUSIVE",
                    "calculated",
                    "Container layout and metadata overhead are unknown.",
                )
            )
    return results


def _check_status(check: Check) -> Decision:
    evidence = check.evidence
    if check.status == "error" or (evidence and evidence["observed"] == "error"):
        return "ERROR"
    if check.status == "failed":
        return "BLOCKED"
    if (
        not evidence
        or evidence["test_id"] != check.test_id
        or evidence["observed"] not in ("valid", "invalid")
    ):
        return "INCONCLUSIVE"
    if evidence["expected"] != evidence["observed"]:
        return "BLOCKED"
    return "PASS" if check.status == "passed" else "INCONCLUSIVE"


def _direction(
    target: Algorithm,
    signer: str,
    verifier: str,
    negatives: bool,
    checks: dict[str, Check],
) -> list[Finding]:
    results = []
    positives = ("raw", "der", "pem")
    labels = positives + (
        "message",
        "signature",
        "truncated",
        "key",
        "encoding",
        "context",
    )
    for label in labels:
        negative = label not in positives
        name = f"{target}-{signer}-{verifier}-{label}"
        check = checks.pop(name, None)
        if negative and not negatives and not check:
            continue
        expected = "invalid" if negative else "valid"
        context = b"changed" if label == "context" else b"\x00migration"
        status: Decision = _check_status(check) if check else "INCONCLUSIVE"
        evidence = check.evidence if check else None
        if status == "PASS" and not (
            evidence
            and evidence["algorithm"] == target
            and evidence["mode"] == "pure"
            and evidence["signer_provider_id"] == signer
            and evidence["verifier_provider_id"] == verifier
            and evidence["vector"] is None
            and evidence["context_hex"] == context.hex()
            and evidence["expected"] == expected
        ):
            status = "INCONCLUSIVE"
        results.append(
            make_finding(
                name,
                "FR-07" if negative else "FR-05",
                status,
                "measured",
                f"Expected {expected} for {label} from {signer} to {verifier}.",
            )
        )
    return results


def _verification(policy: PolicyDocument, current: Snapshot) -> list[Finding]:
    target = policy["target_algorithm"]
    requirements = policy["requirements"]
    pairs = [("cryptography", "cryptography")]
    if requirements["cross_provider_verification"]:
        pairs = [("cryptography", "openssl"), ("openssl", "cryptography")]
    providers = {p["provider_id"]: p for p in current.providers}
    checks = {c.test_id: c for c in current.checks}
    if len(providers) != len(current.providers) or len(checks) != len(current.checks):
        return [
            make_finding(
                "duplicate-evidence",
                "SEC-09",
                "ERROR",
                "measured",
                "Duplicate provider or test identifier.",
            )
        ]
    results = []
    for name in sorted({signer for signer, _ in pairs}):
        provider = providers.get(name)
        supported = (
            provider
            and provider["version"].strip()
            and provider["backend"] == "OpenSSL"
            and provider["backend_version"].strip()
            and any(
                c["algorithm"] == target
                and c["mode"] == "pure"
                and c["supports_context"] is True
                for c in provider["capabilities"]
            )
        )
        results.append(
            make_finding(
                f"profile-{name}",
                "FR-02",
                "PASS" if supported else "INCONCLUSIVE",
                "measured",
                f"{name} pure {target} with context "
                + ("available." if supported else "unconfirmed."),
            )
        )
    for signer, verifier in pairs:
        results.extend(
            _direction(target, signer, verifier, requirements["negative_tests"], checks)
        )
    if checks:
        status = min(map(_check_status, checks.values()), key=_PRIORITY.index)
        results.append(
            make_finding(
                "additional-checks",
                "SEC-09",
                status,
                "measured",
                f"Evaluated {len(checks)} additional checks in this scope.",
            )
        )
    return results


@dataclass(frozen=True)
class LegacyEvidence:
    """Bind the verification outcome to the supplied source and key."""

    algorithm: Algorithm
    public_key_sha256: str
    outcome: Outcome | None = None


def legacy_authorization(
    policy: PolicyDocument, artifact: ArtifactIdentity, legacy: LegacyEvidence | None
) -> Finding | None:
    """Return a finding if legacy verification cannot be authorized."""
    rules = policy["legacy_policy"]
    pin = rules.get("authorization")
    source = policy["source_algorithm"]
    status: Decision
    if source not in rules["allowed_algorithms"] or (
        legacy and legacy.algorithm != source
    ):
        status, detail = (
            "BLOCKED",
            "Legacy algorithm is not authorized for this source.",
        )
    elif not pin:
        status, detail = (
            "INCONCLUSIVE",
            "Trusted legacy artifact and key pins required.",
        )
    elif pin["artifact_sha256"] != artifact["sha256"]:
        status, detail = "BLOCKED", "Artifact is outside the authorized legacy set."
    elif not legacy:
        status, detail = "INCONCLUSIVE", "Legacy signature and public key required."
    elif pin["public_key_sha256"] != legacy.public_key_sha256:
        status, detail = (
            "BLOCKED",
            "Legacy public key does not match the authorized key.",
        )
    else:
        return None
    return make_finding("legacy-authorization", "FR-08", status, "calculated", detail)


def _legacy(
    policy: PolicyDocument, artifact: ArtifactIdentity, legacy: LegacyEvidence | None
) -> Finding:
    if finding := legacy_authorization(policy, artifact, legacy):
        return finding
    outcome = legacy.outcome if legacy else None
    return make_finding(
        "legacy-verification",
        "FR-08",
        _OUTCOME[outcome] if outcome else "INCONCLUSIVE",
        "measured",
        f"Authorized legacy verification result is {outcome or 'missing'}.",
    )


def detached_finding(
    evidence: DetachedEvidence | None,
    providers: set[str],
    rules: DetachedPolicy | None = None,
) -> Finding:
    """Require the authorized key and a valid signature from each verifier."""
    status: Decision
    if (
        not evidence
        or not evidence["public_key_sha256"]
        or not evidence["signature_sha256"]
    ):
        status, detail = (
            "INCONCLUSIVE",
            "Detached signature and DER public key required.",
        )
    elif rules and (
        evidence["authorized_key_sha256"] != rules["public_key_sha256"]
        or evidence["mode"] != rules["mode"]
        or evidence["context_hex"] != rules["context_hex"]
    ):
        status, detail = (
            "BLOCKED",
            "Detached verification does not match the authorized policy.",
        )
    elif evidence["public_key_sha256"] != evidence["authorized_key_sha256"]:
        status, detail = "BLOCKED", "Submitted public key is not authorized by policy."
    else:
        outcomes = evidence["outcomes"]
        if "error" in outcomes.values():
            status, detail = "ERROR", "Detached verification failed to execute."
        elif "invalid" in outcomes.values():
            status, detail = (
                "BLOCKED",
                "Invalid detached signature or noncanonical public key.",
            )
        elif (
            not providers
            or set(outcomes) != providers
            or any(outcome != "valid" for outcome in outcomes.values())
        ):
            status, detail = (
                "INCONCLUSIVE",
                "Required detached verification unavailable.",
            )
        else:
            status, detail = (
                "PASS",
                "Detached signature verified over the exact payload with the authorized key.",
            )
    return make_finding("detached-signature", "FR-05", status, "measured", detail)


def _target_matches(
    external: TargetEvidence, policy: PolicyDocument, detached: DetachedEvidence | None
) -> bool:
    if policy.get("assessment_mode") != "detached":
        return (
            external["schema_version"] in (1, 3) and "signature_sha256" not in external
        )
    return (
        detached is not None
        and external["schema_version"] in (2, 3)
        and external.get("profile") == policy["profile"]
        and external.get("signature_sha256") == detached["signature_sha256"]
        and external.get("public_key_sha256") == detached["public_key_sha256"]
        and detached["public_key_sha256"] == policy["detached"]["public_key_sha256"]
        and external.get("context_hex") == detached["context_hex"]
    )


def evaluate(
    policy: PolicyDocument,
    *,
    policy_sha256: str,
    artifact: ArtifactIdentity,
    candidate: Algorithm | None,
    current: Snapshot,
    authenticated_target: TargetEvidence | None = None,
    legacy: LegacyEvidence | None = None,
    detached: DetachedEvidence | None = None,
) -> Assessment:
    """Evaluate validated inputs from assess, retaining lower-priority failures."""
    requirements = policy["requirements"]
    target = policy["target_algorithm"]
    findings = _storage(policy, artifact)
    limitations = [
        "Storage and local tests cannot establish bootloader or device compatibility."
    ]
    status: Decision
    if candidate is None:
        status, detail = "INCONCLUSIVE", "Candidate algorithm missing."
    elif (
        candidate in ("Ed25519", "ECDSA-P256")
        and not policy["legacy_policy"]["allow_new_classical_only_artifacts"]
    ):
        status, detail = (
            "BLOCKED",
            f"Proposed {candidate}, required {target}. Classical-only issuance prohibited.",
        )
    elif candidate != target:
        status, detail = (
            "BLOCKED",
            f"Proposed {candidate}, required {target}.",
        )
    else:
        status, detail = "PASS", f"Candidate matches {target}."
    findings.append(make_finding("candidate", "SEC-08", status, "calculated", detail))
    findings.extend(_verification(policy, current))
    if policy.get("assessment_mode") == "detached":
        providers = {"cryptography"}
        if requirements["cross_provider_verification"]:
            providers.add("openssl")
        findings.append(detached_finding(detached, providers, policy["detached"]))
    if requirements["independent_implementation"]:
        findings.append(
            make_finding(
                "independence",
                "FR-06",
                "INCONCLUSIVE",
                "measured",
                "No independently verified implementation is available.",
            )
        )
    if requirements["legacy_verification"] or legacy:
        findings.append(_legacy(policy, artifact, legacy))

    origin: EvidenceOrigin
    p95: int | None
    target_p95_ns = None
    timing_profile = None
    if requirements["target_device_validation"]:
        p95 = None
        origin, scope = "external", "target"
        external = authenticated_target
        if (
            external
            and external["environment"] == policy.get("target_environment")
            and external["artifact_sha256"] == artifact["sha256"]
            and external["policy_sha256"] == policy_sha256
            and external["algorithm"] == target
            and external["mode"] == "pure"
            and _target_matches(external, policy, detached)
        ):
            status = _OUTCOME[external["outcome"]]
            detail = f"Bound target verification returned {external['outcome']}."
            if status == "PASS":
                p95 = external.get("verify_p95_ns")
                if type(p95) is int and p95 > 0:
                    target_p95_ns = p95
                    timing_profile = external.get("timing_profile")
        else:
            status, detail = (
                "INCONCLUSIVE",
                "Authenticated target evidence with matching bindings required.",
            )
        findings.append(
            make_finding("target-verification", "FR-11", status, origin, detail)
        )
    else:
        p95 = current.local_verify_p95(target)
        origin, scope = "measured", "local synthetic 1 KiB in-process"
    maximum = policy["constraints"]["max_verify_p95_ms"]
    if type(p95) is not int or p95 <= 0:
        status, detail = "INCONCLUSIVE", f"Compatible {scope} verification p95 missing."
    else:
        status = "PASS" if Decimal(f"{p95}e-6") <= Decimal(str(maximum)) else "BLOCKED"
        detail = f"{scope} verification p95 {p95} ns with limit {maximum} ms."
    findings.append(make_finding("verification-p95", "FR-04", status, origin, detail))
    limitations.extend(
        f["finding_id"] + " requires further evidence."
        for f in findings
        if f["status"] == "INCONCLUSIVE"
    )
    return Assessment(
        decision_for(findings),
        tuple(findings),
        tuple(limitations),
        detached,
        target_p95_ns,
        timing_profile,
    )
