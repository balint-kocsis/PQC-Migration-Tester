"""Evaluate one sanitized TLS session without collecting or probing anything."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict

from policy import Decision, decision_for, make_finding
from pqc_migration_tester import __version__

if TYPE_CHECKING:
    from migration import Finding


class Policy(TypedDict):
    """Specify an approved service and a TLS 1.3 hybrid allowlist."""

    schema_version: Literal[1]
    service_id: str
    required_protocol: Literal["TLSv1.3"]
    allowed_groups: list[str]
    require_server_authentication: bool


class Session(TypedDict):
    """Represent only facts available from a single authorized observation."""

    schema_version: Literal[1]
    service_id: str
    source: Literal["session", "configuration"]
    handshake: NotRequired[Literal["success", "failed", "incomplete"]]
    protocol: NotRequired[str]
    negotiated_group: NotRequired[str]


class Report(TypedDict):
    """Record the policy scope and applicable, recognized observations."""

    schema_version: Literal[1]
    tool_version: str
    command: Literal["assess"]
    assessment_mode: Literal["tls-session"]
    service_id: str
    policy_sha256: str
    evidence_sha256: str
    protocol: str | None
    negotiated_group: str | None
    server_authentication: Literal["outside-scope", "unconfirmed"]
    findings: list[Finding]
    decision: Decision


# Exact IANA names. Unrecognized values never become policy evidence.
_PROTOCOLS = {"TLSv1", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
_GROUPS = {
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "x25519",
    "x448",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
    "ffdhe6144",
    "ffdhe8192",
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
}


def _session_issue(
    policy: Policy, session: Session, trusted: bool
) -> tuple[str, str] | None:
    """Gate interpretation on provenance, intended scope and handshake completion."""
    if not trusted:
        return (
            "Evidence digest missing or mismatched.",
            "Supply the independently authenticated --trusted-service-sha256 for this exact record.",
        )
    if session["service_id"] != policy["service_id"]:
        return (
            "Service scope differs from policy.",
            "Obtain the session record for the approved service.",
        )
    if session["source"] != "session":
        return (
            "Only configuration data is available.",
            "Obtain a recorded successful TLS session.",
        )
    if session.get("handshake") != "success":
        return (
            "No successful TLS handshake established.",
            "Obtain explicit completion evidence from the session record.",
        )
    return None


def evaluate(
    policy: Policy,
    session: Session,
    *,
    policy_sha256: str,
    evidence_sha256: str,
    trusted_pin: str | None,
) -> Report:
    """Apply the reviewed policy only to an authenticated matching observation."""
    findings: list[Finding] = []
    issue = _session_issue(policy, session, evidence_sha256 == trusted_pin)
    session_check = make_finding(
        "tls-session",
        "SEC-09",
        "INCONCLUSIVE" if issue else "PASS",
        "external",
        issue[0]
        if issue
        else "Digest, service scope and successful handshake confirmed.",
    )
    if issue:
        session_check["remediation"] = issue[1]
    findings.append(session_check)

    def check(
        name: str, value: str | None, known: set[str], allowed: list[str]
    ) -> str | None:
        if issue:
            return None
        status: Decision
        action = None
        if value not in known:
            status = "INCONCLUSIVE"
            detail = (
                "Observed value missing."
                if value is None
                else "Observed value unknown."
            )
            action = f"Obtain the explicit negotiated {name} in a supported format."
            value = None
        elif value not in allowed:
            status = "BLOCKED"
            detail = f"{value} is outside policy."
            action = f"Review both peers and verify a new session using {', '.join(allowed)}."
        else:
            status = "PASS"
            detail = f"{value} matches policy."
        item = make_finding(f"tls-{name}", "SEC-08", status, "external", detail)
        if action:
            item["remediation"] = action
        findings.append(item)
        return value

    protocol = check(
        "protocol", session.get("protocol"), _PROTOCOLS, [policy["required_protocol"]]
    )
    group = check(
        "group", session.get("negotiated_group"), _GROUPS, policy["allowed_groups"]
    )
    if policy["require_server_authentication"]:
        auth = make_finding(
            "tls-server-authentication",
            "SEC-09",
            "INCONCLUSIVE",
            "external",
            "Required server authentication is unconfirmed.",
        )
        auth["remediation"] = (
            "Review client-side server identity verification evidence separately."
        )
        findings.append(auth)
    return Report(
        schema_version=1,
        tool_version=__version__,
        command="assess",
        assessment_mode="tls-session",
        service_id=policy["service_id"],
        policy_sha256=policy_sha256,
        evidence_sha256=evidence_sha256,
        protocol=protocol,
        negotiated_group=group,
        server_authentication="unconfirmed"
        if policy["require_server_authentication"]
        else "outside-scope",
        findings=findings,
        decision=decision_for(findings),
    )


def terminal(report: Report) -> str:
    """Explain the individual checks and the next step for the decisive finding."""
    decision = report["decision"]
    lines = [f"{decision}  assess  one TLS session  {report['service_id']}"]
    for item in report["findings"]:
        lines.append(f"{item['status']} {item['finding_id']}  {item['observation']}")
    if report["server_authentication"] == "outside-scope":
        lines.append("Server authentication outside scope.")
    lead = next(f for f in report["findings"] if f["status"] == decision)
    lines.append(
        "Next  "
        + lead.get(
            "remediation", "Review other sessions and server authentication separately."
        )
    )
    return "\n".join(lines)
