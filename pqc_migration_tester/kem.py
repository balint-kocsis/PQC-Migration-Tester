"""Exercise disposable ML-KEM key establishment and retain only public observations."""

import hashlib
import hmac
import json
import re
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Literal, NotRequired, TypedDict

import cryptography
from cryptography.exceptions import InternalError, UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mlkem

import providers as p
from policy import Decision
from pqc_migration_tester import RESOURCE_DIR, __version__
from regression import Status

Profile = Literal["ML-KEM-768", "ML-KEM-1024"]
Interface = Literal["cryptography", "openssl"]
PublicKey = mlkem.MLKEM768PublicKey | mlkem.MLKEM1024PublicKey
Decapsulate = Callable[[bytes], bytes]
# FIPS 203 Table 3. Raw encapsulation key and ciphertext lengths in bytes.
_LENGTHS = {"ML-KEM-768": (1184, 1088), "ML-KEM-1024": (1568, 1568)}
_PUBLIC: dict[str, type[PublicKey]] = {
    "ML-KEM-768": mlkem.MLKEM768PublicKey,
    "ML-KEM-1024": mlkem.MLKEM1024PublicKey,
}
_PRIVATE: dict[str, type[mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey]] = {
    "ML-KEM-768": mlkem.MLKEM768PrivateKey,
    "ML-KEM-1024": mlkem.MLKEM1024PrivateKey,
}
_VECTOR_FILE = RESOURCE_DIR / "vectors/mlkem.json"
_PIN = "1b30f3439b4c84eb28c3102cdfa854a4b416be744ae2561e160eec5f4595764a"
LIMITATION = "Shared OpenSSL backend and public-key codec. No independent implementation, TLS or authentication assurance."


class Runtime(TypedDict):
    """Describe only a successfully identified runtime."""

    version: str
    backend: Literal["OpenSSL"]
    backend_version: str
    path: NotRequired[str]


class Direction(TypedDict):
    """Describe an actual exchange or explicitly unexecuted checks."""

    recipient: Interface
    encapsulator: Interface
    outcome: Status
    agreement: Status
    malformed_length: Status
    implicit_rejection: Status
    public_key_bytes: NotRequired[int]
    spki_bytes: NotRequired[int]
    ciphertext_bytes: NotRequired[int]
    shared_secret_bytes: NotRequired[int]


class Report(TypedDict):
    """Keep KEM profiles, identities and outcomes separate from signature evidence."""

    schema_version: Literal[1]
    operation: Literal["key-establishment"]
    command: Literal["doctor", "interoperability"]
    profile: Profile
    run_id: str
    tool_version: str
    public_key_encoding: Literal["der-spki"]
    providers: dict[Interface, Runtime]
    vector_sha256: str
    key_checks: dict[str, bool]
    vector_outcome: Status
    directions: list[Direction]
    decision: Decision
    limitations: list[str]


class Case(TypedDict):
    """A pinned public NIST ACVP encapsulationKeyCheck case."""

    id: int
    ek: str
    valid: bool


def _cases(profile: Profile) -> list[Case]:
    with _VECTOR_FILE.open("rb") as stream:
        raw = stream.read(65537)
    data = raw.replace(b"\r\n", b"\n")
    if len(raw) > 65536 or hashlib.sha256(data).hexdigest() != _PIN:
        raise p.ProviderError("ML-KEM vector integrity check failed")
    cases: list[Case] = json.loads(data)[profile]
    return cases


def _check_keys(report: Report, cases: list[Case]) -> None:
    public = _PUBLIC[report["profile"]]
    for case in cases:
        key = bytes.fromhex(case["ek"])
        try:
            public.from_public_bytes(key)
        except ValueError:
            accepted = False
        else:
            accepted = True
        report["key_checks"][str(case["id"])] = accepted
    report["vector_outcome"] = "passed" if _matches(report, cases) else "failed"


def _matches(report: Report, cases: list[Case]) -> bool:
    return report["vector_sha256"] == _PIN and report["key_checks"] == {
        str(case["id"]): case["valid"] for case in cases
    }


def _der(public: PublicKey) -> bytes:
    return public.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def _recipient(profile: Profile, cli: Path | None) -> tuple[bytes, Decapsulate]:
    if cli is None:
        key = _PRIVATE[profile].generate()
        return _der(key.public_key()), key.decapsulate

    disposable = p._run(cli, "genpkey", "-algorithm", profile)
    with p._workspace() as directory:
        path = p._write(directory, "recipient", disposable)
        der = p._run(cli, "pkey", "-in", path, "-pubout", "-outform", "DER")

    def decapsulate(ciphertext: bytes) -> bytes:
        # Reject malformed lengths at the CLI boundary. A nonzero process
        # exit cannot distinguish invalid input from an execution failure.
        if len(ciphertext) != _LENGTHS[profile][1]:
            raise ValueError("Invalid ciphertext length")
        with p._workspace() as workspace:
            return p._run(
                cli,
                "pkeyutl",
                "-decap",
                "-inkey",
                p._write(workspace, "recipient", disposable),
                "-in",
                p._write(workspace, "ciphertext", ciphertext),
            )

    return der, decapsulate


def _encapsulate(public: PublicKey, cli: Path | None) -> tuple[bytes, bytes]:
    if cli is None:
        return public.encapsulate()
    with p._workspace() as directory:
        target = p._write(directory, "secret", b"")
        ciphertext = p._run(
            cli,
            "pkeyutl",
            "-encap",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            p._write(directory, "public", _der(public)),
            "-secret",
            target,
        )
        with Path(target).open("rb") as stream:
            secret = stream.read(33)
        if len(secret) != 32:
            raise p.ProviderError("Unexpected encapsulation output")
        return secret, ciphertext


def _exchange(profile: Profile, direction: Direction, cli: Path | None) -> None:
    p.remaining_time()
    recipient = direction["recipient"]
    sender = direction["encapsulator"]
    der, recover = _recipient(profile, cli if recipient == "openssl" else None)
    public = ser.load_der_public_key(der)
    if (
        not isinstance(public, PublicKey)
        or not isinstance(public, _PUBLIC[profile])
        or _der(public) != der
    ):
        direction["outcome"] = "failed"
        return
    direction["spki_bytes"] = len(der)
    direction["public_key_bytes"] = len(public.public_bytes_raw())
    secret, ciphertext = _encapsulate(public, cli if sender == "openssl" else None)
    direction["ciphertext_bytes"] = len(ciphertext)
    direction["shared_secret_bytes"] = len(secret)
    if not _sizes(direction, profile):
        direction["outcome"] = "failed"
        return

    original = recover(ciphertext)
    direction["agreement"] = (
        "passed" if hmac.compare_digest(secret, original) else "failed"
    )
    for malformed in (ciphertext[:-1], ciphertext + b"\x00"):
        try:
            recover(malformed)
        except ValueError:
            continue
        direction["malformed_length"] = "failed"
        break
    else:
        direction["malformed_length"] = "passed"

    modified = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    rejected = recover(modified)
    direction["implicit_rejection"] = (
        "passed"
        if len(rejected) == 32 and not hmac.compare_digest(secret, rejected)
        else "failed"
    )
    direction["outcome"] = "passed" if _passed(direction) else "failed"


def _sizes(direction: Direction, profile: Profile) -> bool:
    # RFC 9935 SPKI with absent parameters adds 22 DER bytes for both profiles.
    key, ciphertext = _LENGTHS[profile]
    return (
        direction.get("public_key_bytes") == key
        and direction.get("spki_bytes") == key + 22
        and direction.get("ciphertext_bytes") == ciphertext
        and direction.get("shared_secret_bytes") == 32
    )


def _passed(direction: Direction) -> bool:
    return (
        direction["agreement"]
        == direction["malformed_length"]
        == direction["implicit_rejection"]
        == "passed"
    )


_PAIR: tuple[tuple[Interface, Interface], ...] = (
    ("cryptography", "openssl"),
    ("openssl", "cryptography"),
)


def run(
    command: Literal["doctor", "interoperability"],
    profile: Profile,
    executable: Path | None,
    show_paths: bool = False,
) -> Report:
    """Self-test selected interfaces or require both cross-interface directions."""
    api = Runtime(
        version=cryptography.__version__,
        backend="OpenSSL",
        backend_version=backend.openssl_version_text(),
    )
    if show_paths:
        api["path"] = str(Path(cryptography.__file__).resolve())
    report = Report(
        schema_version=1,
        operation="key-establishment",
        command=command,
        profile=profile,
        run_id=str(uuid.uuid4()),
        tool_version=__version__,
        public_key_encoding="der-spki",
        providers={"cryptography": api},
        vector_sha256=_PIN,
        key_checks={},
        vector_outcome="skipped",
        directions=[],
        decision="INCONCLUSIVE",
        limitations=[LIMITATION],
    )
    try:
        cases = _cases(profile)
        _check_keys(report, cases)
    except UnsupportedAlgorithm:
        report["vector_outcome"] = "unsupported"
    except (OSError, ValueError, p.ProviderError, InternalError):
        report["vector_outcome"] = "error"

    cli = None
    unavailable: Status = "unsupported"
    if executable:
        try:
            path, version, library = p.openssl_runtime(executable)
            runtime = Runtime(
                version=version, backend="OpenSSL", backend_version=library
            )
            if show_paths:
                runtime["path"] = str(path)
            report["providers"]["openssl"] = runtime
            listing = p._run(path, "list", "-kem-algorithms", "-provider", "default")
            if profile in re.findall(r"[\w-]+", listing.decode("ascii").upper()):
                cli = path
        except p.UnsupportedOperation:
            unavailable = "unsupported"
        except (ValueError, p.ProviderError):
            unavailable = "error"

    roles = (
        _PAIR
        if command == "interoperability"
        else tuple(
            (name, name) for name, _ in _PAIR if name == "cryptography" or executable
        )
    )
    for recipient, sender in roles:
        item = Direction(
            recipient=recipient,
            encapsulator=sender,
            outcome="skipped",
            agreement="skipped",
            malformed_length="skipped",
            implicit_rejection="skipped",
        )
        report["directions"].append(item)
        if "openssl" in (recipient, sender) and cli is None:
            item["outcome"] = unavailable
            continue
        try:
            _exchange(profile, item, cli)
            p.remaining_time()
        except (p.UnsupportedOperation, UnsupportedAlgorithm):
            item["outcome"] = "unsupported"
        except (p.ProviderError, InternalError, ValueError):
            item["outcome"] = "error"
    report["decision"] = _decision(report)
    return report


def _decision(report: Report) -> Decision:
    statuses = {report["vector_outcome"]}
    for item in report["directions"]:
        statuses.update(
            (
                item["outcome"],
                item["agreement"],
                item["malformed_length"],
                item["implicit_rejection"],
            )
        )
    if "error" in statuses:
        return "ERROR"
    if "failed" in statuses:
        return "BLOCKED"
    directions = report["directions"]
    if (
        statuses != {"passed"}
        or not directions
        or not all(_sizes(item, report["profile"]) for item in directions)
    ):
        return "INCONCLUSIVE"
    if report["command"] == "interoperability" and (
        set(report["providers"]) != {"cryptography", "openssl"}
        or len(directions) != 2
        or {(item["recipient"], item["encapsulator"]) for item in directions}
        != set(_PAIR)
    ):
        return "INCONCLUSIVE"
    return "PASS"


def compare(old: Report, new: Report) -> tuple[Decision, str]:
    """Reconstruct functional coverage of two authenticated runs without live probes."""
    if (
        old["command"] != "interoperability"
        or new["command"] != "interoperability"
        or old["profile"] != new["profile"]
        or old["run_id"] == new["run_id"]
    ):
        return (
            "INCONCLUSIVE",
            "Require distinct interoperability runs of the same ML-KEM profile.",
        )
    profile = old["profile"]
    states = {old["decision"], new["decision"], _decision(old), _decision(new)}
    if "ERROR" in states:
        return "ERROR", "ML-KEM execution error recorded."
    if "BLOCKED" in states:
        return "BLOCKED", "ML-KEM control failure recorded."
    if states != {"PASS"}:
        return (
            "INCONCLUSIVE",
            "Check both ML-KEM directions, providers, lengths and outcomes.",
        )
    try:
        cases = _cases(profile)
    except (OSError, p.ProviderError):
        return "ERROR", "Local ML-KEM reference cases unavailable or changed."
    for report in (old, new):
        if not _matches(report, cases):
            return "INCONCLUSIVE", "Missing or inconsistent ML-KEM public key checks."
    return (
        "PASS",
        f"{profile} agreement, rejection controls and public key checks match in both directions.",
    )


def terminal(report: Report) -> str:
    """Display bounded observations without key material or provider diagnostics."""
    lines = [
        f"{report['decision']}  {report['command']}  {report['profile']}  DER SPKI"
    ]
    for name, runtime in report["providers"].items():
        lines.append(
            f"{name} {runtime['version']}  {runtime['backend_version']} {runtime.get('path', '')}".rstrip()
        )
    lines.append(
        f"ACVP public key checks {report['vector_outcome']} ({len(report['key_checks'])})"
    )
    for d in report["directions"]:
        lines.append(
            f"Recipient {d['recipient']}  encapsulator {d['encapsulator']}  {d['outcome']}"
            f"  agreement {d['agreement']}  length check {d['malformed_length']}"
            f"  implicit rejection {d['implicit_rejection']}"
        )
        if "ciphertext_bytes" in d:
            lines.append(
                f"Bytes  public key {d['public_key_bytes']}  SPKI {d['spki_bytes']}"
                f"  ciphertext {d['ciphertext_bytes']}  shared secret {d['shared_secret_bytes']}"
            )
    lines.extend(report["limitations"])
    return "\n".join(
        "".join(c if 32 <= ord(c) < 127 else "?" for c in line) for line in lines
    )
