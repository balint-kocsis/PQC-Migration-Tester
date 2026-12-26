"""Inventory public objects without resolving issuers or verifying certificates."""

import base64
import hashlib
import io
import warnings
from collections.abc import Iterator
from typing import NotRequired, TypedDict

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.utils import CryptographyDeprecationWarning

from pqc_migration_tester import __version__

MAX_FILES = 128
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 8 * MAX_FILE_BYTES
MAX_BLOCKS = 128
_MAX_DER = 128 * 1024


def supports_inventory() -> bool:
    """Check the decoder's list[TLV] support on a fixed empty DER sequence."""
    try:
        asn1.decode_der(list[asn1.TLV], b"\x30\x00")
    except TypeError:
        # Older decoders require a class and reject the generic list alias.
        return False
    return True


class Algorithm(TypedDict):
    """Keep identifiers and bounded public parameters even for unfamiliar keys."""

    oid: str
    name: str
    parameters: str
    parameter_sha256: NotRequired[str]
    curve_oid: NotRequired[str]
    curve: NotRequired[str]
    key_bits: NotRequired[int]
    hash_oid: NotRequired[str]
    mgf_oid: NotRequired[str]
    mgf_hash_oid: NotRequired[str]
    salt_bytes: NotRequired[int]
    trailer: NotRequired[int]


class Certificate(TypedDict):
    """Index a certificate by its DER digest, independently of its subject key."""

    spki_sha256: str
    issuer_signature: Algorithm
    key_usage: list[str] | None
    extended_key_usage: list[str] | None
    ca: bool | None
    unknown_extensions: list[str]
    critical_extensions: list[str]


class Occurrence(TypedDict):
    """Identify a public object at a particular block position."""

    block: int
    spki_sha256: str
    certificate_sha256: str | None


class FileRecord(TypedDict):
    """Record coverage separately from migration recommendations."""

    ref: str
    path: NotRequired[str]
    status: str
    skipped_private: int
    occurrences: list[Occurrence]


class Finding(TypedDict):
    """Identify a review need without asserting use or trust."""

    object_sha256: str
    role: str
    review: str


class Inventory(TypedDict):
    """Describe only the explicitly selected public-file collection."""

    schema_version: int
    command: str
    tool_version: str
    decision: str
    coverage: dict[str, int]
    limits_reached: list[str]
    files: list[FileRecord]
    certificates: dict[str, Certificate]
    public_keys: dict[str, Algorithm]
    findings: list[Finding]


@asn1.sequence
class _SPKI:
    algorithm: asn1.TLV
    key: asn1.BitString


@asn1.sequence
class _Certificate:
    tbs: asn1.TLV
    algorithm: asn1.TLV
    signature: asn1.BitString


def _names(container: type) -> dict[str, str]:
    return {
        oid.dotted_string: name.lstrip("_").replace("_", "-")
        for name, oid in vars(container).items()
        if isinstance(oid, x509.ObjectIdentifier)
    }


_KEYS = _names(x509.PublicKeyAlgorithmOID)
_KEYS["1.2.840.113549.1.1.1"] = "RSA"
_KEYS["2.16.840.1.101.3.4.4.1"] = "ML-KEM-512"
_SIGNATURES = _names(x509.SignatureAlgorithmOID)
_PQ_LENGTHS = {
    "ML-DSA-44": 1312,
    "ML-DSA-65": 1952,
    "ML-DSA-87": 2592,
    "ML-KEM-512": 800,
    "ML-KEM-768": 1184,
    "ML-KEM-1024": 1568,
}
_SIGNING = {"digital_signature", "content_commitment", "key_cert_sign", "crl_sign"}
_USAGES = sorted(_SIGNING | {"key_encipherment", "data_encipherment", "key_agreement"})


def _oid(value: x509.ObjectIdentifier) -> str:
    result = value.dotted_string
    if len(result) > 96:
        raise ValueError
    return result


def _identifier(data: bytes) -> tuple[str, asn1.TLV | None]:
    if len(data) > 4096:
        raise ValueError
    parts = asn1.decode_der(list[asn1.TLV], data)
    if len(parts) not in (1, 2):
        raise ValueError
    oid = _oid(parts[0].parse(x509.ObjectIdentifier))
    return oid, parts[1] if len(parts) == 2 else None


def _pss(info: Algorithm, params: asn1.TLV) -> None:
    # RFC 4055 section 3.1 defaults for omitted explicitly tagged fields.
    info["parameters"] = "pss"
    info["hash_oid"] = info["mgf_hash_oid"] = "1.3.14.3.2.26"
    info["mgf_oid"] = "1.2.840.113549.1.1.8"
    info["salt_bytes"] = 20
    info["trailer"] = 1
    previous = 159
    for field in asn1.decode_der(list[asn1.TLV], asn1.encode_der(params)):
        tag = field.tag_bytes[0]
        if not previous < tag <= 163:
            raise ValueError
        previous = tag
        data = bytes(field.data)
        if tag == 160:
            info["hash_oid"], _ = _identifier(data)
        elif tag == 161:
            info["mgf_oid"], nested = _identifier(data)
            if nested is None or info["mgf_oid"] != "1.2.840.113549.1.1.8":
                raise ValueError
            info["mgf_hash_oid"], _ = _identifier(asn1.encode_der(nested))
        else:
            if len(data) > 6:
                raise ValueError
            number = asn1.decode_der(int, data)
            if number < 0:
                raise ValueError
            if tag == 162:
                info["salt_bytes"] = number
            else:
                info["trailer"] = number


def _algorithm(identifier: asn1.TLV, names: dict[str, str]) -> Algorithm:
    oid, params = _identifier(asn1.encode_der(identifier))
    result = Algorithm(oid=oid, name=names.get(oid, "unknown"), parameters="absent")
    if params is not None:
        result["parameter_sha256"] = hashlib.sha256(asn1.encode_der(params)).hexdigest()
        if params.tag_bytes == b"\x05" and not params.data:
            result["parameters"] = "null"
        elif result["name"] == "EC-PUBLIC-KEY" and params.tag_bytes == b"\x06":
            result["parameters"] = "named-curve"
            result["curve_oid"] = _oid(params.parse(x509.ObjectIdentifier))
        elif result["name"] == "RSASSA-PSS":
            _pss(result, params)
        else:
            result["parameters"] = "unknown"
    return result


def _key(data: bytes) -> Algorithm:
    spki = asn1.decode_der(_SPKI, data)
    info = _algorithm(spki.algorithm, _KEYS)
    if spki.key.padding_bits() or not spki.key.as_bytes():
        raise ValueError
    name = info["name"]
    if name in _PQ_LENGTHS:
        if len(spki.key.as_bytes()) != _PQ_LENGTHS[name]:
            raise ValueError
    elif name != "unknown" and info["parameters"] != "unknown":
        try:
            key = serialization.load_der_public_key(data)
        except UnsupportedAlgorithm:
            info["parameters"] = "unknown"
        else:
            if isinstance(key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
                info["key_bits"] = key.key_size
            if isinstance(key, ec.EllipticCurvePublicKey):
                info["curve"] = key.curve.name
    return info


def _certificate(data: bytes) -> tuple[Certificate, bytes]:
    outer = asn1.decode_der(_Certificate, data)
    if outer.signature.padding_bits() or not outer.signature.as_bytes():
        raise ValueError
    cert = x509.load_der_x509_certificate(data)
    fields = asn1.decode_der(list[asn1.TLV], asn1.encode_der(outer.tbs))
    # RFC 5280 section 4.1.2: version [0] is optional. Preserve original SPKI DER.
    offset = int(fields[0].tag_bytes == b"\xa0")
    if asn1.encode_der(fields[offset + 1]) != asn1.encode_der(outer.algorithm):
        raise ValueError
    spki = asn1.encode_der(fields[offset + 5])
    record = Certificate(
        spki_sha256=hashlib.sha256(spki).hexdigest(),
        issuer_signature=_algorithm(outer.algorithm, _SIGNATURES),
        key_usage=None,
        extended_key_usage=None,
        ca=None,
        unknown_extensions=[],
        critical_extensions=[],
    )
    if len(cert.extensions) > 32:
        raise ValueError
    for extension in cert.extensions:
        if extension.critical:
            record["critical_extensions"].append(_oid(extension.oid))
        value = extension.value
        if isinstance(value, x509.KeyUsage):
            bits = [name for name in _USAGES if getattr(value, name)]
            if value.key_agreement:
                bits.extend(
                    name
                    for name in ("encipher_only", "decipher_only")
                    if getattr(value, name)
                )
            record["key_usage"] = bits
        elif isinstance(value, x509.ExtendedKeyUsage):
            if len(value) > 32:
                raise ValueError
            record["extended_key_usage"] = [_oid(oid) for oid in value]
        elif isinstance(value, x509.BasicConstraints):
            record["ca"] = value.ca
        elif isinstance(value, x509.UnrecognizedExtension):
            record["unknown_extensions"].append(_oid(extension.oid))
    return record, spki


def _blocks(data: bytes) -> Iterator[tuple[str, bytes]]:
    """Split PEM without decoding private bodies or searching arbitrary binary files."""
    if not data.lstrip().startswith(b"-----BEGIN "):
        yield "der", data
        return
    label = b""
    body = bytearray()
    for line in io.BytesIO(data):
        line = line.strip()
        if not line:
            continue
        if not label:
            if (
                not line.startswith(b"-----BEGIN ")
                or not line.endswith(b"-----")
                or not 16 < len(line) <= 96
            ):
                raise ValueError
            label = line[11:-5]
        elif line == b"-----END " + label + b"-----":
            if label == b"PRIVATE KEY" or label.endswith(b" PRIVATE KEY"):
                yield "private", b""
            elif label in (b"CERTIFICATE", b"PUBLIC KEY"):
                try:
                    decoded = base64.b64decode(body, validate=True)
                except ValueError:
                    decoded = b""
                yield ("certificate" if label == b"CERTIFICATE" else "key"), decoded
            else:
                yield "unknown", b""
            label = b""
            body.clear()
        elif line.startswith((b"-----BEGIN ", b"-----END ")):
            raise ValueError
        elif label in (b"CERTIFICATE", b"PUBLIC KEY"):
            body.extend(line)
    if label:
        raise ValueError


def _reviews(info: Algorithm, role: str, usage: list[str] | None) -> Iterator[str]:
    name = info["name"]
    if name in ("unknown", "UNSIGNED"):
        yield "identify-algorithm"
    elif name in _PQ_LENGTHS:
        if info["parameters"] != "absent":
            yield "unexpected-parameters"
        if usage is not None:
            if name.startswith("ML-KEM"):
                if usage != ["key_encipherment"]:
                    yield "incompatible-key-usage"
            elif not usage or not set(usage) <= _SIGNING:
                yield "incompatible-key-usage"
    elif role == "issuer-signature" or name in (
        "DSA",
        "ED25519",
        "ED448",
        "RSASSA-PSS",
    ):
        yield "classical-signature"
    else:
        if name in ("X25519", "X448") or usage and "key_agreement" in usage:
            yield "classical-key-agreement"
        if usage and set(usage) & {"key_encipherment", "data_encipherment"}:
            yield "classical-encipherment"
        if usage and set(usage) & _SIGNING:
            yield "classical-signature"
        if not usage and name not in ("X25519", "X448"):
            yield "classical-key-role-unconfirmed"
    if info["parameters"] == "unknown":
        yield "identify-parameters"


class Collection:
    """Limit work and deduplicate identities while preserving every occurrence."""

    def __init__(self) -> None:
        """Start an empty command-local inventory."""
        self.files: list[FileRecord] = []
        self.keys: dict[str, Algorithm] = {}
        self.certificates: dict[str, Certificate] = {}
        self.limits: set[str] = set()
        self.blocks = 0
        self.empty_directories = 0

    def _record(self, kind: str, raw: bytes, index: int) -> Occurrence:
        if kind == "der":
            # A certificate has three fields and SPKI has two.
            try:
                asn1.decode_der(_SPKI, raw)
                kind = "key"
            except ValueError:
                kind = "certificate"
        fingerprint = None
        if kind == "certificate":
            fingerprint = hashlib.sha256(raw).hexdigest()
            if fingerprint not in self.certificates:
                cert, spki = _certificate(raw)
                if cert["spki_sha256"] not in self.keys:
                    self.keys[cert["spki_sha256"]] = _key(spki)
                self.certificates[fingerprint] = cert
            key_id = self.certificates[fingerprint]["spki_sha256"]
        else:
            key_id = hashlib.sha256(raw).hexdigest()
            if key_id not in self.keys:
                self.keys[key_id] = _key(raw)
        return Occurrence(
            block=index, spki_sha256=key_id, certificate_sha256=fingerprint
        )

    def add(self, file: FileRecord, data: bytes) -> None:
        """Parse individually bounded public blocks and preserve partial coverage."""
        try:
            for index, (kind, raw) in enumerate(_blocks(data), 1):
                if self.blocks >= MAX_BLOCKS:
                    self.limits.add("blocks")
                    file["status"] = "limit"
                    return
                self.blocks += 1
                if kind == "private":
                    file["skipped_private"] += 1
                    continue
                if len(raw) > _MAX_DER:
                    self.limits.add("bytes")
                    file["status"] = "limit"
                    continue
                try:
                    if not raw:
                        raise ValueError
                    with warnings.catch_warnings():
                        warnings.simplefilter("error", CryptographyDeprecationWarning)
                        file["occurrences"].append(self._record(kind, raw, index))
                except (
                    CryptographyDeprecationWarning,
                    ValueError,
                    OverflowError,
                    UnsupportedAlgorithm,
                    x509.DuplicateExtension,
                    x509.InvalidVersion,
                    x509.UnsupportedGeneralNameType,
                ):
                    file["status"] = "malformed"
        except ValueError:
            file["status"] = "malformed"
        if not file["occurrences"] and file["status"] == "complete":
            file["status"] = "no-public-objects"

    def report(self) -> Inventory:
        """Decide coverage independently of review needs."""
        findings: list[Finding] = []

        def review(
            fingerprint: str, role: str, info: Algorithm, usage: list[str] | None = None
        ) -> None:
            findings.extend(
                Finding(object_sha256=fingerprint, role=role, review=reason)
                for reason in _reviews(info, role, usage)
            )

        for fingerprint, cert in self.certificates.items():
            review(fingerprint, "issuer-signature", cert["issuer_signature"])
            review(
                fingerprint,
                "subject-key",
                self.keys[cert["spki_sha256"]],
                cert["key_usage"],
            )
        standalone = {
            o["spki_sha256"]
            for f in self.files
            for o in f["occurrences"]
            if o["certificate_sha256"] is None
        }
        for key_id in sorted(standalone):
            review(key_id, "standalone-key", self.keys[key_id])
        complete = sum(f["status"] == "complete" for f in self.files)
        coverage = dict(
            files=len(self.files),
            empty_directories=self.empty_directories,
            complete_files=complete,
            incomplete_files=len(self.files) - complete,
            unique_certificates=len(self.certificates),
            unique_public_keys=len(self.keys),
            occurrences=sum(len(f["occurrences"]) for f in self.files),
            skipped_private=sum(f["skipped_private"] for f in self.files),
        )
        return Inventory(
            schema_version=1,
            command="discover",
            tool_version=__version__,
            decision="PASS"
            if complete
            and complete == len(self.files)
            and not self.limits
            and not self.empty_directories
            else "INCONCLUSIVE",
            coverage=coverage,
            limits_reached=sorted(self.limits),
            files=self.files,
            certificates=self.certificates,
            public_keys=self.keys,
            findings=findings,
        )


_ACTIONS = {
    "classical-signature": "Confirm the signing purpose and plan migration with the signer.",
    "classical-encipherment": "Identify data protected by this key and review its retention period.",
    "classical-key-agreement": "Check which protocols use this key for key agreement.",
    "classical-key-role-unconfirmed": "Ask the key owner how this key is used.",
    "identify-algorithm": "Resolve the OID with the issuer or key owner.",
    "identify-parameters": "Confirm the algorithm parameters with the key owner.",
    "incompatible-key-usage": "Check KeyUsage against the algorithm before requesting reissue.",
    "unexpected-parameters": "Check the encoding with the issuer or key owner.",
}
_FILE_ACTIONS = {
    "malformed": "Re-export the certificate or SPKI as PEM or DER.",
    "rejected": "Select a regular local file without links.",
    "unreadable": "Check the file path and read permissions.",
    "no-public-objects": "Select a public certificate or SPKI.",
    "limit": "Retry with smaller public exports.",
}


def _label(info: Algorithm) -> str:
    parts = [info["name"]]
    if info["name"] == "unknown":
        parts.append(f"OID {info['oid']}")
    if "curve" in info:
        parts.append(info["curve"])
    elif "curve_oid" in info:
        parts.append(f"curve OID {info['curve_oid']}")
    if "key_bits" in info:
        parts.append(f"{info['key_bits']} bits")
    return " ".join(parts)


def _bounded(rows: list[str], limit: int) -> list[str]:
    if len(rows) <= limit:
        return rows
    return [*rows[:limit], f"  {len(rows) - limit} rows omitted. See Inventory JSON."]


def terminal(report: Inventory) -> str:
    """Summarize validated observations without opening inputs or resolving keys."""
    counts = report["coverage"]
    lines = [
        f"{report['decision']}  discover  {counts['complete_files']}/{counts['files']} files complete",
        f"Unique certificates {counts['unique_certificates']}  unique SPKIs {counts['unique_public_keys']}  occurrences {counts['occurrences']}",
        f"Review findings {len(report['findings'])}  private blocks skipped {counts['skipped_private']}",
    ]
    if report["limits_reached"]:
        lines.append(
            "Limit reached: "
            + ", ".join(report["limits_reached"])
            + ". Retry with a smaller selection."
        )
    if counts["empty_directories"]:
        lines.append(
            f"Directories without immediate files: {counts['empty_directories']}. Select public files directly."
        )
    elif not counts["files"] and not report["limits_reached"]:
        lines.append("Select a local public certificate, SPKI or directory.")

    reviews: dict[tuple[str, str], list[str]] = {}
    reasons: set[str] = set()
    for finding in report["findings"]:
        key = finding["role"], finding["object_sha256"]
        reviews.setdefault(key, []).append(finding["review"])
        reasons.add(finding["review"])

    groups: dict[tuple[str, str], set[str]] = {}
    incomplete: list[str] = []
    complete: list[str] = []
    details: list[str] = []

    def record(ref: str, role: str, identity: str, info: Algorithm) -> None:
        label = _label(info)
        groups.setdefault((role, label), set()).add(identity)
        details.append(
            "  ".join([ref, role, label, *reviews.get((role, identity), [])])
        )

    for file in report["files"]:
        row = [file["ref"], file["status"]]
        if file["status"] != "complete":
            row.append(_FILE_ACTIONS[file["status"]])
        if "path" in file:
            row.append(file["path"])
        files = complete if file["status"] == "complete" else incomplete
        files.append("  ".join(row))
        for item in file["occurrences"]:
            ref = f"{file['ref']}#{item['block']}"
            spki = item["spki_sha256"]
            info = report["public_keys"][spki]
            cert = item["certificate_sha256"]
            if cert is None:
                record(ref, "standalone-key", spki, info)
            else:
                record(ref, "subject-key", cert, info)
                record(
                    ref,
                    "issuer-signature",
                    cert,
                    report["certificates"][cert]["issuer_signature"],
                )

    if groups:
        lines.append("Algorithms by role (distinct certificates or standalone keys)")
        algorithms = [
            f"  {role}  {label}  x{len(identities)}"
            for (role, label), identities in groups.items()
        ]
        lines.extend(_bounded(algorithms, 24))
    if incomplete or complete:
        lines.append("File coverage")
        lines.extend(_bounded(incomplete + complete, 24))
    if details:
        lines.append("File#block  role  algorithm  review")
        lines.extend(_bounded(details, 48))
    if reasons:
        lines.append("Next actions")
        for reason in sorted(reasons):
            lines.append(f"  {reason}  {_ACTIONS[reason]}")
    lines.append(
        "Coverage only. Usage, negotiation, trust and readiness are unverified."
    )
    return "\n".join(lines)
