"""Run offline migration checks and publish validated evidence."""

import argparse
import hashlib
import json
import math
import os
import platform
import re
import stat
import sys
import sysconfig
import tempfile
import uuid
from dataclasses import dataclass, replace
from decimal import Decimal, InvalidOperation
from functools import cache
from itertools import islice, pairwise
from pathlib import Path
from typing import Literal, Never, NotRequired, TypedDict, cast, get_args

import cryptography
from jsonschema import Draft202012Validator, validators
from jsonschema.exceptions import ValidationError
from jsonschema.protocols import Validator

import regression as r
from policy import (
    ML_DSA_SIZES,
    Assessment,
    AssessmentMode,
    Decision,
    DetachedEvidence,
    LegacyEvidence,
    PolicyDocument,
    TargetEvidence,
    TimingProfile,
    decision_for,
    detached_finding,
    evaluate,
    legacy_authorization,
    make_finding,
)
from pqc_migration_tester import RESOURCE_DIR, __version__, inventory, kem, tls
from providers import (
    Algorithm,
    CryptographyProvider,
    OpenSSLProvider,
    ProviderError,
    ProviderEvidence,
    UnsupportedOperation,
    capability_for,
    execution_budget,
    remaining_time,
)
from regression import (
    EvidenceOrigin,
    Measurement,
    Outcome,
    Snapshot,
    TestEvidence,
)

MAX_DOCUMENT_BYTES = 1024 * 1024
_SCHEMA_DIRECTORY = RESOURCE_DIR / "schemas"
_StrictValidator = validators.create(
    meta_schema=Draft202012Validator.META_SCHEMA,
    validators=Draft202012Validator.VALIDATORS,
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _checker, value: type(value) is int
    ),
)


class ArtifactIdentity(TypedDict):
    """Bind evidence to an artifact digest and byte count."""

    sha256: str
    size_bytes: int


class Environment(TypedDict):
    """Record the execution environment for evidence comparison."""

    os: str
    architecture: str
    python_version: str
    cpu: NotRequired[str]
    cryptography_path: NotRequired[str]
    openssl_path: NotRequired[str]


class Finding(TypedDict):
    """Associate an observation and its severity with a requirement."""

    finding_id: str
    requirement_id: str
    severity: Literal["critical", "high", "medium", "low", "informational"]
    status: Decision
    origin: EvidenceOrigin
    observation: str
    reference: NotRequired[str]
    impact: NotRequired[str]
    remediation: NotRequired[str]
    verification: NotRequired[str]


class EvidenceReport(TypedDict):
    """Represent historical and current evidence without payload or key bytes."""

    schema_version: Literal[1, 2, 3]
    timing_profile: NotRequired[TimingProfile]
    tool_version: NotRequired[str]
    assessment_mode: NotRequired[AssessmentMode | None]
    detached: NotRequired[DetachedEvidence]
    command: NotRequired[Literal["doctor", "assess", "interoperability", "compare"]]
    algorithm: NotRequired[Algorithm]
    source_algorithm: NotRequired[Algorithm]
    candidate: NotRequired[Algorithm]
    profile: NotRequired[str]
    target_sha256: NotRequired[str]
    target_environment: NotRequired[str]
    current_sha256: NotRequired[str]
    benchmark_method: NotRequired[Literal["in-process-api"]]
    run_id: str
    artifact: ArtifactIdentity | None
    policy_sha256: str | None
    baseline_sha256: str | None
    environment: Environment
    providers: list[ProviderEvidence]
    tests: list[TestEvidence]
    measurements: list[Measurement]
    findings: list[Finding]
    limitations: list[str]
    decision: Decision


class DocumentError(ValueError):
    """Indicate invalid or oversized input without disclosing its contents."""


def parse_policy(data: bytes) -> PolicyDocument:
    """Validate a UTF-8 policy document against its bundled schema."""
    return cast(PolicyDocument, _parse(data, "policy"))


def parse_evidence(data: bytes) -> EvidenceReport:
    """Validate a UTF-8 evidence document against its bundled schema."""
    return cast(EvidenceReport, _parse(data, "evidence"))


def parse_inventory(data: bytes) -> inventory.Inventory:
    """Validate a discovery report separately from assessment evidence."""
    return cast(inventory.Inventory, _parse(data, "inventory"))


def parse_kem(data: bytes) -> kem.Report:
    """Validate key establishment separately from signature evidence."""
    return cast(kem.Report, _parse(data, "kem"))


def parse_tls_report(data: bytes) -> tls.Report:
    """Validate a single-session assessment separately from artifact evidence."""
    return cast(tls.Report, _parse(data, "tls-report"))


@cache
def _validator(path: Path) -> Validator:
    with path.open(encoding="utf-8") as schema_file:
        schema = json.load(schema_file)
    Draft202012Validator.check_schema(schema)
    return _StrictValidator(schema)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _finite_number(token: str) -> float:
    number = float(token)
    if not math.isfinite(number):
        raise ValueError
    return number


def _bounded_integer(token: str) -> int:
    # Schema integers fit in 16 decimal digits, with an optional sign.
    if len(token) > 17:
        raise ValueError
    return int(token)


def _policy_number(token: str) -> float:
    # Never round a policy limit up to an otherwise failing observation.
    number = _finite_number(token)
    # Leave range checks to the schema so errors identify the affected field.
    if len(token) > 64 or Decimal(token) != Decimal(str(number)):
        raise ValueError
    return number


def _policy_error(error: ValidationError) -> str:
    """Use only the bundled schema for displayed names, choices and limits."""
    fields = [
        name
        for keyword, name in pairwise(error.absolute_schema_path)
        if keyword == "properties" and isinstance(name, str)
    ]
    required, instance = error.validator_value, error.instance
    if (
        error.validator == "required"
        and isinstance(required, list)
        and isinstance(instance, dict)
    ):
        missing = next(key for key in required if key not in instance)
        return f"Policy field {'.'.join([*fields, missing])} is required."
    if error.validator == "not":
        return "Policy field detached is only allowed with assessment_mode detached."
    field = ".".join(fields) or "root"
    if error.validator == "additionalProperties":
        return (
            f"Policy {field} contains an unexpected field. Use only documented fields."
        )

    rule = error.schema
    expected = "a valid value"
    if field == "schema_version":
        expected = "integer 1 or 2"
    elif isinstance(rule, dict):
        if "enum" in rule:
            expected = "one of " + ", ".join(rule["enum"])
        elif "const" in rule:
            expected = json.dumps(rule["const"])
        elif "minimum" in rule:
            expected = f"integer from {rule['minimum']} to {rule['maximum']}"
        elif "exclusiveMinimum" in rule:
            expected = f"number greater than {rule['exclusiveMinimum']} and at most {rule['maximum']}"
        elif field.endswith("_sha256"):
            expected = "a string of 64 lowercase hexadecimal digits"
        elif field == "detached.context_hex":
            expected = "0 to 255 bytes as lowercase hexadecimal pairs in a string"
        elif "pattern" in rule:
            expected = (
                "a string of 1 to 96 ASCII letters, digits, dots, underscores or "
                "hyphens starting with a letter or digit"
            )
        elif rule.get("type") == "array":
            expected = "an array of up to two distinct classical algorithms"
        else:
            expected = rule.get("type", expected)
    return f"Policy field {field} expects {expected}."


def _parse(
    data: bytes,
    schema: Literal[
        "policy",
        "evidence",
        "target",
        "inventory",
        "kem",
        "comparison",
        "tls-policy",
        "tls-session",
        "tls-report",
    ],
) -> object:
    if type(data) is not bytes or len(data) > MAX_DOCUMENT_BYTES:
        raise DocumentError("JSON document exceeds the byte limit")
    try:
        document: object = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_finite_number,
            parse_float=_policy_number if schema == "policy" else _finite_number,
            parse_int=_bounded_integer,
        )
    except (ValueError, RecursionError, InvalidOperation):
        raise DocumentError("Invalid UTF-8 JSON document") from None
    if not isinstance(document, dict):
        raise DocumentError("JSON document must be an object")
    if schema == "comparison":
        schema = (
            "kem" if document.get("operation") == "key-establishment" else "evidence"
        )
    try:
        version = 1
        if schema in ("target", "evidence") and document.get("schema_version") == 3:
            version = 3
        elif (
            schema in ("target", "evidence", "policy")
            and document.get("schema_version") == 2
        ):
            version = 2
        _validator(_SCHEMA_DIRECTORY / f"{schema}-v{version}.json").validate(document)
    except ValidationError as error:
        if schema == "policy":
            raise DocumentError(_policy_error(error)) from None
        if schema in ("tls-policy", "tls-session"):
            raise DocumentError(
                f"Expected a single {schema} v1 JSON object. Check required fields and types."
            ) from None
        raise DocumentError("JSON document violates its schema") from None
    return document


@dataclass(frozen=True)
class LegacySignature:
    """Supply an explicit classical signature and canonical SPKI public key."""

    algorithm: Algorithm
    public_key_der: bytes
    signature: bytes


@dataclass(frozen=True)
class DetachedSignature:
    """Supply the exact detached signature and canonical ML-DSA DER SPKI."""

    public_key_der: bytes
    signature: bytes


def _verify_detached(
    policy: PolicyDocument,
    artifact: bytes,
    material: DetachedSignature | None,
    current: Snapshot,
    adapters: dict[str, r.Adapter],
) -> DetachedEvidence:
    rules = policy["detached"]
    result = DetachedEvidence(
        mode=rules["mode"],
        context_hex=rules["context_hex"],
        authorized_key_sha256=rules["public_key_sha256"],
        public_key_sha256=None,
        signature_sha256=None,
        outcomes={},
    )
    if material is None:
        return result
    if any(
        type(data) is not bytes or len(data) > 8192
        for data in (material.public_key_der, material.signature)
    ):
        raise DocumentError("Invalid or oversized detached material")
    result["public_key_sha256"] = hashlib.sha256(material.public_key_der).hexdigest()
    result["signature_sha256"] = hashlib.sha256(material.signature).hexdigest()
    if result["public_key_sha256"] != rules["public_key_sha256"]:
        return result
    cap = capability_for(policy["target_algorithm"])
    context = bytes.fromhex(rules["context_hex"])
    for name, adapter in adapters.items():
        if not any(
            p["provider_id"] == name and cap in p["capabilities"]
            for p in current.providers
        ):
            result["outcomes"][name] = "unsupported"
            continue
        try:
            public = adapter.import_public_key(material.public_key_der, cap, "der")
            valid = adapter.verify(
                public, artifact, material.signature, cap, context=context
            )
            result["outcomes"][name] = "valid" if valid else "invalid"
        except UnsupportedOperation:
            result["outcomes"][name] = "unsupported"
        except ProviderError:
            result["outcomes"][name] = "error"
        except ValueError:
            result["outcomes"][name] = "invalid"
    return result


def _verify_legacy(artifact: bytes, material: LegacySignature) -> Outcome:
    try:
        provider = CryptographyProvider()
        cap = capability_for(material.algorithm)
        key = provider.import_public_key(material.public_key_der, cap, "der")
        valid = provider.verify(key, artifact, material.signature, cap, context=b"")
        return "valid" if valid else "invalid"
    except UnsupportedOperation:
        return "unsupported"
    except ProviderError:
        return "error"
    except ValueError:
        return "invalid"


def assess(
    policy_bytes: bytes,
    artifact: bytes,
    *,
    candidate: Algorithm | None,
    current: Snapshot,
    legacy: LegacySignature | None = None,
    detached: DetachedSignature | None = None,
    _adapters: dict[str, r.Adapter] | None = None,
    target_bytes: bytes | None = None,
    trusted_target_sha256: str | None = None,
) -> Assessment:
    """Assess authorized policy bytes and a trusted current run, never a baseline."""
    policy = parse_policy(policy_bytes)
    if type(artifact) is not bytes or len(artifact) > 64 * 1024 * 1024:
        raise DocumentError("Invalid or oversized artifact")
    if (
        len(current.checks) > 4096
        or len(current.providers) > 32
        or any(len(p["capabilities"]) > 32 for p in current.providers)
    ):
        raise DocumentError("Oversized current run")
    identity = ArtifactIdentity(
        sha256=hashlib.sha256(artifact).hexdigest(), size_bytes=len(artifact)
    )
    target = None
    if target_bytes is not None:
        if not policy["requirements"]["target_device_validation"]:
            raise DocumentError("Target result outside policy scope")
        parsed = _parse(target_bytes, "target")
        if hashlib.sha256(target_bytes).hexdigest() == trusted_target_sha256:
            target = cast(TargetEvidence, parsed)
    signed = None
    if policy.get("assessment_mode") == "detached":
        if _adapters is None:
            _adapters = {"cryptography": CryptographyProvider()}
        signed = _verify_detached(policy, artifact, detached, current, _adapters)
    elif detached is not None:
        raise DocumentError(
            "Detached verification requires an explicit detached policy."
        )
    verified = None
    if legacy:
        if any(
            type(data) is not bytes or len(data) > 8192
            for data in (legacy.public_key_der, legacy.signature)
        ):
            raise DocumentError("Invalid or oversized legacy material")
        verified = LegacyEvidence(
            legacy.algorithm, hashlib.sha256(legacy.public_key_der).hexdigest()
        )
        if legacy_authorization(policy, identity, verified) is None:
            verified = replace(verified, outcome=_verify_legacy(artifact, legacy))
    return evaluate(
        policy,
        policy_sha256=hashlib.sha256(policy_bytes).hexdigest(),
        artifact=identity,
        candidate=candidate,
        current=current,
        authenticated_target=target,
        legacy=verified,
        detached=signed,
    )


_RUN_SECONDS = 120
_EXIT = {"PASS": 0, "BLOCKED": 1, "INCONCLUSIVE": 2, "ERROR": 3}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        """Keep untrusted command tokens out of diagnostics."""
        raise DocumentError("Invalid arguments. See --help.")


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = _Parser(
        prog="migration.py"
        if Path(sys.argv[0]).name == "migration.py"
        else "pqc-migration-tester",
        description="Check signatures and key establishment offline.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, description in (
        (
            "doctor",
            "Probe signature profiles or an explicitly selected ML-KEM profile.",
        ),
        (
            "discover",
            "Summarize selected certificates and SPKI keys by role and algorithm. "
            "Review file and block findings and next actions. PASS covers inventory only.",
        ),
        (
            "assess",
            "Model storage, verify a detached ML-DSA signature or assess one recorded TLS session offline.",
        ),
        (
            "interoperability",
            "Test signatures or ML-KEM in both directions with the two adapters.",
        ),
        (
            "compare",
            "Compare two authenticated assessment or interoperability reports.",
        ),
    ):
        sub = commands.add_parser(
            name, help=description, description=description, allow_abbrev=False
        )
        sub.add_argument(
            "--output",
            help="New JSON report path or - for JSON on stdout. Default is terminal only.",
        )
        if name not in ("compare", "discover"):
            sub.add_argument(
                "--openssl",
                type=Path,
                help="Trusted absolute OpenSSL 3.5+ executable path.",
            )
        if name == "discover":
            sub.add_argument(
                "inputs",
                nargs="*",
                metavar="PATH",
                help="One or more local PEM bundles, single DER objects or directories "
                "of immediate files. No recursion. Omitting PATH selects nothing.",
            )
            sub.add_argument(
                "--show-paths",
                action="store_true",
                help="Include local paths in the terminal and inventory JSON. "
                "The default shows only opaque file references.",
            )
        if name == "doctor":
            sub.add_argument(
                "--algorithm",
                choices=get_args(kem.Profile),
                help="Self-test this KEM profile instead of the default signature checks.",
            )
            sub.add_argument(
                "--show-paths",
                action="store_true",
                help="Include local installation paths in diagnostics and JSON.",
            )
        if name == "assess":
            sub.add_argument(
                "artifact",
                type=Path,
                nargs="?",
                help="Read-only payload, up to 64 MiB. Requires --policy.",
            )
            sub.add_argument(
                "--example",
                choices=("local-4096", "local-4626", "local-4627", "local-5120"),
                help="Use the packaged 1 KiB sample and a local ML-DSA-87 policy. The number is the detached signature slot in bytes.",
            )
            sub.add_argument(
                "--service-evidence",
                type=Path,
                help="Sanitized TLS session v1 JSON. Requires a reviewed TLS policy. No connections or provider probes.",
            )
            sub.add_argument(
                "--trusted-service-sha256",
                help="Independently authenticated lowercase SHA-256 of the exact session JSON.",
            )
            sub.add_argument(
                "--policy",
                type=Path,
                help="Authorized TLS v1, artifact v1 model-only or v2 model-only/detached policy JSON. "
                "Set usable byte limits after reserving metadata.",
            )
            sub.add_argument(
                "--algorithm",
                choices=get_args(Algorithm),
                help="Proposed algorithm. Defaults to the explicit policy target.",
            )
            sub.add_argument(
                "--public-key",
                type=Path,
                help="Canonical ML-DSA DER SPKI independently pinned by the detached policy. "
                "Supply with --signature.",
            )
            sub.add_argument(
                "--signature",
                type=Path,
                help="Raw detached ML-DSA signature over the payload.",
            )
            sub.add_argument(
                "--legacy-key", type=Path, help="Authorized classical DER SPKI."
            )
            sub.add_argument(
                "--legacy-signature", type=Path, help="Detached legacy signature."
            )
            sub.add_argument(
                "--target",
                type=Path,
                help="Target verification JSON (v1/v2 or v3 with a timing profile for device comparisons).",
            )
            sub.add_argument(
                "--trusted-target-sha256",
                help="Independently authenticated target report digest.",
            )
        if name == "interoperability":
            sub.add_argument(
                "--algorithm",
                required=True,
                choices=get_args(Algorithm) + get_args(kem.Profile),
            )
            sub.add_argument(
                "--providers",
                required=True,
                nargs=2,
                choices=("cryptography", "openssl"),
                help="Specify both distinct interfaces.",
            )
        if name == "compare":
            for label in ("baseline", "current"):
                sub.add_argument(
                    label, type=Path, help=f"Version 1 or 2 {label} report."
                )
                sub.add_argument(
                    f"--trusted-{label}-sha256",
                    help=f"Independently authenticated {label} digest.",
                )
    options = [arg.partition("=")[0] for arg in argv if arg.startswith("--")]
    if len(set(options)) != len(options):
        raise DocumentError("Duplicate command option.")
    args = parser.parse_args(argv)
    for key, value in vars(args).items():
        if (
            key.startswith("trusted_")
            and value is not None
            and not re.fullmatch("[a-f0-9]{64}", value)
        ):
            raise DocumentError("Expected a lowercase SHA-256 digest.")
    if args.command == "interoperability" and len(set(args.providers)) != 2:
        raise DocumentError("Select two distinct provider interfaces.")
    if args.command == "assess":
        if args.service_evidence:
            if not args.policy or any(
                (
                    args.artifact,
                    args.example,
                    args.algorithm,
                    args.public_key,
                    args.signature,
                    args.legacy_key,
                    args.legacy_signature,
                    args.target,
                    args.trusted_target_sha256,
                    args.openssl,
                )
            ):
                raise DocumentError(
                    "Use --service-evidence with --policy and no artifact or provider options."
                )
            return args
        if args.trusted_service_sha256:
            raise DocumentError("Supply --service-evidence with its digest.")
        if args.example:
            if any(
                (
                    args.artifact,
                    args.policy,
                    args.public_key,
                    args.signature,
                    args.legacy_key,
                    args.legacy_signature,
                    args.target,
                    args.trusted_target_sha256,
                    args.openssl,
                )
            ):
                raise DocumentError(
                    "Use --example without external inputs or providers."
                )
            examples = RESOURCE_DIR / "examples"
            args.artifact = examples / "sample.bin"
            args.policy = examples / f"{args.example}.json"
            if not args.artifact.is_file() or not args.policy.is_file():
                raise FileNotFoundError("Missing packaged example")
        elif not args.artifact or not args.policy:
            raise DocumentError(
                "Supply an artifact or --service-evidence with --policy, or choose --example."
            )
        if bool(args.legacy_key) != bool(args.legacy_signature):
            raise DocumentError("Supply both legacy key and signature.")
        if bool(args.public_key) != bool(args.signature):
            raise DocumentError("Supply both --public-key and --signature.")
        if args.trusted_target_sha256 and not args.target:
            raise DocumentError("Supply target evidence with its digest.")
    return args


def _check_path(
    path: Path, *, output: bool = False, directory: bool = False
) -> os.stat_result | None:
    """Reject special files, links, device names and unsafe traversal."""
    if (
        not path.name
        or ".." in path.parts
        or path.anchor.startswith(("//", "\\\\"))
        or any(not part.isprintable() for part in path.parts)
    ):
        raise DocumentError("Unsafe path.")
    if os.name == "nt":
        for part in path.parts:
            if part == path.anchor:
                continue
            if (
                ":" in part
                or part.endswith((" ", "."))
                or re.fullmatch(
                    r"(?i)(con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9\u00b9\u00b2\u00b3])",
                    part.split(".")[0].rstrip(),
                )
            ):
                raise DocumentError("Unsafe Windows file name.")
        if path.anchor and not path.is_absolute():
            raise DocumentError("Use a local relative or absolute path.")
    path = path.absolute()
    for item in (*reversed(path.parents), path):
        try:
            info = item.lstat()
        except FileNotFoundError:
            if output and item == path:
                return None
            raise
        if (
            stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0)
            & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise DocumentError("Links and reparse points are prohibited.")
        if item == path:
            if output:
                raise DocumentError(
                    "Choose a new report path. Existing files are protected."
                )
            if not stat.S_ISREG(info.st_mode) and not (
                directory and stat.S_ISDIR(info.st_mode)
            ):
                raise DocumentError("Expected a regular file.")
            return info
        elif not stat.S_ISDIR(info.st_mode):
            raise DocumentError("Expected a directory.")
    return None


def _remote_mounts() -> set[Path]:
    """Read bounded Linux mount metadata without opening any mounted directory."""
    if sys.platform != "linux":
        return set()
    with Path("/proc/self/mountinfo").open("rb") as stream:
        raw = stream.read(MAX_DOCUMENT_BYTES + 1)
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise DocumentError("Cannot establish local mount scope.")
    mounts = set()
    for line in raw.splitlines():
        fields, _, details = line.partition(b" - ")
        fs = details.split(b" ", 1)[0]
        if fs in {
            b"nfs",
            b"nfs4",
            b"cifs",
            b"smb3",
            b"9p",
            b"ceph",
            b"afs",
            b"autofs",
            b"fuse.sshfs",
            b"fuse.rclone",
            b"fuse.davfs",
        }:
            name = re.sub(
                rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), fields.split()[4]
            )
            mounts.add(Path(os.fsdecode(name)))
    return mounts


def _require_local(name: str, mounts: set[Path]) -> None:
    if name.startswith(("//", "\\\\")) or "://" in name or not name:
        raise DocumentError("Select local paths only.")
    path = Path(name).absolute()
    if sys.platform == "win32":
        import ctypes

        if path.anchor.startswith("\\\\") or ctypes.windll.kernel32.GetDriveTypeW(
            path.anchor
        ) not in (2, 3, 5, 6):
            raise DocumentError("Select local drives only.")
    elif any(path.is_relative_to(mount) for mount in mounts):
        raise DocumentError("Select local filesystems only.")


def _discover(args: argparse.Namespace) -> int:
    mounts = _remote_mounts()
    if args.output not in (None, "-"):
        _require_local(args.output, mounts)
        destination = Path(args.output).absolute()
        if any(Path(name).absolute() == destination for name in args.inputs):
            raise DocumentError("Choose a report path separate from discovery inputs.")
    _validate_paths(args)
    if args.inputs and not inventory.supports_inventory():
        print(
            "Inventory requires the cryptography==51.0.1 ASN.1 API. "
            "Reinstall the locked requirements in a clean environment and retry discover.",
            file=sys.stderr,
        )
        return 3
    collection = inventory.Collection()
    remaining = inventory.MAX_TOTAL_BYTES
    entries = inventory.MAX_FILES

    def select(name: str, *, expand: bool) -> None:
        nonlocal remaining, entries
        path = Path(name)
        if name and path == Path("."):
            path = path.absolute()
        file = inventory.FileRecord(
            ref=f"F{len(collection.files) + 1:03d}",
            status="complete",
            skipped_private=0,
            occurrences=[],
        )
        try:
            _require_local(name, mounts)
            if args.show_paths:
                file["path"] = "".join(
                    c if 32 <= ord(c) < 127 else "?"
                    for c in str(path.absolute())[:1024]
                )
            info = _check_path(path, directory=True)
            if info is None:
                raise DocumentError("Missing discovery input.")
            if stat.S_ISDIR(info.st_mode):
                if not expand:
                    return
                available = min(entries, inventory.MAX_FILES - len(collection.files))
                with os.scandir(path) as directory:
                    children = list(islice(directory, available + 1))
                if len(children) > available:
                    collection.limits.add("files")
                    return
                entries -= len(children)
                before = len(collection.files)
                for child in sorted(children, key=lambda entry: entry.name):
                    select(child.path, expand=False)
                if len(collection.files) == before:
                    collection.empty_directories += 1
                return
            if info.st_nlink != 1:
                raise DocumentError("Links are prohibited.")
        except DocumentError:
            file["status"] = "rejected"
        except OSError:
            file["status"] = "unreadable"
        else:
            if info.st_size > min(remaining, inventory.MAX_FILE_BYTES):
                collection.limits.add("bytes")
                file["status"] = "limit"
            elif collection.blocks >= inventory.MAX_BLOCKS:
                collection.limits.add("blocks")
                file["status"] = "limit"
            else:
                try:
                    data = _read(path, min(remaining, inventory.MAX_FILE_BYTES))
                except DocumentError:
                    file["status"] = "unreadable"
                else:
                    remaining -= len(data)
                    collection.add(file, data)
        collection.files.append(file)

    if len(args.inputs) > inventory.MAX_FILES:
        collection.limits.add("files")
    else:
        for name in sorted(args.inputs):
            if len(collection.files) >= inventory.MAX_FILES:
                collection.limits.add("files")
                break
            select(name, expand=True)

    def encode(report: inventory.Inventory) -> bytes:
        return (
            json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("ascii")

    result = collection.report()
    data = encode(result)
    if len(data) > MAX_DOCUMENT_BYTES:
        # Never publish a truncated object graph as complete evidence.
        summary = inventory.Collection()
        summary.limits.add("output")
        result = summary.report()
        data = encode(result)
    result = parse_inventory(data)
    _emit(args.output, data, inventory.terminal(result))
    return _EXIT[result["decision"]]


def _validate_paths(args: argparse.Namespace) -> None:
    executable = getattr(args, "openssl", None)
    try:
        if args.output not in (None, "-"):
            _check_path(Path(args.output), output=True)
        for path in vars(args).values():
            if isinstance(path, Path):
                _check_path(path)
        if executable:
            if (
                not executable.is_absolute()
                or not os.access(executable, os.X_OK)
                or (os.name == "nt" and executable.suffix.lower() != ".exe")
            ):
                raise DocumentError(
                    "Expected a trusted absolute native OpenSSL executable."
                )
            if any(
                path.samefile(executable)
                for key, path in vars(args).items()
                if isinstance(path, Path) and key != "openssl"
            ):
                raise DocumentError("Input and provider executable must be distinct.")
    except OSError:
        raise DocumentError(
            "Check local file paths, permissions and output directory."
        ) from None


def _read(path: Path, limit: int = MAX_DOCUMENT_BYTES) -> bytes:
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise DocumentError("Input is oversized or not a regular file.")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(before, opened) or not stat.S_ISREG(opened.st_mode):
                raise DocumentError("Input changed before opening.")
            data = stream.read(before.st_size + 1)
            if (
                len(data) != before.st_size
                or os.fstat(stream.fileno()).st_mtime_ns != before.st_mtime_ns
            ):
                raise DocumentError("Input changed during read.")
            return data
    except OSError:
        raise DocumentError("Cannot read local input.") from None


def _emit(output: str | None, data: bytes, terminal: str) -> None:
    """Keep terminal text separate from validated, atomically published JSON."""
    if output == "-":
        sys.stdout.write(data.decode("ascii"))
    elif output:
        _publish(Path(output), data)
    print(terminal, file=sys.stderr if output == "-" else sys.stdout)


def _publish(path: Path, data: bytes) -> None:
    """Link the completed private file atomically without replacing any name."""
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        temporary = Path(directory) / "report"
        with os.fdopen(
            os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                0o600,
            ),
            "wb",
        ) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)


def _new_report(args: argparse.Namespace) -> EvidenceReport:
    env = Environment(
        os=r.system_version(),
        architecture=sysconfig.get_platform()
        if sys.platform == "win32"
        else platform.machine() or "unknown",
        python_version=platform.python_version(),
        cpu=r.cpu_model() or "unknown",
    )
    if args.command == "doctor" and args.show_paths:
        env["cryptography_path"] = str(Path(cryptography.__file__).resolve())
        if args.openssl:
            env["openssl_path"] = str(args.openssl)
    return EvidenceReport(
        schema_version=2,
        tool_version=__version__,
        assessment_mode=None,
        command=args.command,
        run_id=str(uuid.uuid4()),
        environment=env,
        artifact=None,
        policy_sha256=None,
        baseline_sha256=None,
        providers=[],
        tests=[],
        measurements=[],
        findings=[],
        limitations=[],
        decision="INCONCLUSIVE",
    )


def _probe(
    args: argparse.Namespace, report: EvidenceReport, pair: bool
) -> list[r.Adapter]:
    adapters: list[r.Adapter] = []
    for name in ("cryptography", "openssl") if pair else ("cryptography",):
        status: Decision
        try:
            remaining_time()
            adapter: r.Adapter
            if name == "openssl":
                if not args.openssl:
                    raise UnsupportedOperation
                adapter = OpenSSLProvider(args.openssl)
            else:
                adapter = CryptographyProvider()
            metadata = adapter.metadata()
            report["providers"].append(metadata)
            adapters.append(adapter)
            count = len(metadata["capabilities"])
            detail = f"{name} passed self-tests for {count} {'profile' if count == 1 else 'profiles'}."
            status = "PASS" if count else "INCONCLUSIVE"
            if args.command == "doctor" and count != len(get_args(Algorithm)):
                status = "INCONCLUSIVE"
        except UnsupportedOperation:
            status = "INCONCLUSIVE"
            detail = f"{name} unavailable or unconfigured."
        except (ValueError, ProviderError):
            status = "ERROR"
            detail = f"{name} execution or self-test failed."
        report["findings"].append(
            make_finding(f"probe-{name}", "FR-02", status, "measured", detail)
        )
    if len(adapters) == 2:
        shared = r.independence(*report["providers"]) == "shared"
        report["limitations"].append(
            "Both interfaces share OpenSSL."
            if shared
            else "Independent implementation provenance is unknown."
        )
    return adapters


def _sizes_match(algorithm: Algorithm, metrics: dict[str, Measurement]) -> bool:
    """Require the emitted raw signature and canonical public-key byte counts."""
    names = ("signature", "public-key-raw", "public-key-der", "public-key-pem")
    sizes = []
    for name in names:
        item = metrics.get(name)
        if (
            not item
            or item["origin"] != "measured"
            or item["unit"] != "bytes"
            or type(item["value"]) is not int
        ):
            return False
        sizes.append(item["value"])
    if algorithm == "ECDSA-P256":
        # DER signatures vary. The adapter exports uncompressed points.
        return 8 <= sizes[0] <= 72 and sizes[1:] == [65, 91, 178]
    if algorithm == "Ed25519":
        return sizes == [64, 32, 44, 113]
    return tuple(sizes) == ML_DSA_SIZES[algorithm]


def _measure(
    report: EvidenceReport,
    api: CryptographyProvider,
    algorithm: Algorithm,
    metadata: ProviderEvidence | None = None,
) -> r.Benchmark:
    cap = capability_for(algorithm)
    private, public = api.generate_test_key(cap)
    signature = api.sign(private, b"size control", cap, context=b"")
    metrics = report["measurements"]
    metrics.append(
        Measurement(
            metric="signature", value=len(signature), unit="bytes", origin="measured"
        )
    )
    for encoding in ("raw", "der", "pem"):
        size = len(api.export_public_key(public, encoding))
        metrics.append(
            Measurement(
                metric=f"public-key-{encoding}",
                value=size,
                unit="bytes",
                origin="measured",
            )
        )
    if not _sizes_match(algorithm, {m["metric"]: m for m in metrics}):
        raise ProviderError("Unexpected provider encoding size")
    timing = r.benchmark(api, algorithm, _metadata=metadata)
    if timing.method != "in-process-api":
        raise ValueError
    report["benchmark_method"] = timing.method
    metrics.extend(
        [
            Measurement(
                metric="message",
                value=timing.message_bytes,
                unit="bytes",
                origin="measured",
            ),
            Measurement(
                metric="samples", value=timing.samples, unit="count", origin="measured"
            ),
            Measurement(
                metric="warmup", value=timing.warmup, unit="count", origin="measured"
            ),
        ]
    )
    for t in timing.timings:
        for metric, value in (("median", t.median_ns), ("p95", t.p95_ns)):
            metrics.append(
                Measurement(
                    metric=f"{t.operation}-{metric}",
                    value=value,
                    unit="ns",
                    origin="measured",
                )
            )
    return timing


_CHECK_DECISION: dict[r.Status, Decision] = {
    "passed": "PASS",
    "failed": "BLOCKED",
    "error": "ERROR",
    "skipped": "INCONCLUSIVE",
    "unsupported": "INCONCLUSIVE",
}


def _load_cases(
    algorithm: Algorithm, findings: list[Finding]
) -> tuple[r.VectorCase, ...]:
    try:
        cases = r.vector_cases(algorithm)
        if not cases:
            raise ValueError
        return cases
    except (OSError, ValueError):
        findings.append(
            make_finding(
                "vectors",
                "FR-07",
                "ERROR",
                "measured",
                "Pinned vector suite missing or integrity check failed.",
            )
        )
        return ()


def _exercise(
    args: argparse.Namespace, report: EvidenceReport, pair: bool
) -> tuple[Snapshot, dict[str, r.Adapter]]:
    algorithm = report["algorithm"]
    adapters = _probe(args, report, pair)
    checks: list[r.Check] = []
    benchmark = None
    findings = report["findings"]
    cases = _load_cases(algorithm, findings)
    for adapter, metadata in zip(adapters, report["providers"], strict=True):
        name = metadata["provider_id"]
        if capability_for(algorithm) not in metadata["capabilities"]:
            findings.append(
                make_finding(
                    f"unsupported-{name}",
                    "FR-02",
                    "INCONCLUSIVE",
                    "measured",
                    f"{name} lacks the requested {algorithm} profile.",
                )
            )
            continue
        checks.extend(r.verify_case(adapter, case) for case in cases)
        if isinstance(adapter, CryptographyProvider):
            try:
                benchmark = _measure(report, adapter, algorithm, metadata)
            except (ProviderError, ValueError) as exc:
                findings.append(
                    make_finding(
                        "measurement",
                        "FR-03",
                        "INCONCLUSIVE"
                        if isinstance(exc, UnsupportedOperation)
                        else "ERROR",
                        "measured",
                        "Local size or benchmark control unavailable.",
                    )
                )
    if pair and len(adapters) == 2:
        checks.extend(r.interoperability(adapters[0], adapters[1], algorithm))
    elif not pair and adapters:
        checks.extend(r.verification_checks(adapters[0], adapters[0], algorithm))
    for check in checks:
        if check.evidence:
            report["tests"].append(check.evidence)
        if check.status != "passed":
            label = (
                "FR-07"
                if check.evidence
                and (
                    check.evidence["vector"] or check.evidence["expected"] == "invalid"
                )
                else "FR-05"
            )
            findings.append(
                make_finding(
                    check.test_id,
                    label,
                    _CHECK_DECISION[check.status],
                    "measured",
                    f"{check.test_id} {check.status}.",
                )
            )
    if not any(f["status"] == "ERROR" for f in findings):
        issue = _coverage_issue(report, cases)
        findings.append(
            make_finding(
                "coverage",
                "FR-05",
                "INCONCLUSIVE" if issue else "PASS",
                "measured",
                issue or "Required verification directions and vectors recorded.",
            )
        )
    return Snapshot(checks, report["providers"], benchmark), {
        p["provider_id"]: adapter
        for p, adapter in zip(report["providers"], adapters, strict=True)
    }


def _assessment(args: argparse.Namespace, report: EvidenceReport) -> None:
    raw = _read(args.policy)
    policy = parse_policy(raw)
    report["assessment_mode"] = policy.get("assessment_mode", "model-only")
    detached = None
    if args.public_key:
        if report["assessment_mode"] != "detached":
            raise DocumentError(
                "Use a trusted detached policy with --public-key and --signature."
            )
        detached = DetachedSignature(
            _read(args.public_key, 8192), _read(args.signature, 8192)
        )
    artifact = _read(args.artifact, 64 * 1024 * 1024)
    if args.example and artifact != bytes(range(256)) * 4:
        raise ValueError("Invalid packaged sample")
    report["artifact"] = ArtifactIdentity(
        sha256=hashlib.sha256(artifact).hexdigest(), size_bytes=len(artifact)
    )
    report["policy_sha256"] = hashlib.sha256(raw).hexdigest()
    report["algorithm"] = policy["target_algorithm"]
    report["candidate"] = args.algorithm or policy["target_algorithm"]
    report["source_algorithm"] = policy["source_algorithm"]
    report["profile"] = policy["profile"]
    if "target_environment" in policy:
        report["target_environment"] = policy["target_environment"]
    legacy = None
    if args.legacy_key:
        legacy = LegacySignature(
            policy["source_algorithm"],
            _read(args.legacy_key, 8192),
            _read(args.legacy_signature, 8192),
        )
    target = None
    if args.target:
        target = _read(args.target)
        if not policy["requirements"]["target_device_validation"]:
            raise DocumentError("Target result outside policy scope.")
        _parse(target, "target")
        report["target_sha256"] = hashlib.sha256(target).hexdigest()
    pair = policy["requirements"]["cross_provider_verification"]
    if args.openssl and not pair:
        raise DocumentError("Policy selects single-adapter verification.")
    current, adapters = _exercise(args, report, pair)
    result = assess(
        raw,
        artifact,
        candidate=report["candidate"],
        current=current,
        legacy=legacy,
        detached=detached,
        _adapters=adapters,
        target_bytes=target,
        trusted_target_sha256=args.trusted_target_sha256,
    )
    report["findings"].extend(result.findings)
    if result.detached is not None:
        report["detached"] = result.detached
    if result.target_p95_ns is not None:
        report["measurements"].append(
            Measurement(
                metric="target-verify-p95",
                value=result.target_p95_ns,
                unit="ns",
                origin="external",
            )
        )
        if result.timing_profile is not None:
            report["schema_version"] = 3
            report["timing_profile"] = result.timing_profile
    report["limitations"].extend(result.limitations)


def _coverage_issue(
    report: EvidenceReport, cases: tuple[r.VectorCase, ...]
) -> str | None:
    """Require the exact control identities and outcomes for the pinned workload."""
    algorithm = report.get("algorithm")
    if not algorithm or not cases:
        return "Missing algorithm or pinned vectors."
    providers = {p["provider_id"] for p in report["providers"]}
    if len(providers) != len(report["providers"]):
        return "Duplicate provider identity."
    if providers == {"cryptography", "openssl"}:
        pairs = [("cryptography", "openssl"), ("openssl", "cryptography")]
    elif providers == {"cryptography"} and report.get("command") == "assess":
        pairs = [("cryptography", "cryptography")]
    else:
        return "Missing or unexpected provider interface."
    tests = {t["test_id"]: t for t in report["tests"]}
    cap = capability_for(algorithm)
    if len(tests) != len(report["tests"]):
        return "Duplicate check identity."
    if any(
        t["algorithm"] != algorithm or t["mode"] != cap["mode"] for t in tests.values()
    ):
        return "Check algorithm or mode differs from the requested profile."
    for signer, verifier in pairs:
        for label in r.verification_labels(algorithm):
            test = tests.pop(f"{algorithm}-{signer}-{verifier}-{label}", None)
            context = b"changed" if label == "context" else b"\x00migration"
            if (
                not test
                or test["vector"] is not None
                or test["context_hex"]
                != (context.hex() if cap["supports_context"] else "")
                or test["signer_provider_id"] != signer
                or test["verifier_provider_id"] != verifier
                or test["expected"]
                != ("valid" if label in ("raw", "der", "pem") else "invalid")
            ):
                return f"Missing or inconsistent {label} check, direction, context or expected outcome."
    for case in cases:
        for provider in sorted(providers):
            test = tests.pop(f"{provider}-{case.id}", None)
            if (
                not test
                or test["signer_provider_id"] is not None
                or test["vector"] != case.reference()
                or test["expected"] != case.expected
                or test["verifier_provider_id"] != provider
                or test["context_hex"] != case.context.lower()
            ):
                return f"Missing or inconsistent vector identity, context or expected outcome for {provider}-{case.id}."
    return "Unexpected check identity." if tests else None


def _timing(report: EvidenceReport) -> r.Benchmark | None:
    metrics = {m["metric"]: m for m in report["measurements"]}
    env = report["environment"]
    provider = next(
        (p for p in report["providers"] if p["provider_id"] == "cryptography"), None
    )
    if (
        not provider
        or len(metrics) != len(report["measurements"])
        or "algorithm" not in report
        or not _sizes_match(report["algorithm"], metrics)
        or report.get("benchmark_method") != "in-process-api"
    ):
        return None

    def value(metric: str, unit: str) -> int | float:
        m = metrics[metric]
        if m["unit"] != unit or m["origin"] != "measured":
            raise ValueError
        return m["value"]

    def integer(metric: str, unit: str) -> int:
        n = value(metric, unit)
        if type(n) is not int:
            raise ValueError
        return n

    try:
        timings = tuple(
            r.Timing(op, value(f"{op}-median", "ns"), integer(f"{op}-p95", "ns"))
            for op in ("keygen", "sign", "verify")
        )
        return r.Benchmark(
            report["algorithm"],
            provider["provider_id"],
            provider["version"],
            provider["backend"],
            provider["backend_version"],
            "in-process-api",
            env["os"],
            env["cpu"],
            env["python_version"],
            integer("message", "bytes"),
            integer("warmup", "count"),
            integer("samples", "count"),
            timings,
            architecture=env["architecture"],
        )
    except (ValueError, KeyError):
        return None


def _snapshot(report: EvidenceReport) -> Snapshot:
    checks = []
    for test in report["tests"]:
        status: r.Status
        if test["observed"] == "error":
            status = "error"
        elif test["observed"] == "unsupported":
            status = "unsupported"
        else:
            status = "passed" if test["expected"] == test["observed"] else "failed"
        checks.append(r.Check(test["test_id"], status, test))
    return Snapshot(checks, report["providers"], _timing(report))


def _report_status(
    doc: EvidenceReport, run: Snapshot, coverage_issue: str | None
) -> Decision:
    """Require the emitted controls even when a report declares PASS."""
    status = decision_for(doc["findings"])
    signed_status: Decision = "PASS"
    if doc.get("assessment_mode") == "detached":
        signed_status = detached_finding(
            doc.get("detached"), {p["provider_id"] for p in doc["providers"]}
        )["status"]
    if "ERROR" in (status, doc["decision"], signed_status) or any(
        c.status == "error" for c in run.checks
    ):
        return "ERROR"
    if "BLOCKED" in (status, doc["decision"], signed_status) or any(
        c.status == "failed" for c in run.checks
    ):
        return "BLOCKED"
    if (
        status != "PASS"
        or signed_status != "PASS"
        or doc["decision"] != "PASS"
        or not run.benchmark
        or any(c.status != "passed" for c in run.checks)
    ):
        return "INCONCLUSIVE"
    names = {f["finding_id"] for f in doc["findings"]}
    required = {"coverage"}
    if doc.get("command") == "assess":
        if doc.get("assessment_mode") == "detached":
            required.add("detached-signature")
        required.update(
            (
                "candidate",
                "raw-signature",
                "raw-public-key",
                "verification-p95",
                "additional-checks",
            )
        )
        if (
            doc.get("algorithm") not in ML_DSA_SIZES
            or doc.get("candidate") != doc.get("algorithm")
            or not doc.get("source_algorithm")
            or not doc.get("profile")
        ):
            return "INCONCLUSIVE"
        if "target-verification" in names and not (
            doc.get("target_sha256") and doc.get("target_environment")
        ):
            return "INCONCLUSIVE"
    for provider in doc["providers"]:
        name = provider["provider_id"]
        required.add(f"probe-{name}")
        if doc.get("command") == "assess":
            required.add(f"profile-{name}")
        if (
            provider["backend"] != "OpenSSL"
            or not provider["version"].strip()
            or not provider["backend_version"].strip()
        ):
            return "INCONCLUSIVE"
    if not required <= names or len(names) != len(doc["findings"]) or coverage_issue:
        return "INCONCLUSIVE"
    return "PASS"


def _compare(args: argparse.Namespace, report: EvidenceReport) -> None:
    before, after = _read(args.baseline), _read(args.current)
    first = cast(EvidenceReport | kem.Report, _parse(before, "comparison"))
    second = cast(EvidenceReport | kem.Report, _parse(after, "comparison"))
    report["baseline_sha256"] = hashlib.sha256(before).hexdigest()
    report["current_sha256"] = hashlib.sha256(after).hexdigest()
    findings = report["findings"]
    if (
        report["baseline_sha256"] != args.trusted_baseline_sha256
        or report["current_sha256"] != args.trusted_current_sha256
    ):
        findings.append(
            make_finding(
                "report-trust",
                "SEC-09",
                "INCONCLUSIVE",
                "external",
                "Both reports require independent authenticated digests.",
            )
        )
        return
    if "operation" in first or "operation" in second:
        if "operation" in first and "operation" in second:
            left, right = cast(kem.Report, first), cast(kem.Report, second)
            if left["profile"] == right["profile"]:
                report["profile"] = left["profile"]
            status, detail = kem.compare(left, right)
        else:
            status, detail = (
                "INCONCLUSIVE",
                "Cannot compare signatures with key establishment.",
            )
        findings.append(
            make_finding("kem-comparison", "FR-09", status, "calculated", detail)
        )
        report["limitations"].append(kem.LIMITATION)
        return
    old, new = first, second
    scope = (
        "command",
        "artifact",
        "policy_sha256",
        "algorithm",
        "candidate",
        "profile",
        "source_algorithm",
        "target_environment",
    )
    differences = [k for k in scope if old.get(k) != new.get(k)]
    if old.get("command") == new.get("command") == "assess":
        mode = old.get("assessment_mode", "model-only")
        if mode != new.get("assessment_mode", "model-only"):
            differences.insert(0, "assessment_mode")
        elif mode == "detached":
            if {**old["detached"], "outcomes": {}} != {
                **new["detached"],
                "outcomes": {},
            }:
                differences.append("signed material or context")
        if "assessment_mode" not in differences:
            report["assessment_mode"] = mode
    reason = ""
    if differences:
        reason = "Different report scope: " + ", ".join(differences) + "."
    elif old["run_id"] == new["run_id"]:
        reason = "Two distinct run IDs are required."
    elif old.get("command") not in ("assess", "interoperability") or not old.get(
        "algorithm"
    ):
        reason = "Expected assessment or interoperability reports with an algorithm."
    elif old.get("command") == "assess" and (
        not old["artifact"] or not old["policy_sha256"] or not old.get("candidate")
    ):
        reason = "Assessment artifact, policy digest or candidate is missing."
    if reason:
        findings.append(
            make_finding(
                "scope",
                "FR-09",
                "INCONCLUSIVE",
                "external",
                reason,
            )
        )
        _target_timing(report, old, new, compatible=False)
        return
    baseline, current = _snapshot(old), _snapshot(new)
    diff = r.compare(baseline, current)
    cases = _load_cases(old["algorithm"], findings)
    if not cases:
        return
    report["artifact"] = new["artifact"]
    report["policy_sha256"] = new["policy_sha256"]
    report["algorithm"] = new["algorithm"]
    if "source_algorithm" in new:
        report["source_algorithm"] = new["source_algorithm"]
    report["providers"] = new["providers"]
    report["limitations"] = list(dict.fromkeys(old["limitations"] + new["limitations"]))
    coverage_issue = None
    for label, doc, run in (("baseline", old, baseline), ("current", new, current)):
        issue = _coverage_issue(doc, cases)
        if issue and not coverage_issue:
            coverage_issue = f"{label}: {issue}"
        status = _report_status(doc, run, issue)
        findings.append(
            make_finding(
                f"{label}-decision",
                "FR-09",
                status,
                "external",
                f"{label} declared {doc['decision']}. Required evidence {status}.",
            )
        )
        for item in doc["findings"]:
            if item["status"] != "PASS":
                findings.append(
                    make_finding(
                        f"{label}-{item['finding_id']}",
                        item["requirement_id"],
                        item["status"],
                        "external",
                        item["observation"],
                    )
                )
    checks = {c.status for run in (baseline, current) for c in run.checks}
    _functional_findings(findings, old, new, diff, checks, coverage_issue)
    _capability_findings(findings, old, new, diff)
    _timing_findings(findings, old, new, diff, coverage_issue)
    _target_timing(report, old, new, compatible=coverage_issue is None)


def _functional_findings(
    findings: list[Finding],
    old: EvidenceReport,
    new: EvidenceReport,
    diff: r.Comparison,
    checks: set[r.Status],
    coverage_issue: str | None,
) -> None:
    status: Decision
    if "error" in checks:
        status, detail = "ERROR", "Verification execution error."
    elif "failed" in checks:
        status, detail = "BLOCKED", "A result contradicts the expected outcome."
    elif coverage_issue or diff.matched_checks is None:
        status = "INCONCLUSIVE"
        detail = (
            coverage_issue or "Unsupported checks or inconsistent provider profiles."
        )
    else:
        status, detail = "PASS", f"2 reports · {diff.matched_checks} matched checks."
    findings.append(
        make_finding(
            "functional", "FR-09", status, "calculated", f"Functional: {detail}"
        )
    )
    previous_results = {t["test_id"]: t["observed"] for t in old["tests"]}
    current_results = {t["test_id"]: t["observed"] for t in new["tests"]}
    for name in diff.changed_tests:
        previous = previous_results[name]
        observed = current_results[name]
        outcomes = (previous, observed)
        if "error" in outcomes:
            status = "ERROR"
        elif "unsupported" in outcomes:
            status = "INCONCLUSIVE"
        else:
            status = "BLOCKED"
        findings.append(
            make_finding(
                name,
                "FR-09",
                status,
                "calculated",
                f"{name} changed from {previous} to {observed}.",
            )
        )
    if "failed" in checks:
        findings.append(
            make_finding(
                "unexpected-result",
                "FR-09",
                "BLOCKED",
                "external",
                "A verification result contradicts expected behavior.",
            )
        )


def _capability_findings(
    findings: list[Finding],
    old: EvidenceReport,
    new: EvidenceReport,
    diff: r.Comparison,
) -> None:
    status: Decision = "BLOCKED" if diff.lost else "PASS"
    detail = f"{len(diff.lost)} lost, {len(diff.gained)} gained."
    if not diff.lost and not diff.gained:
        detail = "No profile changes."
    for doc in (old, new):
        providers = doc["providers"]
        if not diff.lost and (
            not providers
            or len({p["provider_id"] for p in providers}) != len(providers)
            or any(
                not p["capabilities"]
                or len({c["algorithm"] for c in p["capabilities"]})
                != len(p["capabilities"])
                or any(c != capability_for(c["algorithm"]) for c in p["capabilities"])
                for p in providers
            )
        ):
            status, detail = (
                "INCONCLUSIVE",
                "Missing, duplicate or inconsistent provider profiles.",
            )
            break
    findings.append(
        make_finding(
            "capabilities", "FR-09", status, "calculated", f"Capabilities: {detail}"
        )
    )
    for change, profiles in (("lost", diff.lost), ("gained", diff.gained)):
        for provider, algorithm, mode, context in profiles:
            name = f"{change}-{provider}-{algorithm}-{mode}-{int(context)}"
            if len(name) > 96:
                name = f"{change}-{hashlib.sha256(name.encode()).hexdigest()}"
            findings.append(
                make_finding(
                    name,
                    "FR-09",
                    "BLOCKED" if change == "lost" else "PASS",
                    "calculated",
                    f"{provider} {change} {algorithm} {mode} context={context}.",
                )
            )


def _target_p95(doc: EvidenceReport) -> int | None:
    """Require one external measurement backed by the bound verification findings."""
    metrics = [v for v in doc["measurements"] if v["metric"] == "target-verify-p95"]
    if (
        len(metrics) != 1
        or metrics[0]["origin"] != "external"
        or metrics[0]["unit"] != "ns"
        or not doc.get("target_sha256")
        or not doc.get("target_environment")
    ):
        return None
    value = metrics[0]["value"]
    if type(value) is not int or value <= 0:
        return None
    for name, requirement, statuses in (
        ("target-verification", "FR-11", ("PASS",)),
        ("verification-p95", "FR-04", ("PASS", "BLOCKED")),
    ):
        matches = [f for f in doc["findings"] if f["finding_id"] == name]
        if (
            len(matches) != 1
            or matches[0]["requirement_id"] != requirement
            or matches[0]["origin"] != "external"
            or matches[0]["status"] not in statuses
        ):
            return None
    return value


def _target_timing(
    report: EvidenceReport,
    old: EvidenceReport,
    new: EvidenceReport,
    *,
    compatible: bool,
) -> None:
    """Compare authenticated device readings independently of the local benchmark."""
    if not any(
        doc.get("command") == "assess"
        and (
            "target_sha256" in doc
            or any(f["finding_id"] == "target-verification" for f in doc["findings"])
            or any(v["metric"] == "target-verify-p95" for v in doc["measurements"])
        )
        for doc in (old, new)
    ):
        return

    def reading(label: str, doc: EvidenceReport) -> int | None:
        value = _target_p95(doc) if doc.get("command") == "assess" else None
        if value is not None:
            report["measurements"].append(
                Measurement(
                    metric=f"{label}-target-verify-p95",
                    value=value,
                    unit="ns",
                    origin="external",
                )
            )
        return value

    def milliseconds(value: int | None) -> str:
        return "unavailable" if value is None else f"{Decimal(value) / 1_000_000:f} ms"

    before, after = reading("baseline", old), reading("current", new)
    status: Decision = "INCONCLUSIVE"
    if not compatible:
        delta = "unavailable (report scope or verification coverage differs)"
    elif before is None or after is None:
        delta = "unavailable (missing or inconsistent target measurement)"
    elif "timing_profile" not in old or "timing_profile" not in new:
        delta = "unavailable (target measurement method or workload unknown)"
    elif old["timing_profile"] != new["timing_profile"]:
        changed = ", ".join(
            field.removesuffix("_sha256")
            for field, value in sorted(old["timing_profile"].items())
            if new["timing_profile"].get(field) != value
        )
        delta = f"unavailable (target {changed} changed)"
    else:
        status = "PASS"
        delta = f"{Decimal(after - before) / 1_000_000:+f} ms"
    report["findings"].append(
        make_finding(
            "target-timing",
            "FR-09",
            status,
            "calculated",
            f"Target verify p95  {milliseconds(before)} -> {milliseconds(after)}  delta {delta}.",
        )
    )


def _timing_findings(
    findings: list[Finding],
    old: EvidenceReport,
    new: EvidenceReport,
    diff: r.Comparison,
    coverage_issue: str | None,
) -> None:
    timing_issue = diff.timing_issue
    if not timing_issue and old["environment"] != new["environment"]:
        timing_issue = "Measurement environment changed."
    findings.append(
        make_finding(
            "timing",
            "FR-09",
            "INCONCLUSIVE" if timing_issue else "PASS",
            "calculated",
            "Timing: Local synthetic 1 KiB in-process. "
            + (timing_issue or "Matching measurement metadata."),
        )
    )
    old_ids = {f["finding_id"] for f in old["findings"]}
    new_ids = {f["finding_id"] for f in new["findings"]}
    if (
        old_ids != new_ids
        or len(old_ids) != len(old["findings"])
        or len(new_ids) != len(new["findings"])
    ):
        findings.append(
            make_finding(
                "comparison",
                "FR-09",
                "INCONCLUSIVE",
                "calculated",
                "Report finding identities differ or are duplicated.",
            )
        )
    elif diff.status == "comparable" and not timing_issue and not coverage_issue:
        for delta in diff.timing_deltas:
            findings.append(
                make_finding(
                    f"delta-{delta.operation}",
                    "FR-09",
                    "PASS",
                    "calculated",
                    f"Local synthetic 1 KiB in-process {delta.operation} median {delta.median_ns:+g} ns, p95 {delta.p95_ns:+d} ns versus baseline.",
                )
            )


# Fixed local references and review steps. No input-controlled format strings.
_GUIDANCE = {
    "FR-02": (
        "Provider capability is unconfirmed.",
        "Check the installed library and trusted --openssl path.",
        "Run doctor and repeat the profile checks.",
    ),
    "FR-03": (
        "Encoding or timing evidence is missing.",
        "Inspect the adapter and public-key codec.",
        "Repeat the size and benchmark controls.",
    ),
    "FR-04": (
        "Storage budget is exceeded or unknown.",
        "Review the affected allocation and encoding.",
        "Measure the serialized result and repeat assessment.",
    ),
    "FR-05": (
        "Signature transfer is unconfirmed.",
        "Check both adapters, mode, context and encoding.",
        "Repeat interoperability in both directions.",
    ),
    "FR-06": (
        "Shared code cannot establish independence.",
        "Obtain an independently verified implementation.",
        "Review backend provenance and repeat pair tests.",
    ),
    "FR-07": (
        "Signature rejection or vector coverage is unconfirmed.",
        "Investigate the named case and pinned suite integrity.",
        "Repeat positive and negative controls.",
    ),
    "FR-08": (
        "Historical authorization is unconfirmed.",
        "Check the source allowlist, authorized digests, DER key and signature.",
        "Repeat historical verification on the exact payload.",
    ),
    "FR-09": (
        "Comparable regression evidence is required.",
        "Review changed checks, capabilities and environment.",
        "Compare authenticated reports for the same scope.",
    ),
    "FR-11": (
        "Device acceptance is unconfirmed.",
        "Obtain authenticated evidence for this policy, artifact and device.",
        "Repeat target validation and verify its digest.",
    ),
    "SEC-08": (
        "Proposed issuance violates the migration scope.",
        "Use the authorized migration target.",
        "Reassess the proposed algorithm against policy.",
    ),
    "SEC-09": (
        "Evidence is incomplete or untrusted.",
        "Check provenance, completeness and duplicate identities.",
        "Repeat with authenticated inputs and complete checks.",
    ),
    "SEC-07": (
        "Execution was interrupted.",
        "Check provider execution and resource limits.",
        "Rerun the complete command.",
    ),
}
_STANDARDS = {"Ed25519": "RFC 8032 section 5.1", "ECDSA-P256": "FIPS 186-5 section 6"}


def _enrich(report: EvidenceReport) -> None:
    unique: dict[str, Finding] = {}
    for item in report["findings"]:
        name = item["finding_id"]
        req = item["requirement_id"]
        if (
            name in unique
            and decision_for([unique[name], item]) == unique[name]["status"]
        ):
            continue
        unique[name] = item
        algorithm = report.get("source_algorithm" if req == "FR-08" else "algorithm")
        ref = (
            _STANDARDS.get(str(algorithm), "FIPS 204 (2024), Table 2 and section 5")
            if algorithm
            else "NIST SP 800-218 v1.1"
        )
        if name == "target-timing" or (
            name == "verification-p95" and item["origin"] == "external"
        ):
            ref = "PQC Migration Tester target verification evidence"
        elif name == "verification-p95":
            ref = "PQC Migration Tester v1 benchmark protocol"
        elif name.endswith("-verification-p95"):
            ref = "Authenticated assessment verification latency finding"
        elif "spki-" in name:
            ref = "RFC 9881 section 4"
        elif req in ("FR-11", "SEC-09"):
            ref = "RFC 9334 sections 4 and 10"
        elif req in ("FR-02", "FR-06", "FR-09", "SEC-07"):
            ref = "NIST SP 800-218 v1.1 PW.8"
        item["reference"] = ref
        if item["status"] != "PASS":
            steps = _GUIDANCE.get(req, _GUIDANCE["SEC-09"])
            if name.endswith("detached-signature"):
                steps = (
                    "Authenticity of the submitted file is unconfirmed.",
                    "Check the authorized DER key, signature, payload and public context.",
                    "Repeat detached verification with the trusted policy and required providers.",
                )
            elif name == "target-timing":
                steps = (
                    "Device latency change is unknown.",
                    "Collect authenticated target v3 readings for the same scope.",
                    "Check the measurement method, workload and environment digests.",
                )
            elif name.endswith("verification-p95"):
                steps = (
                    "Verification latency exceeds budget or is unknown.",
                    "Review the required workload and timing source.",
                    "Repeat the p95 measurement in the required environment.",
                )
            elif name.endswith("raw-signature") and item["status"] == "BLOCKED":
                steps = (
                    f"The {algorithm} signature cannot fit even before encoding.",
                    "Review the signature region and metadata allocation.",
                    "Recheck the raw limit, serialized footprint and target acceptance.",
                )
            item["impact"], item["remediation"], item["verification"] = steps
    report["findings"] = list(unique.values())
    report["decision"] = decision_for(report["findings"])


def _assessment_remedy(report: EvidenceReport, lead: Finding) -> str:
    """Suggest a concrete correction for the decisive non-passing finding."""
    name = lead["finding_id"]
    if name == "detached-signature":
        if report["detached"]["signature_sha256"] is None:
            return "Supply --public-key and --signature under the independently authorized policy."
        if lead["status"] == "INCONCLUSIVE":
            return "Check that every required provider supports the selected ML-DSA profile."
    if name == "target-verification" and lead["status"] == "INCONCLUSIVE":
        return "Supply matching --target evidence and its independently authenticated --trusted-target-sha256."
    return {
        "raw-signature": "Increase the usable signature slot and check the total after reserving metadata.",
        "raw-public-key": "Increase the raw public-key budget and check encoded key storage separately.",
        "payload-and-signature": "Increase the usable total or reduce the payload to leave room for the signature.",
        "container": "Measure the container layout and metadata before claiming a fit.",
    }.get(name, lead["remediation"])


def _terminal(report: EvidenceReport) -> str:
    command = report["command"]
    decision = report["decision"]
    scope = report.get("algorithm", "")
    artifact = report["artifact"]
    if command == "assess" and artifact:
        size = artifact["size_bytes"]
        scope = (
            f"{report['assessment_mode']}  {report['profile']}  {report['source_algorithm']} to {scope}  "
            f"{size} {'byte' if size == 1 else 'bytes'}"
        )
    lines = [f"{decision}  {command}  {scope}".rstrip()]
    decisive = [f for f in report["findings"] if f["status"] == decision]
    lead = None
    if decisive:
        # A proposed downgrade matters even if storage also fails.
        preferred = "candidate"
        if decision == "PASS":
            preferred, action = {
                "assess": (
                    "detached-signature",
                    "Check release approval and device acceptance before deployment.",
                )
                if report.get("assessment_mode") == "detached"
                else (
                    "raw-signature",
                    "Check storage overhead and verify the actual release with a detached policy.",
                ),
                "doctor": (
                    "probe-cryptography",
                    "Run assess --example local-4096 to check a synthetic signature slot.",
                ),
                "interoperability": (
                    "coverage",
                    "Review provider provenance before relying on these results.",
                ),
                "compare": (
                    "delta-verify",
                    "Review measured deltas against your latency budget.",
                ),
            }[command]
        if command == "compare" and decision != "PASS":
            lead = next(
                (
                    f
                    for f in decisive
                    if f["finding_id"]
                    in (
                        "functional",
                        "capabilities",
                        "timing",
                        "target-timing",
                        "comparison",
                    )
                ),
                decisive[0],
            )
        else:
            lead = next(
                (f for f in decisive if f["finding_id"] == preferred), decisive[0]
            )
        observation = lead["observation"]
        if command == "assess":
            observation = (
                f"{lead['requirement_id']} {lead['finding_id']}  {observation}"
            )
        lines.append(observation)
        if lead["finding_id"] == "kem-comparison":
            action = "Review interface provenance and the key establishment profile."
        if decision != "PASS":
            action = (
                _assessment_remedy(report, lead)
                if command == "assess"
                else lead["remediation"]
            )
        lines.append(f"Next  {action}")
    if command == "assess":
        present = {f["finding_id"] for f in report["findings"]}
        outside = [
            label
            for name, label in (
                ("detached-signature", "detached signature"),
                ("target-verification", "device validation"),
            )
            if name not in present
        ]
        if outside:
            lines.append("Outside scope  " + ", ".join(outside))
        if not present.intersection({"container", "payload-and-signature"}):
            lines.append("Total storage  outside scope")
        if _target_p95(report) is not None and (timing := _timing(report)):
            lines.append(
                f"Local synthetic 1 KiB in-process verify p95 {timing.timings[2].p95_ns} ns (reference only)."
            )
    if report["command"] == "doctor":
        env = report["environment"]
        lines.append(
            f"{env['os']} {env['architecture']} Python {env['python_version']}"
        )
        if "cryptography_path" in env:
            lines.append(env["cryptography_path"])
        if "openssl_path" in env:
            lines.append(env["openssl_path"])
    for provider in report["providers"]:
        names = ", ".join(cap["algorithm"] for cap in provider["capabilities"])
        lines.append(
            f"{provider['provider_id']} {provider['version']}  {provider['backend_version']}  {names}"
        )
    repeated: dict[tuple[str, str, str], int] = {}
    for item in report["findings"]:
        if item is lead:
            continue
        if command == "compare" and (
            item["finding_id"]
            in ("functional", "capabilities", "timing", "target-timing")
            or item["finding_id"].startswith(("lost-", "gained-"))
        ):
            lines.append(f"{item['status']} {item['observation']}")
            continue
        if item["status"] != "PASS" and not (
            command == "assess" and item["requirement_id"] == "FR-04"
        ):
            group = (
                item["status"],
                item["requirement_id"],
                item.get("remediation", ""),
            )
            repeated[group] = repeated.get(group, 0) + 1
            if repeated[group] > 1:
                continue
        if item["status"] != "PASS" or item["finding_id"] in (
            "raw-signature",
            "raw-public-key",
            "spki-der",
            "spki-pem",
            "target-verification",
            "detached-signature",
            "payload-and-signature",
            "verification-p95",
            "delta-verify",
        ):
            lines.append(
                f"{item['status']} {item['requirement_id']} {item['finding_id']}  {item['observation']} {item.get('remediation', '')}"
            )
    if count_tests := len(report["tests"]):
        lines.append(
            f"{count_tests} verification {'case' if count_tests == 1 else 'cases'}"
        )
    for (status, req, _), count in repeated.items():
        if count > 1:
            lines.append(
                f"{status} {req} has {count} findings. Use --output for details."
            )
    lines.extend(
        s
        for s in report["limitations"]
        if not s.endswith(" requires further evidence.")
    )
    return "\n".join(
        "".join(c if 32 <= ord(c) < 127 or c == "·" else "?" for c in line)
        for line in lines
    )


def _service_assessment(args: argparse.Namespace) -> int:
    """Validate both local inputs before evaluating one recorded negotiation."""
    mounts = _remote_mounts()
    for path in (args.service_evidence, args.policy, args.output):
        if path not in (None, "-"):
            _require_local(str(path), mounts)
    _validate_paths(args)
    policy_bytes = _read(args.policy)
    policy = cast(tls.Policy, _parse(policy_bytes, "tls-policy"))
    evidence = _read(args.service_evidence)
    session = cast(tls.Session, _parse(evidence, "tls-session"))
    result = tls.evaluate(
        policy,
        session,
        policy_sha256=hashlib.sha256(policy_bytes).hexdigest(),
        evidence_sha256=hashlib.sha256(evidence).hexdigest(),
        trusted_pin=args.trusted_service_sha256,
    )
    data = json.dumps(result, indent=2).encode("ascii") + b"\n"
    try:
        parse_tls_report(data)
        _emit(args.output, data, tls.terminal(result))
    except (OSError, ValueError):
        print("TLS report validation or publication failed.", file=sys.stderr)
        return 3
    return _EXIT[result["decision"]]


def main(argv: list[str] | None = None) -> int:
    """Run a bounded offline command and return its documented exit code."""
    try:
        args = _arguments(sys.argv[1:] if argv is None else argv)
        if args.command == "discover":
            return _discover(args)
        if args.command == "assess" and args.service_evidence:
            return _service_assessment(args)
        _validate_paths(args)
        if getattr(args, "algorithm", None) in get_args(kem.Profile):
            with execution_budget(_RUN_SECONDS):
                result = kem.run(
                    args.command,
                    args.algorithm,
                    args.openssl,
                    getattr(args, "show_paths", False),
                )
            data = json.dumps(result, indent=2).encode("ascii") + b"\n"
            parse_kem(data)
            _emit(args.output, data, kem.terminal(result))
            return _EXIT[result["decision"]]
        report = _new_report(args)
        with execution_budget(_RUN_SECONDS):
            if args.command == "doctor":
                _probe(args, report, bool(args.openssl))
            elif args.command == "assess":
                _assessment(args, report)
            elif args.command == "interoperability":
                report["algorithm"] = args.algorithm
                _exercise(args, report, True)
            else:
                _compare(args, report)
            try:
                remaining_time()
            except ProviderError:
                report["findings"].append(
                    make_finding(
                        "deadline",
                        "SEC-07",
                        "ERROR",
                        "measured",
                        "Command deadline reached.",
                    )
                )
    except DocumentError as exc:
        print(f"Invalid input. {exc}", file=sys.stderr)
        return 4
    except (OSError, ValueError, ProviderError):
        print(
            "Execution failed. Check local providers and pinned resources.",
            file=sys.stderr,
        )
        return 3
    _enrich(report)
    try:
        data = json.dumps(report, allow_nan=False, indent=2).encode("ascii") + b"\n"
        parse_evidence(data)
        _emit(args.output, data, _terminal(report))
    except (OSError, ValueError):
        print(
            "Report validation or publication failed. Check the destination and permissions.",
            file=sys.stderr,
        )
        return 3
    return _EXIT[report["decision"]]


if __name__ == "__main__":
    raise SystemExit(main())
