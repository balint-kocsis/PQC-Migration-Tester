"""Provider interfaces and public capability evidence."""

import os
import re
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from threading import Timer
from time import monotonic
from typing import Literal, Protocol, TypedDict, TypeVar, cast, get_args
from weakref import WeakKeyDictionary

import cryptography
from cryptography.exceptions import (
    InternalError,
    InvalidSignature,
    UnsupportedAlgorithm,
)
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, utils

Algorithm = Literal["Ed25519", "ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
PublicKeyFormat = Literal["raw", "der", "pem"]


class Capability(TypedDict):
    """Describe an explicit algorithm, mode, and context capability."""

    algorithm: Algorithm
    mode: str
    supports_context: bool


class ProviderEvidence(TypedDict):
    """Identify a provider and its backend without recording key material."""

    provider_id: str
    version: str
    backend: str
    backend_version: str
    capabilities: list[Capability]


class ProviderError(RuntimeError):
    """Indicate provider failure or an unsupported operation."""


PrivateKey = TypeVar("PrivateKey")
PublicKey = TypeVar("PublicKey")


class Provider(Protocol[PrivateKey, PublicKey]):
    """Operate on disposable test keys with a caller-selected capability."""

    def capabilities(self) -> list[Capability]:
        """Return the capabilities verified by the provider."""

    def metadata(self) -> ProviderEvidence:
        """Return public provider provenance."""

    def generate_test_key(self, capability: Capability) -> tuple[PrivateKey, PublicKey]:
        """Generate disposable private and public key handles."""

    def sign(
        self, key: PrivateKey, message: bytes, capability: Capability, *, context: bytes
    ) -> bytes:
        """Sign a message with the explicit capability and context."""

    def verify(
        self,
        key: PublicKey,
        message: bytes,
        signature: bytes,
        capability: Capability,
        *,
        context: bytes,
    ) -> bool:
        """Return false for an invalid signature and raise on execution errors."""

    def export_public_key(self, key: PublicKey, encoding: PublicKeyFormat) -> bytes:
        """Export a public key using the explicit encoding."""

    def import_public_key(
        self, data: bytes, capability: Capability, encoding: PublicKeyFormat
    ) -> PublicKey:
        """Import a public key using the explicit capability and encoding."""


class UnsupportedOperation(ProviderError):
    """Indicate an unavailable algorithm, mode, context, or encoding."""


_ML_PRIVATE: dict[
    str,
    type[mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey],
] = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}
_RAW: dict[
    str,
    type[
        ed25519.Ed25519PublicKey
        | mldsa.MLDSA44PublicKey
        | mldsa.MLDSA65PublicKey
        | mldsa.MLDSA87PublicKey
    ],
] = {
    "Ed25519": ed25519.Ed25519PublicKey,
    "ML-DSA-44": mldsa.MLDSA44PublicKey,
    "ML-DSA-65": mldsa.MLDSA65PublicKey,
    "ML-DSA-87": mldsa.MLDSA87PublicKey,
}
_LENGTH = {"Ed25519": 64, "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
_EC = ec.ECDSA(hashes.SHA256())
_Public = (
    ed25519.Ed25519PublicKey
    | ec.EllipticCurvePublicKey
    | mldsa.MLDSA44PublicKey
    | mldsa.MLDSA65PublicKey
    | mldsa.MLDSA87PublicKey
)
_Private = (
    ed25519.Ed25519PrivateKey
    | ec.EllipticCurvePrivateKey
    | mldsa.MLDSA44PrivateKey
    | mldsa.MLDSA65PrivateKey
    | mldsa.MLDSA87PrivateKey
)


@dataclass(frozen=True, slots=True, weakref_slot=True, eq=False)
class TestKeyHandle:
    """Bind an opaque disposable signing key to its issuing adapter."""

    algorithm: Algorithm


def capability_for(algorithm: Algorithm) -> Capability:
    """Return the exact signature profile to request from an adapter."""
    if algorithm not in get_args(Algorithm):
        raise UnsupportedOperation("Unknown signature algorithm")
    return Capability(
        algorithm=algorithm,
        mode="sha256-der" if algorithm == "ECDSA-P256" else "pure",
        supports_context=algorithm.startswith("ML-DSA-"),
    )


def _check(
    capability: Capability, message: bytes = b"", context: bytes = b""
) -> Algorithm:
    algorithm = capability["algorithm"]
    if type(capability["supports_context"]) is not bool or capability != capability_for(
        algorithm
    ):
        raise UnsupportedOperation("Unsupported signature profile")
    if len(context) > 255 or (context and not capability["supports_context"]):
        raise UnsupportedOperation("Unsupported context")
    if len(message) > 64 * 1024 * 1024:
        raise ValueError("Message exceeds 64 MiB")
    return algorithm


def _matches(key: object, algorithm: Algorithm) -> bool:
    if algorithm == "ECDSA-P256":
        return (
            isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1"
        )
    return isinstance(key, _RAW[algorithm])


def _valid_shape(signature: bytes, algorithm: Algorithm) -> bool:
    if algorithm != "ECDSA-P256":
        return len(signature) == _LENGTH[algorithm]
    if not 8 <= len(signature) <= 72:
        return False
    try:
        utils.decode_dss_signature(signature)
    except ValueError:
        return False
    return True


class _Adapter:
    """Share public key codecs and runtime self-tests across interfaces."""

    def __init__(self) -> None:
        """Keep private material only for the lifetime of a generated handle."""
        self._keys: WeakKeyDictionary[TestKeyHandle, _Private | bytes] = (
            WeakKeyDictionary()
        )

    def _remember(self, algorithm: Algorithm, key: _Private | bytes) -> TestKeyHandle:
        handle = TestKeyHandle(algorithm)
        self._keys[handle] = key
        return handle

    def export_public_key(self, key: _Public, encoding: PublicKeyFormat) -> bytes:
        """Encode a raw key or a SubjectPublicKeyInfo container."""
        if isinstance(key, ec.EllipticCurvePublicKey) and not _matches(
            key, "ECDSA-P256"
        ):
            raise UnsupportedOperation("Unsupported curve")
        if encoding == "raw":
            if isinstance(key, ec.EllipticCurvePublicKey):
                return key.public_bytes(
                    ser.Encoding.X962, ser.PublicFormat.UncompressedPoint
                )
            return key.public_bytes_raw()
        if encoding not in ("der", "pem"):
            raise UnsupportedOperation("Unsupported public key format")
        return key.public_bytes(
            ser.Encoding.DER if encoding == "der" else ser.Encoding.PEM,
            ser.PublicFormat.SubjectPublicKeyInfo,
        )

    def import_public_key(
        self, data: bytes, capability: Capability, encoding: PublicKeyFormat
    ) -> _Public:
        """Load a single canonical public key and enforce the requested profile."""
        algorithm = _check(capability)
        if len(data) > 8192:
            raise ValueError("Oversized public key")
        try:
            if encoding == "raw":
                if algorithm == "ECDSA-P256":
                    return ec.EllipticCurvePublicKey.from_encoded_point(
                        ec.SECP256R1(), data
                    )
                return _RAW[algorithm].from_public_bytes(data)
            if encoding not in ("pem", "der"):
                raise UnsupportedOperation("Unsupported public key format")
            key = (
                ser.load_der_public_key(data)
                if encoding == "der"
                else ser.load_pem_public_key(data)
            )
        except UnsupportedAlgorithm:
            raise UnsupportedOperation("Public key unavailable") from None
        if not _matches(key, algorithm):
            raise ValueError("Public key algorithm mismatch")
        public = cast(_Public, key)
        if self.export_public_key(public, encoding) != data:
            raise ValueError("Noncanonical public key container")
        return public

    def _signing_key(
        self,
        handle: TestKeyHandle,
        message: bytes,
        capability: Capability,
        context: bytes,
    ) -> _Private | bytes:
        algorithm = _check(capability, message, context)
        if handle not in self._keys or handle.algorithm != algorithm:
            raise ValueError("Signing key mismatch")
        return self._keys[handle]


def _probe(
    provider: Provider[TestKeyHandle, _Public], algorithms: list[Algorithm]
) -> list[Capability]:
    result = []
    message = b"provider self-test"
    for algorithm in algorithms:
        cap = capability_for(algorithm)
        context = b"\x00\xff" if cap["supports_context"] else b""
        try:
            key, public = provider.generate_test_key(cap)
            signature = provider.sign(key, message, cap, context=context)
            if not provider.verify(public, message, signature, cap, context=context):
                raise ProviderError("Self-test signature rejected")
            if provider.verify(public, message + b"!", signature, cap, context=context):
                raise ProviderError("Modified message accepted")
            if context and provider.verify(
                public, message, signature, cap, context=b""
            ):
                raise ProviderError("Incorrect context accepted")
        except UnsupportedOperation:
            continue
        result.append(cap)
    return result


class CryptographyProvider(_Adapter):
    """Use the installed cryptography library with explicit signature profiles."""

    def capabilities(self) -> list[Capability]:
        """Self-test each supported profile."""
        return _probe(self, list(get_args(Algorithm)))

    def metadata(self) -> ProviderEvidence:
        """Identify the wheel and its linked OpenSSL library."""
        return ProviderEvidence(
            provider_id="cryptography",
            version=cryptography.__version__,
            backend="OpenSSL",
            backend_version=backend.openssl_version_text(),
            capabilities=self.capabilities(),
        )

    def generate_test_key(
        self, capability: Capability
    ) -> tuple[TestKeyHandle, _Public]:
        """Generate an in-memory disposable key pair."""
        algorithm = _check(capability)
        key: _Private
        try:
            if algorithm == "Ed25519":
                key = ed25519.Ed25519PrivateKey.generate()
            elif algorithm == "ECDSA-P256":
                key = ec.generate_private_key(ec.SECP256R1())
            else:
                key = _ML_PRIVATE[algorithm].generate()
            return self._remember(algorithm, key), key.public_key()
        except UnsupportedAlgorithm:
            raise UnsupportedOperation("Key generation unavailable") from None
        except InternalError:
            raise ProviderError("Key generation failed") from None

    def sign(
        self,
        key: TestKeyHandle,
        message: bytes,
        capability: Capability,
        *,
        context: bytes,
    ) -> bytes:
        """Sign raw message bytes under the explicit profile."""
        private = self._signing_key(key, message, capability, context)
        try:
            if isinstance(private, bytes):
                raise ValueError("Invalid signing handle")
            if isinstance(private, ec.EllipticCurvePrivateKey):
                return private.sign(message, _EC)
            if isinstance(private, ed25519.Ed25519PrivateKey):
                return private.sign(message)
            return private.sign(message, context=context)
        except UnsupportedAlgorithm:
            raise UnsupportedOperation("Signing unavailable") from None
        except InternalError:
            raise ProviderError("Signing failed") from None

    def verify(
        self,
        key: _Public,
        message: bytes,
        signature: bytes,
        capability: Capability,
        *,
        context: bytes,
    ) -> bool:
        """Verify and distinguish invalid signatures from backend failures."""
        algorithm = _check(capability, message, context)
        if not _matches(key, algorithm):
            raise ValueError("Verification key mismatch")
        if not _valid_shape(signature, algorithm):
            return False
        try:
            if isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(signature, message, _EC)
            elif isinstance(key, ed25519.Ed25519PublicKey):
                key.verify(signature, message)
            else:
                key.verify(signature, message, context=context)
        except InvalidSignature:
            return False
        except UnsupportedAlgorithm:
            raise UnsupportedOperation("Verification unavailable") from None
        except InternalError:
            raise ProviderError("Verification failed") from None
        return True


_TIMEOUT = 30
_MAX_OUTPUT = 32768
_DEADLINE: ContextVar[float | None] = ContextVar("deadline", default=None)


@contextmanager
def execution_budget(seconds: float) -> Iterator[None]:
    """Share one command deadline across sequential provider calls."""
    token = _DEADLINE.set(monotonic() + seconds)
    try:
        yield
    finally:
        _DEADLINE.reset(token)


def remaining_time() -> float:
    """Cap each subprocess at the remaining budget and the per-call limit."""
    deadline = _DEADLINE.get()
    remaining = _TIMEOUT if deadline is None else min(_TIMEOUT, deadline - monotonic())
    if remaining <= 0:
        raise ProviderError("Execution deadline reached")
    return remaining


def _run(executable: Path, *args: str, verify: bool = False) -> bytes:
    """Capture only bounded stdout from a trusted CLI with no inherited config."""
    timeout = remaining_time()
    env = {"OPENSSL_CONF": os.devnull, "LC_ALL": "C"}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
        env["SystemDrive"] = os.environ["SystemDrive"]
    try:
        # Fixed commands and argument lists only. The caller supplies a trusted binary.
        with subprocess.Popen(  # noqa: S603
            [str(executable), *args],
            cwd=executable.parent,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
        ) as process:
            timer = Timer(timeout, process.kill)
            timer.start()
            try:
                if process.stdout is None:
                    raise ProviderError("Missing provider output stream")
                output = process.stdout.read(_MAX_OUTPUT + 1)
                if len(output) > _MAX_OUTPUT:
                    process.kill()
                    raise ProviderError("Provider output limit exceeded")
                code = process.wait()
            finally:
                timer.cancel()
    except OSError:
        raise ProviderError("OpenSSL execution failed") from None
    if verify:
        if code == 1 and output.strip() == b"Signature Verification Failure":
            return b""
        if output.strip() != b"Signature Verified Successfully":
            raise ProviderError("Unexpected verification result")
    if code or not output:
        raise ProviderError("OpenSSL command failed")
    return output


@contextmanager
def _workspace() -> Iterator[Path]:
    try:
        with tempfile.TemporaryDirectory() as directory:
            yield Path(directory)
    except OSError:
        raise ProviderError("Provider temporary storage failed") from None


def _write(directory: Path, name: str, data: bytes) -> str:
    path = directory / name
    with os.fdopen(
        os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        ),
        "wb",
    ) as stream:
        stream.write(data)
    return str(path)


def openssl_runtime(executable: Path) -> tuple[Path, str, str]:
    """Validate the selected CLI and read versions without probing other operations."""
    if not executable.is_absolute() or not executable.is_file():
        raise ValueError("Expected an absolute OpenSSL executable path")
    cli = executable.resolve()
    if os.name == "nt" and cli.suffix.lower() != ".exe":
        raise ValueError("Expected a native Windows executable")
    version = _run(cli, "version")
    match = re.match(rb"OpenSSL (\d+)\.(\d+)\.(\d+)\b", version)
    if not match or tuple(map(int, match.groups())) < (3, 5, 0):
        raise UnsupportedOperation("OpenSSL 3.5 or later required")
    cli_version = match[0].decode("ascii")
    library = re.search(rb"Library: (OpenSSL [\d.]+)", version)
    library_version = library[1].decode("ascii") if library else cli_version
    return cli, cli_version, library_version


class OpenSSLProvider(_Adapter):
    """Run an explicitly selected OpenSSL 3.5+ CLI with its default provider."""

    def __init__(self, executable: Path) -> None:
        """Require a trusted absolute native executable path."""
        super().__init__()
        self._cli, self._version, self._library = openssl_runtime(executable)
        listing = _run(
            self._cli, "list", "-signature-algorithms", "-provider", "default"
        )
        names = re.findall(r"[\w-]+", listing.decode("ascii").upper())
        self._available: list[Algorithm] = [
            alg
            for alg in get_args(Algorithm)
            if ("ECDSA" if alg == "ECDSA-P256" else alg.upper()) in names
        ]

    def capabilities(self) -> list[Capability]:
        """Self-test advertised profiles with the configured executable."""
        return _probe(self, self._available)

    def metadata(self) -> ProviderEvidence:
        """Record CLI and linked library versions separately."""
        return ProviderEvidence(
            provider_id="openssl",
            version=self._version,
            backend="OpenSSL",
            backend_version=self._library,
            capabilities=self.capabilities(),
        )

    def generate_test_key(
        self, capability: Capability
    ) -> tuple[TestKeyHandle, _Public]:
        """Generate a disposable key and extract its public SPKI with OpenSSL."""
        algorithm = _check(capability)
        if algorithm not in self._available:
            raise UnsupportedOperation("Algorithm unavailable")
        args = (
            ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"]
            if algorithm == "ECDSA-P256"
            else [algorithm]
        )
        private = _run(self._cli, "genpkey", "-algorithm", *args)
        with _workspace() as directory:
            key = _write(directory, "key", private)
            der = _run(self._cli, "pkey", "-in", key, "-pubout", "-outform", "DER")
        try:
            public = self.import_public_key(der, capability, "der")
        except ValueError:
            raise ProviderError("Unexpected generated public key") from None
        return self._remember(algorithm, private), public

    def _operation(
        self,
        key: bytes,
        message: bytes,
        algorithm: Algorithm,
        context: bytes,
        signature: bytes | None = None,
    ) -> bytes:
        if algorithm not in self._available:
            raise UnsupportedOperation("Algorithm unavailable")
        # OpenSSL 3.x pkeyutl allocates a one-shot buffer of exactly file size.
        if (
            not message
            and algorithm != "ECDSA-P256"
            and self._version.startswith("OpenSSL 3.")
        ):
            raise UnsupportedOperation("Empty one-shot input requires OpenSSL CLI 4+")
        with _workspace() as root:
            args = [
                "-rawin",
                "-in",
                _write(root, "message", message),
                "-inkey",
                _write(root, "key", key),
            ]
            if signature is None:
                args += ["-sign"]
            else:
                args += [
                    "-verify",
                    "-pubin",
                    "-keyform",
                    "DER",
                    "-sigfile",
                    _write(root, "signature", signature),
                ]
            if algorithm == "ECDSA-P256":
                args += ["-digest", "sha256"]
            if context:
                args += ["-pkeyopt", "hexcontext-string:" + context.hex()]
            return _run(self._cli, "pkeyutl", *args, verify=signature is not None)

    def sign(
        self,
        key: TestKeyHandle,
        message: bytes,
        capability: Capability,
        *,
        context: bytes,
    ) -> bytes:
        """Sign a bounded message with the generated CLI key."""
        private = self._signing_key(key, message, capability, context)
        if not isinstance(private, bytes):
            raise ValueError("Invalid signing handle")
        signature = self._operation(private, message, key.algorithm, context)
        if not _valid_shape(signature, key.algorithm):
            raise ProviderError("Unexpected signature encoding")
        return signature

    def verify(
        self,
        key: _Public,
        message: bytes,
        signature: bytes,
        capability: Capability,
        *,
        context: bytes,
    ) -> bool:
        """Verify using the CLI and an explicitly encoded public key."""
        algorithm = _check(capability, message, context)
        if algorithm not in self._available:
            raise UnsupportedOperation("Algorithm unavailable")
        if not _matches(key, algorithm):
            raise ValueError("Verification key mismatch")
        if not _valid_shape(signature, algorithm):
            return False
        return bool(
            self._operation(
                self.export_public_key(key, "der"),
                message,
                algorithm,
                context,
                signature,
            )
        )
