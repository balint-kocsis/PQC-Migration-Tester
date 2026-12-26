"""Smoke-test the installed wheel and verify public reference data."""

import os
import platform
import ssl
import sys
from pathlib import Path

import pytest
from cryptography import __version__
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
)

from providers import (
    CryptographyProvider,
    OpenSSLProvider,
    UnsupportedOperation,
    capability_for,
)


def test_cryptography_environment() -> None:
    """Print the exact Python, OS, and separately linked OpenSSL versions."""
    print(platform.platform(), platform.machine(), sys.version)
    print("Python ssl:", ssl.OPENSSL_VERSION)
    print("cryptography:", __version__, backend.openssl_version_text())


@pytest.mark.parametrize(
    ("key_type", "public_size", "signature_size"),
    [
        (MLDSA44PrivateKey, 1312, 2420),
        (MLDSA65PrivateKey, 1952, 3309),
        (MLDSA87PrivateKey, 2592, 4627),
    ],
)
def test_mldsa_wheel(
    key_type: type[MLDSA44PrivateKey | MLDSA65PrivateKey | MLDSA87PrivateKey],
    public_size: int,
    signature_size: int,
) -> None:
    """Exercise all pure ML-DSA parameter sets and FIPS 204 raw sizes."""
    message = b"synthetic ml-dsa compatibility fixture"
    key = key_type.generate()
    verifier = key.public_key()
    signature = key.sign(message, context=b"foundation")
    assert len(verifier.public_bytes_raw()) == public_size
    assert len(signature) == signature_size
    verifier.verify(signature, message, context=b"foundation")
    with pytest.raises(InvalidSignature):
        verifier.verify(signature, message, context=b"other")


def test_rfc8032_ed25519_vector() -> None:
    """Verify RFC 8032 section 7.1 TEST 1 and TEST 2 with public data."""
    public = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    adapters: list[CryptographyProvider | OpenSSLProvider] = [CryptographyProvider()]
    if cli := os.environ.get("PQC_TEST_OPENSSL"):
        adapters.append(OpenSSLProvider(Path(cli)))
    cap = capability_for("Ed25519")
    for adapter in adapters:
        key = adapter.import_public_key(public, cap, "raw")
        if isinstance(adapter, OpenSSLProvider) and adapter.metadata()[
            "version"
        ].startswith("OpenSSL 3."):
            with pytest.raises(UnsupportedOperation, match="Empty one-shot"):
                adapter.verify(key, b"", signature, cap, context=b"")
        else:
            assert adapter.verify(key, b"", signature, cap, context=b"")
        assert not adapter.verify(key, b"changed", signature, cap, context=b"")
        second = adapter.import_public_key(
            bytes.fromhex(
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
            ),
            cap,
            "raw",
        )
        second_signature = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        assert adapter.verify(second, b"\x72", second_signature, cap, context=b"")
