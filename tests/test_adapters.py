"""Exercise provider contracts with disposable keys and public test data."""

import os
import sys
import tempfile
from pathlib import Path
from typing import get_args

import pytest
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import providers as p

Adapter = p.CryptographyProvider | p.OpenSSLProvider
CLI = os.environ.get("PQC_TEST_OPENSSL")
SIZES = {
    "Ed25519": 32,
    "ECDSA-P256": 65,
    "ML-DSA-44": 1312,
    "ML-DSA-65": 1952,
    "ML-DSA-87": 2592,
}


@pytest.fixture(scope="module", params=["cryptography"] + (["openssl"] if CLI else []))
def adapter(request: pytest.FixtureRequest) -> Adapter:
    """Use a real explicitly configured CLI in the integration jobs."""
    if request.param == "openssl":
        assert CLI
        return p.OpenSSLProvider(Path(CLI))
    return p.CryptographyProvider()


def test_provenance(adapter: Adapter) -> None:
    """Require live probes for all five profiles in the reference environments."""
    evidence = adapter.metadata()
    assert evidence["backend"] == "OpenSSL"
    assert evidence["version"] and evidence["backend_version"]
    assert evidence["capabilities"] == [
        p.capability_for(a) for a in get_args(p.Algorithm)
    ]


@pytest.mark.parametrize("algorithm", get_args(p.Algorithm))
def test_round_trip(adapter: Adapter, algorithm: p.Algorithm) -> None:
    """Exercise all encodings, changed inputs, profile binding and context limits."""
    cap = p.capability_for(algorithm)
    private, public = adapter.generate_test_key(cap)
    _, other = adapter.generate_test_key(cap)
    message = b"\x00synthetic\r\n\xff"
    context = bytes(range(255)) if cap["supports_context"] else b""
    sig = adapter.sign(private, message, cap, context=context)
    assert "PRIVATE" not in repr(private)
    if algorithm != "ECDSA-P256":
        assert (
            len(sig)
            == {"Ed25519": 64, "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}[
                algorithm
            ]
        )
    for encoding in get_args(p.PublicKeyFormat):
        encoded = adapter.export_public_key(public, encoding)
        if encoding == "raw":
            assert len(encoded) == SIZES[algorithm]
        else:
            assert len(encoded) > SIZES[algorithm]
        restored = adapter.import_public_key(encoded, cap, encoding)
        assert adapter.verify(restored, message, sig, cap, context=context)
        with pytest.raises(ValueError):
            adapter.import_public_key(encoded + b"!", cap, encoding)
    assert not adapter.verify(other, message, sig, cap, context=context)
    assert not adapter.verify(public, message + b"!", sig, cap, context=context)
    assert not adapter.verify(public, message, sig[:-1], cap, context=context)
    assert not adapter.verify(
        public, message, sig[:-1] + bytes([sig[-1] ^ 1]), cap, context=context
    )
    if context:
        assert not adapter.verify(public, message, sig, cap, context=b"")
    with pytest.raises(p.UnsupportedOperation):
        adapter.sign(private, message, cap, context=context + b"x")
    with pytest.raises(p.UnsupportedOperation):
        adapter.sign(private, message, {**cap, "mode": "prehashed"}, context=context)
    with pytest.raises(ValueError):
        adapter.sign(p.TestKeyHandle(algorithm), message, cap, context=context)
    mismatched = p.capability_for("Ed25519" if algorithm != "Ed25519" else "ML-DSA-44")
    with pytest.raises(ValueError):
        adapter.import_public_key(
            adapter.export_public_key(public, "der"), mismatched, "der"
        )


def test_p256_reference(adapter: Adapter) -> None:
    """Verify the RFC 6979 A.2.5 SHA-256 sample using a compressed point."""
    cap = p.capability_for("ECDSA-P256")
    point = bytes.fromhex(
        "0360FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
    )
    signature = encode_dss_signature(
        0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
        0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
    )
    key = adapter.import_public_key(point, cap, "raw")
    assert adapter.verify(key, b"sample", signature, cap, context=b"")
    assert not adapter.verify(key, b"changed", signature, cap, context=b"")


def test_execution_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """Bound time and output and suppress command diagnostics."""
    binary = Path(sys.executable)
    with pytest.raises(p.ProviderError, match="Unexpected verification") as error:
        p._run(
            binary,
            "-c",
            "import sys; sys.stderr.write('sensitive'); sys.exit(1)",
            verify=True,
        )
    assert "sensitive" not in str(error.value)
    assert not isinstance(error.value, p.UnsupportedOperation)
    with pytest.raises(p.ProviderError, match="output limit"):
        p._run(binary, "-c", "print('x'*65536)")
    monkeypatch.setattr(p, "_TIMEOUT", 0.1)
    with pytest.raises(p.ProviderError):
        p._run(binary, "-c", "import time; time.sleep(10); print('late')")


def test_cli_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Check restricted key access and cleanup after an injected command error."""

    def fail(cli: Path, command: str, *args: str) -> bytes:
        if command == "version":
            return b"OpenSSL 3.5.10"
        if command == "list":
            return b"ED25519 @ default"
        if command == "genpkey":
            return b"synthetic-key"
        key = Path(args[1])
        assert key.read_bytes() == b"synthetic-key"
        if os.name != "nt":
            assert key.stat().st_mode & 0o077 == 0
        raise p.ProviderError("Injected failure")

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(p, "_run", fail)
    cli = p.OpenSSLProvider(Path(sys.executable))
    with pytest.raises(p.UnsupportedOperation):
        cli.generate_test_key(p.capability_for("ML-DSA-65"))
    with pytest.raises(p.ProviderError, match="Injected failure"):
        cli.generate_test_key(p.capability_for("Ed25519"))
    assert not list(tmp_path.iterdir())


def test_relative_executable() -> None:
    """Reject implicit PATH lookup."""
    with pytest.raises(ValueError):
        p.OpenSSLProvider(Path("openssl"))
