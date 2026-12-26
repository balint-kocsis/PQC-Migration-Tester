"""Check selected-file inventory, privacy, role separation and coverage."""

import hashlib
import json
import os
import socket
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    mldsa,
    mlkem,
    padding,
    rsa,
)
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID

import migration as m
from pqc_migration_tester import inventory as inv

SPKI = ser.PublicFormat.SubjectPublicKeyInfo
PRIVATE = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nsynthetic-private-marker\n-----END ENCRYPTED PRIVATE KEY-----\n"


def digest(data: bytes) -> str:
    """Identify exact DER fixture bytes."""
    return hashlib.sha256(data).hexdigest()


def certificate(
    key: ec.EllipticCurvePublicKey | mldsa.MLDSA44PublicKey | mlkem.MLKEM768PublicKey,
    serial: int,
    *,
    signing: bool = True,
    pss: bool = False,
) -> x509.Certificate:
    """Build deliberately identifying certificates using only disposable keys."""
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "secret-subject")])
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "secret-issuer")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer)
        .public_key(key)
        .serial_number(serial)
        .not_valid_before(datetime(2025, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2027, 1, 1, tzinfo=UTC))
        .add_extension(x509.BasicConstraints(False, None), critical=True)
        .add_extension(
            x509.KeyUsage(
                signing, False, not signing, False, False, False, False, False, False
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("private.invalid")]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.CA_ISSUERS,
                        x509.UniformResourceIdentifier("https://no-fetch.invalid/ca"),
                    )
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier("1.2.3.4.5"), b"private-extension"
            ),
            critical=False,
        )
    )
    if pss:
        return builder.sign(
            rsa.generate_private_key(65537, 2048),
            hashes.SHA256(),
            rsa_padding=padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=32),
        )
    return builder.sign(ed25519.Ed25519PrivateKey.generate(), None)


def discover(
    capsys: pytest.CaptureFixture[str],
    *inputs: Path | str,
    code: int = 0,
    show: bool = False,
) -> inv.Inventory:
    """Require schema-valid JSON and sanitized separate diagnostics."""
    args = ["discover", *map(str, inputs), "--output", "-"]
    if show:
        args.append("--show-paths")
    assert m.main(args) == code
    streams = capsys.readouterr()
    doc = m.parse_inventory(streams.out.encode())
    assert doc["decision"] == ("PASS" if code == 0 else "INCONCLUSIVE")
    assert streams.err.startswith(doc["decision"])
    for marker in (
        "secret-subject",
        "secret-issuer",
        "private.invalid",
        "no-fetch.invalid",
        "private-extension",
        "synthetic-private-marker",
        "BEGIN ",
        "\x1b",
    ):
        assert marker not in streams.out + streams.err
    if not show:
        assert all("path" not in file for file in doc["files"])
        assert "hidden-name" not in streams.out + streams.err
    return doc


def test_mixed_collection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deduplicate certificates and keys independently without importing secrets or following URLs."""
    folder = tmp_path / "hidden-name"
    folder.mkdir()
    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    first = certificate(key, 1)
    second = certificate(key, 2, pss=True)
    der = first.public_bytes(ser.Encoding.DER)
    spki = key.public_bytes(ser.Encoding.DER, SPKI)
    (folder / "a.der").write_bytes(der)
    (folder / "b.pem").write_bytes(
        first.public_bytes(ser.Encoding.PEM)
        + PRIVATE
        + second.public_bytes(ser.Encoding.PEM)
        + key.public_bytes(ser.Encoding.PEM, SPKI)
    )
    (folder / "c").write_bytes(spki)
    unknown = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(ser.Encoding.DER, SPKI)
        .replace(b"\x06\x03\x2b\x65\x70", b"\x06\x03\x2b\x65\x63", 1)
    )
    (folder / "d").write_bytes(unknown)
    nested = folder / "nested"
    nested.mkdir()
    (nested / "ignored").write_bytes(b"bad")
    before = {f: f.read_bytes() for f in folder.iterdir() if f.is_file()}
    reject = Mock(side_effect=AssertionError)
    for module, attr in [
        (socket, "socket"),
        (socket, "getaddrinfo"),
        (subprocess, "Popen"),
        (ser, "load_pem_private_key"),
        (ser, "load_der_private_key"),
    ]:
        monkeypatch.setattr(module, attr, reject)
    with patch.object(m, "_read", wraps=m._read) as read:
        result = discover(capsys, folder)
    assert [call.args[0] for call in read.call_args_list] == sorted(before)
    assert result == discover(capsys, *reversed(sorted(before)))
    assert result["coverage"] == dict(
        files=4,
        empty_directories=0,
        complete_files=4,
        incomplete_files=0,
        unique_certificates=2,
        unique_public_keys=2,
        occurrences=6,
        skipped_private=1,
    )
    assert [record["ref"] for record in result["files"]] == [
        "F001",
        "F002",
        "F003",
        "F004",
    ]
    assert [o["block"] for o in result["files"][1]["occurrences"]] == [1, 3, 4]
    certs = result["certificates"]
    assert {cert["spki_sha256"] for cert in certs.values()} == {digest(spki)}
    assert certs[digest(der)]["key_usage"] == ["digital_signature"]
    assert certs[digest(der)]["extended_key_usage"] == ["1.3.6.1.5.5.7.3.3"]
    assert certs[digest(der)]["unknown_extensions"] == ["1.2.3.4.5"]
    assert certs[digest(der)]["issuer_signature"]["oid"] == "1.3.101.112"
    pss = certs[digest(second.public_bytes(ser.Encoding.DER))]["issuer_signature"]
    assert pss["salt_bytes"] == 32 and pss["hash_oid"] == "2.16.840.1.101.3.4.2.1"
    assert pss["mgf_hash_oid"] == "2.16.840.1.101.3.4.2.2"
    assert result["public_keys"][digest(spki)]["curve_oid"] == "1.2.840.10045.3.1.7"
    assert result["public_keys"][digest(unknown)]["oid"] == "1.3.101.99"
    assert {f["role"] for f in result["findings"]} == {
        "issuer-signature",
        "subject-key",
        "standalone-key",
    }
    assert any(f["review"] == "identify-algorithm" for f in result["findings"])
    with (
        patch("builtins.open", reject),
        patch("io.open", reject),
        patch.object(m, "_read", reject),
        patch.object(asn1, "decode_der", reject),
        patch.object(ser, "load_der_public_key", reject),
        patch.object(x509, "load_der_x509_certificate", reject),
        patch.object(m, "CryptographyProvider", reject),
        patch.object(m, "OpenSSLProvider", reject),
    ):
        summary = inv.terminal(result)
    assert "subject-key  EC-PUBLIC-KEY secp256r1 256 bits  x2" in summary
    assert "issuer-signature  ED25519  x1" in summary
    assert "issuer-signature  RSASSA-PSS  x1" in summary
    assert "standalone-key  EC-PUBLIC-KEY secp256r1 256 bits  x1" in summary
    assert "standalone-key  unknown OID 1.3.101.99  x1" in summary
    assert "F002#2" not in summary
    assert "F002#3  issuer-signature  RSASSA-PSS  classical-signature" in summary
    for ref in ("F001#1", "F002#1", "F002#3", "F002#4", "F003#1", "F004#1"):
        assert ref in summary
    assert summary.count("Confirm the signing purpose") == 1
    assert "identify-algorithm  Resolve the OID" in summary
    shown = discover(capsys, folder, show=True)
    for path, record in zip(sorted(before), shown["files"], strict=True):
        assert record.pop("path") == str(path)
        assert before[path] == path.read_bytes()
    assert shown == result
    reject.assert_not_called()
    invalid_version = der.replace(
        bytes.fromhex("a003020102"), bytes.fromhex("a003020103"), 1
    )
    (folder / "e").write_bytes(invalid_version)
    partial = discover(capsys, folder, folder / "missing", code=2)
    assert partial["coverage"] == {
        **result["coverage"],
        "files": 6,
        "incomplete_files": 2,
    }
    assert [f["status"] for f in partial["files"][-2:]] == ["malformed", "unreadable"]
    assert partial["findings"] == result["findings"]
    assert "F006  unreadable  Check the file" in inv.terminal(partial)
    assert discover(capsys, *sorted(before)) == result
    assert partial["decision"] == "INCONCLUSIVE"
    reject.assert_not_called()


def test_pq_roles(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Check RFC 9881 and 9935 key usage independently of issuer signatures."""
    dsa = mldsa.MLDSA44PrivateKey.generate().public_key()
    kem = mlkem.MLKEM768PrivateKey.generate().public_key()
    keys: list[mldsa.MLDSA44PublicKey | mlkem.MLKEM768PublicKey] = [dsa, kem]
    for serial, key in enumerate(keys, 1):
        for signing in (True, False):
            cert = certificate(key, serial, signing=signing)
            path = tmp_path / "certificate"
            path.write_bytes(cert.public_bytes(ser.Encoding.DER))
            report = discover(capsys, path)
            info = next(iter(report["public_keys"].values()))
            assert info["name"] == ("ML-DSA-44" if key is dsa else "ML-KEM-768")
            assert info["parameters"] == "absent"
            assert any(
                f["role"] == "issuer-signature" and f["review"] == "classical-signature"
                for f in report["findings"]
            )
            assert any(
                f["review"] == "incompatible-key-usage" for f in report["findings"]
            ) == (signing != (key is dsa))
            assert ("Check KeyUsage" in inv.terminal(report)) == (
                signing != (key is dsa)
            )


def test_unknown_issuer_and_parameters(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Keep unknown signature OIDs and flag prohibited ML-DSA parameters."""
    key = mldsa.MLDSA44PrivateKey.generate().public_key()
    der = certificate(key, 1).public_bytes(ser.Encoding.DER)
    unusual = der.replace(bytes.fromhex("06032b6570"), bytes.fromhex("06032b6563"), 2)
    (tmp_path / "unknown.der").write_bytes(unusual)

    @asn1.sequence
    class Identifier:
        oid: x509.ObjectIdentifier
        params: asn1.Null

    spki = asn1.decode_der(inv._SPKI, key.public_bytes(ser.Encoding.DER, SPKI))
    identifier = Identifier(
        oid=x509.ObjectIdentifier("2.16.840.1.101.3.4.3.17"), params=asn1.Null()
    )
    encoded = asn1.decode_der(asn1.TLV, asn1.encode_der(identifier))
    unexpected = asn1.encode_der(inv._SPKI(algorithm=encoded, key=spki.key))
    (tmp_path / "unexpected.der").write_bytes(unexpected)
    report = discover(capsys, tmp_path)
    assert (
        report["certificates"][digest(unusual)]["issuer_signature"]["oid"]
        == "1.3.101.99"
    )
    assert report["public_keys"][digest(unexpected)]["parameters"] == "null"
    assert "issuer-signature  unknown OID 1.3.101.99" in inv.terminal(report)
    assert "unexpected-parameters  Check" in inv.terminal(report)
    assert {(f["role"], f["review"]) for f in report["findings"]} == {
        ("issuer-signature", "identify-algorithm"),
        ("standalone-key", "unexpected-parameters"),
    }


def test_incomplete(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unusable selections and partial bundles cannot produce a complete inventory."""
    assert "Select" in inv.terminal(discover(capsys, code=2))
    discover(capsys, tmp_path, code=2)
    key = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(ser.Encoding.PEM, SPKI)
    )
    path = tmp_path / "hidden-name"
    for broken in (
        b"",
        b"malformed",
        PRIVATE,
        b"-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----\n",
        key + b"junk",
        key + b"-----BEGIN PUBLIC KEY-----\n",
    ):
        path.write_bytes(broken)
        result = discover(capsys, path, code=2)
        assert result["coverage"]["incomplete_files"] == 1
        assert result["coverage"]["occurrences"] == int(broken.startswith(key))
    path.write_bytes(key)
    empty = tmp_path / "empty"
    empty.mkdir()
    assert discover(capsys, path, empty, code=2)["coverage"]["empty_directories"] == 1
    monkeypatch.setattr(m, "_read", Mock(side_effect=m.DocumentError("sensitive")))
    assert discover(capsys, path, code=2)["files"][0]["status"] == "unreadable"


def test_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject remote locations before filesystem access, and never open links or pipes."""
    monkeypatch.setattr(m, "_read", Mock(side_effect=AssertionError))
    with patch.object(m, "_check_path", side_effect=AssertionError):
        discover(
            capsys,
            "//hidden-name/share",
            r"\\hidden-name\share",
            "https://hidden-name/path",
            code=2,
        )
        if sys.platform == "win32":
            with patch("ctypes.windll.kernel32.GetDriveTypeW", return_value=4):
                discover(capsys, tmp_path / "mapped", code=2)
        else:
            monkeypatch.setattr(m, "_remote_mounts", lambda: {tmp_path})
            discover(capsys, tmp_path / "mounted", code=2)
            monkeypatch.setattr(m, "_remote_mounts", lambda: set())
    path = tmp_path / "file"
    path.write_bytes(b"data")
    os.link(path, tmp_path / "hard")
    if sys.platform != "win32":
        (tmp_path / "symbolic").symlink_to(path)
        os.mkfifo(tmp_path / "pipe")
        discover(capsys, tmp_path, code=2)
    assert discover(capsys, path, code=2)["files"][0]["status"] == "rejected"
    shown = discover(capsys, tmp_path / "hidden-name\x1b", code=2, show=True)
    assert shown["files"][0]["path"].endswith("hidden-name?")


def test_limits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Enforce bounded selection, encoded input, total bytes and block counts."""
    key = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(ser.Encoding.PEM, SPKI)
    )
    one, two = tmp_path / "one", tmp_path / "two"
    for path in (one, two):
        path.write_bytes(key)
    with monkeypatch.context() as mod:
        mod.setattr(inv, "MAX_FILES", 1)
        assert discover(capsys, tmp_path, code=2)["limits_reached"] == ["files"]
        assert discover(capsys, one, two, code=2)["limits_reached"] == ["files"]
    with monkeypatch.context() as mod:
        mod.setattr(inv, "MAX_TOTAL_BYTES", len(key))
        assert discover(capsys, tmp_path, code=2)["limits_reached"] == ["bytes"]
    with monkeypatch.context() as mod:
        mod.setattr(inv, "MAX_FILE_BYTES", len(key) - 1)
        assert discover(capsys, one, code=2)["limits_reached"] == ["bytes"]
    with monkeypatch.context() as mod:
        mod.setattr(inv, "_MAX_DER", 16)
        assert discover(capsys, one, code=2)["limits_reached"] == ["bytes"]
    with monkeypatch.context() as mod:
        mod.setattr(m, "_remote_mounts", lambda: set())
        mod.setattr(m, "MAX_DOCUMENT_BYTES", 512)
        assert discover(capsys, one, code=2)["limits_reached"] == ["output"]
    monkeypatch.setattr(inv, "MAX_BLOCKS", 1)
    one.write_bytes(key * 2)
    assert discover(capsys, one, code=2)["limits_reached"] == ["blocks"]


def test_inventory_contract(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Keep inventory separate from assessment evidence and publish only to new files."""
    path, out = tmp_path / "public.der", tmp_path / "inventory.json"
    data = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(ser.Encoding.DER, SPKI)
    )
    path.write_bytes(data)
    assert m.main(["discover", str(path), "--output", str(out)]) == 0
    assert b"F001" in capsys.readouterr().out.encode()
    doc = m.parse_inventory(out.read_bytes())
    with pytest.raises(m.DocumentError):
        m.parse_evidence(out.read_bytes())
    with pytest.raises(m.DocumentError):
        m.parse_inventory(json.dumps({**doc, "private_key": "never"}).encode())
    assert m.main(["discover", str(path), "--output", str(path)]) == 4
    missing = str(tmp_path / "missing")
    assert m.main(["discover", missing, "--output", missing]) == 4
    assert not Path(missing).exists()
    assert path.read_bytes() == data


def test_summary_limit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Keep every JSON occurrence even when the terminal omits repeated rows."""
    key = rsa.generate_private_key(65537, 2048).public_key()
    path = tmp_path / "hidden-name.pem"
    path.write_bytes(key.public_bytes(ser.Encoding.PEM, SPKI) * inv.MAX_BLOCKS)
    report = discover(capsys, path)
    assert len(report["files"][0]["occurrences"]) == inv.MAX_BLOCKS
    summary = inv.terminal(report)
    assert "standalone-key  RSA 2048 bits  x1" in summary
    assert "80 rows omitted" in summary
    assert summary.count("F001#") == 48
    assert "F001#48 " in summary and "F001#49 " not in summary
    assert len(summary.splitlines()) < 64

    path.write_bytes(key.public_bytes(ser.Encoding.PEM, SPKI))
    partial = discover(capsys, *([path] * 25), tmp_path / "missing", code=2)
    summary = inv.terminal(partial)
    assert "F026  unreadable" in summary and "2 rows omitted" in summary
    assert len(partial["files"]) == 26


def test_unsupported_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Keep recognized but unsupported public parameters separate from API errors."""
    path = tmp_path / "hidden-name.der"
    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    path.write_bytes(key.public_bytes(ser.Encoding.DER, SPKI))
    with patch.object(
        ser, "load_der_public_key", side_effect=UnsupportedAlgorithm("test")
    ):
        report = discover(capsys, path)
    summary = inv.terminal(report)
    assert "curve OID 1.2.840.10045.3.1.7" in summary
    assert "identify-parameters  Confirm" in summary
    assert "256 bits" not in summary


def test_inventory_api(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Model the older decoder accepting classes but rejecting list[TLV]."""
    path = tmp_path / "hidden-name.der"
    path.write_bytes(
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(ser.Encoding.DER, SPKI)
    )
    decode = asn1.decode_der

    def older_decoder(cls: type[object], data: bytes) -> object:
        if cls == list[asn1.TLV]:
            raise TypeError("argument 'class': 'GenericAlias' object (sensitive)")
        return decode(cls, data)

    with monkeypatch.context() as mod:
        mod.setattr(asn1, "decode_der", older_decoder)
        assert m.main(["discover", str(path), "--output", "-"]) == 3
        out, err = capsys.readouterr()
        assert not out and "cryptography==51.0.1" in err and "Reinstall" in err
        assert "hidden-name" not in err and "sensitive" not in err
        assert m.main(["doctor"]) == 0
        assert "inventory" not in capsys.readouterr().out.lower()
    with patch.object(inv, "_key", side_effect=TypeError("unrelated")):
        with pytest.raises(TypeError, match="unrelated"):
            m.main(["discover", str(path)])
    path.write_bytes(b"malformed")
    assert discover(capsys, path, code=2)["files"][0]["status"] == "malformed"
