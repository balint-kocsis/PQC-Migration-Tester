"""Verify operation-specific KEM evidence, failure isolation and confidentiality."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from cryptography.exceptions import UnsupportedAlgorithm

import migration as m
import providers as p
from pqc_migration_tester import kem

PROFILES = ("ML-KEM-768", "ML-KEM-1024")
CLI = os.getenv("PQC_TEST_OPENSSL")


def pair(profile: str) -> list[str]:
    """Select a mandatory pair, without implicitly selecting an executable."""
    return [
        "interoperability",
        "--algorithm",
        profile,
        "--providers",
        "cryptography",
        "openssl",
    ]


def run(capsys: pytest.CaptureFixture[str], code: int, *args: str) -> kem.Report:
    """Check the typed report and separate terminal output."""
    assert m.main([*args, "--output", "-"]) == code
    streams = capsys.readouterr()
    report = m.parse_kem(streams.out.encode())
    with pytest.raises(m.DocumentError):
        m.parse_evidence(streams.out.encode())
    assert report["decision"] == ["PASS", "BLOCKED", "INCONCLUSIVE", "ERROR"][code]
    assert streams.err.startswith(report["decision"])
    assert report["profile"] in streams.err and "TLS" in streams.err
    assert "artifact" not in report and "signature" not in streams.out
    for marker in (
        "PRIVATE KEY",
        "sensitive",
        "seed",
        "secret_sha256",
        str(Path(sys.prefix)),
    ):
        assert marker not in streams.out + streams.err
    return report


@pytest.mark.parametrize("profile", PROFILES)
def test_doctor(
    profile: kem.Profile,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Require the complete pinned public case set and an offline local test."""
    reject = Mock(side_effect=AssertionError)
    monkeypatch.setattr(socket, "socket", reject)
    monkeypatch.setattr(socket, "getaddrinfo", reject)
    monkeypatch.setattr(subprocess, "Popen", reject)
    args = ("doctor", "--algorithm", profile)
    report = run(capsys, 0, *args)
    assert report["providers"]["cryptography"]["backend"] == "OpenSSL"
    assert "path" not in report["providers"]["cryptography"]
    assert (
        report["directions"][0]["recipient"]
        == report["directions"][0]["encapsulator"]
        == "cryptography"
    )
    assert report["vector_outcome"] == "passed"
    start = 136 if profile == "ML-KEM-768" else 156
    assert set(report["key_checks"]) == {str(i) for i in range(start, start + 10)}
    assert sum(report["key_checks"].values()) == 5
    missing = run(capsys, 2, *pair(profile))
    assert [d["outcome"] for d in missing["directions"]] == ["unsupported"] * 2
    assert all(d["agreement"] == "skipped" for d in missing["directions"])
    with patch.object(kem, "_recipient", side_effect=UnsupportedAlgorithm("sensitive")):
        assert run(capsys, 2, *args)["directions"][0]["outcome"] == "unsupported"
    altered = tmp_path / "vectors.json"
    altered.write_bytes(b"[]")
    monkeypatch.setattr(kem, "_VECTOR_FILE", altered)
    assert run(capsys, 3, *args)["vector_outcome"] == "error"
    reject.assert_not_called()


def test_signature_isolation(capsys: pytest.CaptureFixture[str]) -> None:
    """Optional key establishment cannot change plain doctor or signature algorithms."""
    with patch.object(kem, "run", side_effect=AssertionError):
        assert m.main(["doctor", "--output", "-"]) == 0
        assert m.parse_evidence(capsys.readouterr().out.encode())["decision"] == "PASS"
        assert m.main(pair("ML-KEM-512")) == 4
        assert (
            m.main(["assess", "--example", "local-5120", "--algorithm", "ML-KEM-768"])
            == 4
        )


@pytest.mark.parametrize("profile", PROFILES)
def test_negative_controls(
    profile: kem.Profile, capsys: pytest.CaptureFixture[str]
) -> None:
    """Correct-length implicit rejection requires a different full-length result."""
    der, _ = kem._recipient(profile, None)
    marker = b"sensitive".ljust(32, b"!")
    ciphertext = bytes(kem._LENGTHS[profile][1])
    for changed, code in [
        (marker, 1),
        (marker[:-1], 1),
        (p.ProviderError("sensitive"), 3),
        (ValueError("sensitive"), 3),
    ]:
        recover = Mock(side_effect=[marker, ValueError(), ValueError(), changed])
        with (
            patch.object(kem, "_recipient", return_value=(der, recover)),
            patch.object(kem, "_encapsulate", return_value=(marker, ciphertext)),
        ):
            report = run(capsys, code, "doctor", "--algorithm", profile)
        direction = report["directions"][0]
        assert direction["agreement"] == "passed"
        assert direction["malformed_length"] == "passed"
        assert direction["implicit_rejection"] != "passed"
        assert recover.call_count == 4
        assert recover.call_args_list[0].args[0] == ciphertext
        assert [len(call.args[0]) for call in recover.call_args_list[1:3]] == [
            len(ciphertext) - 1,
            len(ciphertext) + 1,
        ]
        altered = recover.call_args_list[-1].args[0]
        assert len(altered) == len(ciphertext) and altered != ciphertext
        output = json.dumps(report)
        assert (
            marker.hex() not in output
            and hashlib.sha256(marker).hexdigest() not in output
        )
    with (
        patch.object(kem, "_recipient", return_value=(der, lambda _: marker)),
        patch.object(kem, "_encapsulate", return_value=(marker, ciphertext)),
    ):
        assert (
            run(capsys, 1, "doctor", "--algorithm", profile)["directions"][0][
                "malformed_length"
            ]
            == "failed"
        )
    with patch.object(kem, "_encapsulate", return_value=(marker, ciphertext[:-1])):
        assert (
            run(capsys, 1, "doctor", "--algorithm", profile)["directions"][0][
                "agreement"
            ]
            == "skipped"
        )


@pytest.mark.parametrize("profile", PROFILES)
def test_cli_failure(
    profile: kem.Profile,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Reject unadvertised algorithms, protect temporary material and clean on errors."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    args = [*pair(profile), "--openssl", str(Path(sys.executable).resolve())]
    with patch.object(p, "_run", side_effect=[b"OpenSSL 3.5.0", b"X25519MLKEM768"]):
        assert run(capsys, 2, *args)["directions"][0]["outcome"] == "unsupported"

    observed = []

    def inject(cli: Path, command: str, *params: str) -> bytes:
        if command == "version":
            return b"OpenSSL 3.5.0"
        if command == "list":
            return profile.encode()
        if command == "genpkey":
            return b"sensitive"
        assert "sensitive" not in str(params)
        if command == "pkey":
            file = Path(params[1])
            assert file.read_bytes() == b"sensitive"
        else:
            file = Path(params[params.index("-secret") + 1])
            assert file.read_bytes() == b""
        if os.name != "nt":
            assert file.stat().st_mode & 0o077 == 0
        observed.append(file.name)
        raise p.ProviderError("sensitive")

    monkeypatch.setattr(p, "_run", inject)
    result = run(capsys, 3, *args)
    assert [d["outcome"] for d in result["directions"]] == ["error", "error"]
    assert observed == ["secret", "recipient"]
    assert not list(tmp_path.iterdir())


if CLI:

    @pytest.mark.parametrize("profile", PROFILES)
    def test_pair_and_compare(
        profile: kem.Profile,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Exercise the real interfaces and revalidate both reports offline."""
        assert CLI
        binary = str(Path(CLI).resolve(strict=True))
        option = ["--openssl", binary]
        monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
        doctor = run(capsys, 0, "doctor", "--algorithm", profile, *option)
        assert len(doctor["directions"]) == 2 and all(
            d["recipient"] == d["encapsulator"] for d in doctor["directions"]
        )
        args = [*pair(profile), *option]
        old = run(capsys, 0, *args)
        new = run(capsys, 0, *args)
        assert not list(tmp_path.iterdir())
        assert set(old["providers"]) == {"cryptography", "openssl"}
        assert all(
            r["backend"] == "OpenSSL" and "path" not in r
            for r in old["providers"].values()
        )
        assert {(d["recipient"], d["encapsulator"]) for d in old["directions"]} == {
            ("cryptography", "openssl"),
            ("openssl", "cryptography"),
        }
        for d in old["directions"]:
            assert (
                d["outcome"]
                == d["agreement"]
                == d["implicit_rejection"]
                == d["malformed_length"]
                == "passed"
            )
            assert d["shared_secret_bytes"] == 32
            assert (d["public_key_bytes"], d["spki_bytes"], d["ciphertext_bytes"]) == (
                (1184, 1206, 1088) if profile == "ML-KEM-768" else (1568, 1590, 1568)
            )
        first, second = tmp_path / "baseline.json", tmp_path / "current.json"
        first.write_text(json.dumps(old), encoding="ascii")
        second.write_text(json.dumps(new), encoding="ascii")
        command = ["compare", str(first), str(second), "--output", "-"]
        monkeypatch.setattr(p, "_run", Mock(side_effect=AssertionError))
        monkeypatch.setattr(kem, "_exchange", Mock(side_effect=AssertionError))
        assert m.main(command) == 2
        capsys.readouterr()
        command += [
            "--trusted-baseline-sha256",
            hashlib.sha256(first.read_bytes()).hexdigest(),
            "--trusted-current-sha256",
        ]
        assert m.main([*command, hashlib.sha256(second.read_bytes()).hexdigest()]) == 0
        streams = capsys.readouterr()
        summary = m.parse_evidence(streams.out.encode())
        assert summary["profile"] == profile and summary["decision"] == "PASS"
        assert "both directions" in streams.err and not summary["measurements"]
        assert "Timing:" not in streams.err and "Target verify" not in streams.err
        for mutation in (
            "missing",
            "duplicate",
            "same",
            "length",
            "vector",
            "pin",
            "provider",
            "skipped",
            "error",
            "failed",
            "profile",
        ):
            changed = deepcopy(new)
            item = changed["directions"][0]
            code = 2
            match mutation:
                case "missing":
                    changed["directions"].pop()
                case "duplicate":
                    changed["directions"][1] = item
                case "same":
                    changed = old
                case "length":
                    item["shared_secret_bytes"] = 31
                case "vector":
                    changed["key_checks"].popitem()
                case "pin":
                    changed["vector_sha256"] = "0" * 64
                case "provider":
                    del changed["providers"]["openssl"]
                case "skipped":
                    item["implicit_rejection"] = "skipped"
                case "error":
                    item["outcome"] = "error"
                    code = 3
                case "failed":
                    item["agreement"] = "failed"
                    code = 1
                case "profile":
                    changed["profile"] = (
                        "ML-KEM-768" if profile == "ML-KEM-1024" else "ML-KEM-1024"
                    )
            second.write_text(json.dumps(changed), encoding="ascii")
            assert (
                m.main([*command, hashlib.sha256(second.read_bytes()).hexdigest()])
                == code
            ), mutation
            assert (
                m.parse_evidence(capsys.readouterr().out.encode())["decision"] != "PASS"
            )
        with pytest.raises(m.DocumentError):
            m.parse_kem(json.dumps({**old, "secret": "forbidden"}).encode())
