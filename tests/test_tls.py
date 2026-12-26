"""Verify the documented session mapping and offline assessment."""

import hashlib
import json
import socket
from pathlib import Path
from unittest.mock import patch

import pytest

import migration as m
from pqc_migration_tester import RESOURCE_DIR

EXAMPLES = RESOURCE_DIR / "examples"
SESSION = EXAMPLES / "tls-session.json"
POLICY = EXAMPLES / "tls-policy.json"
PIN = "30bd512bb0f4e385606d414cdf1c13a9dd0d7d59d9a51fda3431afbf9be5d456"
ARGS = ["assess", "--service-evidence", str(SESSION), "--policy", str(POLICY)]


def test_connection_mapping() -> None:
    """Project one synthetic ALB HTTPS connection using documented field positions."""
    # One-based positions after removing identifiers, client and cipher data.
    # Field 14 and listener 4 map through a separately authorized scope table.
    fields = {
        4: "443",
        5: "TLSv1.3",
        7: "0.025",
        11: "Success",
        13: "X25519MLKEM768",
        14: "synthetic-balancer",
    }
    scopes = {("synthetic-balancer", "443"): "svc-0000000000000001"}
    assert fields[7] != "-" and fields[11] == "Success"
    assert json.loads(SESSION.read_bytes()) == {
        "schema_version": 1,
        "service_id": scopes[fields[14], fields[4]],
        "source": "session",
        "handshake": fields[11].lower(),
        "protocol": fields[5],
        "negotiated_group": fields[13],
    }


def test_offline(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Run the pinned example with no sockets, local benchmarks or providers."""
    original = SESSION.read_bytes(), POLICY.read_bytes()
    assert hashlib.sha256(original[0]).hexdigest() == PIN
    args = [*ARGS, "--trusted-service-sha256", PIN, "--output"]
    with (
        patch.object(socket, "socket", side_effect=AssertionError),
        patch.object(m, "_exercise", side_effect=AssertionError),
        patch.object(m, "_new_report", side_effect=AssertionError),
    ):
        assert m.main([*args, "-"]) == 0
    out, err = capsys.readouterr()
    report = m.parse_tls_report(out.encode())
    assert report["decision"] == "PASS"
    assert report["evidence_sha256"] == PIN
    assert report["policy_sha256"] == hashlib.sha256(original[1]).hexdigest()
    assert report["negotiated_group"] == "X25519MLKEM768"
    assert "TLSv1.3" in err and "X25519MLKEM768" in err
    assert "one TLS session" in err and "outside scope" in err and "Next" in err
    assert str(SESSION) not in err and "providers" not in report
    with pytest.raises(m.DocumentError):
        m.parse_evidence(out.encode())
    output = tmp_path / "report.json"
    assert m.main([*args, str(output)]) == 0
    assert m.parse_tls_report(output.read_bytes()) == report
    assert m.main([*args, str(output)]) == 4
    assert m.main(["compare", str(output), str(output)]) == 4
    assert original == (SESSION.read_bytes(), POLICY.read_bytes())


@pytest.mark.parametrize(
    ("changes", "code", "reason"),
    [
        ({"negotiated_group": "x25519"}, 1, "x25519"),
        ({"negotiated_group": "secp256r1"}, 1, "secp256r1"),
        ({"negotiated_group": "SecP256r1MLKEM768"}, 1, "SecP256r1MLKEM768"),
        ({"negotiated_group": "UnlistedSecret"}, 2, "unknown"),
        ({"negotiated_group": None}, 2, "missing"),
        ({"protocol": "TLSv1.2", "negotiated_group": None}, 1, "TLSv1.2"),
        ({"protocol": None}, 2, "missing"),
        ({"protocol": "TLSv9.9"}, 2, "unknown"),
        ({"handshake": "failed", "negotiated_group": "x25519"}, 2, "successful"),
        ({"handshake": "incomplete"}, 2, "successful"),
        ({"handshake": None}, 2, "successful"),
        ({"source": "configuration"}, 2, "configuration"),
        (
            {
                "source": "configuration",
                "handshake": None,
                "protocol": None,
                "negotiated_group": None,
            },
            2,
            "configuration",
        ),
        ({"service_id": "svc-1111111111111111", "protocol": "TLSv1.2"}, 2, "scope"),
    ],
)
def test_observation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    changes: dict[str, str | None],
    code: int,
    reason: str,
) -> None:
    """Distinguish known violations from unknown or inapplicable observations."""
    data = {**json.loads(SESSION.read_bytes()), **changes}
    raw = json.dumps({k: v for k, v in data.items() if v is not None}).encode()
    path = tmp_path / "sensitive"
    path.write_bytes(raw)
    args = [
        *ARGS,
        "--trusted-service-sha256",
        hashlib.sha256(raw).hexdigest(),
        "--output",
        "-",
    ]
    args[2] = str(path)
    assert m.main(args) == code
    out, err = capsys.readouterr()
    result = m.parse_tls_report(out.encode())
    assert result["decision"] == ("BLOCKED" if code == 1 else "INCONCLUSIVE")
    assert reason in err and "Next" in err
    assert "UnlistedSecret" not in out + err and "sensitive" not in out + err
    if "handshake" in changes or "source" in changes or "service_id" in changes:
        assert result["negotiated_group"] is None and result["protocol"] is None


def test_trust_and_authentication(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Require independent provenance and keep authentication separate."""
    for pin in ([], ["--trusted-service-sha256", "0" * 64]):
        assert m.main([*ARGS, *pin, "--output", "-"]) == 2
        out, err = capsys.readouterr()
        assert "trusted-service-sha256" in err
        assert m.parse_tls_report(out.encode())["negotiated_group"] is None
        assert "X25519MLKEM768" not in out + err
    policy = json.loads(POLICY.read_bytes())
    policy["require_server_authentication"] = True
    config = tmp_path / "auth"
    config.write_bytes(json.dumps(policy).encode())
    args = [*ARGS[:-1], str(config), "--trusted-service-sha256", PIN, "--output", "-"]
    assert m.main(args) == 2
    out, err = capsys.readouterr()
    assert "server authentication" in err and "outside scope" not in err
    assert m.parse_tls_report(out.encode())["server_authentication"] == "unconfirmed"
    policy["allowed_groups"] = ["SecP256r1MLKEM768"]
    config.write_bytes(json.dumps(policy).encode())
    assert m.main(args) == 1


def test_rejected(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Reject mixed modes, malformed proofs, invalid policies and sensitive fields."""
    for other in (
        [str(SESSION)],
        ["--example", "local-5120"],
        ["--algorithm", "Ed25519"],
        ["--openssl", "no"],
        ["--target", str(SESSION)],
        ["--trusted-target-sha256", PIN],
        ["--public-key", "p", "--signature", "s"],
        ["--legacy-key", "p", "--legacy-signature", "s"],
        ["--trusted-service-sha256", "bad"],
        ["--output", str(SESSION)],
    ):
        assert m.main([*ARGS, *other]) == 4
    assert m.main(ARGS[:3]) == 4
    assert (
        m.main(["assess", "--example", "local-5120", "--trusted-service-sha256", PIN])
        == 4
    )
    bad = tmp_path / "private"
    for index, data in (
        (2, SESSION.read_bytes().replace(b"{", b'{"source":"configuration",')),
        (2, b" " * (m.MAX_DOCUMENT_BYTES + 1)),
        (2, b"[]"),
        (2, POLICY.read_bytes()),
        (2, SESSION.read_bytes().replace(b"success", b"SUCCESS")),
        (2, SESSION.read_bytes().replace(b"svc-0000000000000001", b"private.example")),
        (2, SESSION.read_bytes().replace(b"{", b'{"server_authenticated":true,')),
        (2, SESSION.read_bytes().replace(b"{", b'{"cipher":"secret",')),
        (2, SESSION.read_bytes().replace(b"{", b'{"private":"secret",')),
        (2, SESSION.read_bytes().replace(b"X25519MLKEM768", b"x25519,X25519MLKEM768")),
        (4, SESSION.read_bytes()),
        (4, POLICY.read_bytes().replace(b"false", b"0")),
        (4, POLICY.read_bytes().replace(b"TLSv1.3", b"TLSv1.2")),
        (4, POLICY.read_bytes().replace(b'["X25519MLKEM768"]', b"[]")),
        (4, POLICY.read_bytes().replace(b"X25519MLKEM768", b"secret")),
    ):
        bad.write_bytes(data)
        args = ARGS.copy()
        args[index] = str(bad)
        assert m.main([*args, "--output", "-"]) == 4
    out, err = capsys.readouterr()
    assert not out and "secret" not in err and "private" not in err


def test_publication_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Keep publication failures distinct from policy failures."""
    path = tmp_path / "new.json"
    with patch.object(m, "_publish", side_effect=OSError("sensitive")):
        assert (
            m.main([*ARGS, "--trusted-service-sha256", PIN, "--output", str(path)]) == 3
        )
    out, err = capsys.readouterr()
    assert not out and not path.exists() and "sensitive" not in err
