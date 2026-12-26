"""Verify exact signed files under independently selected migration policies."""

import hashlib
import json
import os
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

import migration as m
import providers as p
from pqc_migration_tester import RESOURCE_DIR

EXAMPLE = RESOURCE_DIR / "examples/wycheproof-65.json"
CLI = os.getenv("PQC_TEST_OPENSSL")
PAYLOAD = b"synthetic detached file\x00\r\n"


def digest(data: bytes) -> str:
    """Pin exact fixture bytes."""
    return hashlib.sha256(data).hexdigest()


def signed_files(
    root: Path, algorithm: p.Algorithm = "ML-DSA-65", context: bytes = b""
) -> list[str]:
    """Create disposable signatures and an independently configured test policy."""
    api = p.CryptographyProvider()
    cap = p.capability_for(algorithm)
    private, public = api.generate_test_key(cap)
    der = api.export_public_key(public, "der")
    policy = json.loads(EXAMPLE.read_bytes())
    policy["target_algorithm"] = algorithm
    policy["constraints"].update(max_signature_bytes=4627, max_public_key_bytes=2592)
    policy["detached"].update(public_key_sha256=digest(der), context_hex=context.hex())
    payload, config, key, signature = [
        root / name for name in ("file", "policy", "key", "sig")
    ]
    config.write_bytes(json.dumps(policy).encode())
    key.write_bytes(der)
    payload.write_bytes(PAYLOAD)
    signature.write_bytes(api.sign(private, PAYLOAD, cap, context=context))
    return [
        "assess",
        str(payload),
        "--policy",
        str(config),
        "--public-key",
        str(key),
        "--signature",
        str(signature),
    ]


def run(
    args: list[str], code: int, capsys: pytest.CaptureFixture[str]
) -> m.EvidenceReport:
    """Check both output channels and the actual v2 evidence reader."""
    assert m.main([*args, "--output", "-"]) == code
    captured = capsys.readouterr()
    doc = m.parse_evidence(captured.out.encode())
    assert doc["schema_version"] == 2 and doc["tool_version"]
    assert doc["decision"] == ("PASS", "BLOCKED", "INCONCLUSIVE", "ERROR")[code]
    assert captured.err.startswith(doc["decision"])
    if doc["command"] == "assess":
        assert (
            doc["assessment_mode"]
            and doc["assessment_mode"] in captured.err.splitlines()[0]
        )
    assert "synthetic detached file" not in captured.err + captured.out
    return doc


@pytest.mark.parametrize(
    "algorithm,context",
    [
        ("ML-DSA-44", b""),
        ("ML-DSA-65", b"\x00\xff"),
        ("ML-DSA-87", bytes(range(255))),
    ],
)
def test_exact_inputs(
    tmp_path: Path,
    algorithm: p.Algorithm,
    context: bytes,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Use one bounded read per input, never sign the submitted bytes."""
    args = signed_files(tmp_path, algorithm, context)
    before = {path: path.read_bytes() for path in tmp_path.iterdir()}
    sign = p.CryptographyProvider.sign
    with (
        patch.object(m, "_read", wraps=m._read) as read,
        patch.object(
            p.CryptographyProvider, "sign", autospec=True, side_effect=sign
        ) as signed,
    ):
        doc = run(args, 0, capsys)
    assert sorted(call.args[0] for call in read.call_args_list) == sorted(before)
    assert all(call.args[2] != PAYLOAD for call in signed.call_args_list)
    assert before == {path: path.read_bytes() for path in tmp_path.iterdir()}
    assert doc["assessment_mode"] == "detached" and doc["algorithm"] == algorithm
    assert doc["artifact"] == {"sha256": digest(PAYLOAD), "size_bytes": len(PAYLOAD)}
    assert doc["policy_sha256"] == digest(before[Path(args[3])])
    key_hash = digest(before[Path(args[5])])
    assert doc["detached"] == {
        "mode": "pure",
        "context_hex": context.hex(),
        "public_key_sha256": key_hash,
        "authorized_key_sha256": key_hash,
        "signature_sha256": digest(before[Path(args[7])]),
        "outcomes": {"cryptography": "valid"},
    }


@pytest.mark.parametrize(
    "change",
    [
        "payload",
        "signature",
        "truncated",
        "context",
        "wrong-key",
        "unauthorized",
        "noncanonical",
        "parameter-set",
    ],
)
def test_invalid_signature(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    change: str,
) -> None:
    """Storage success never compensates for invalid or unauthorized input."""
    args = signed_files(tmp_path)
    payload, config, key, signature = map(Path, args[1::2])
    policy = json.loads(config.read_bytes())
    if change == "payload":
        payload.write_bytes(PAYLOAD.replace(b"\r\n", b"\n"))
    elif change == "context":
        policy["detached"]["context_hex"] = "00"
    elif change in ("signature", "truncated"):
        raw = signature.read_bytes()
        signature.write_bytes(
            raw[:-1] + (bytes([raw[-1] ^ 1]) if change == "signature" else b"")
        )
    else:
        if change == "noncanonical":
            key.write_bytes(key.read_bytes() + b"\x00")
        else:
            api = p.CryptographyProvider()
            _, public = api.generate_test_key(
                p.capability_for(
                    "ML-DSA-44" if change == "parameter-set" else "ML-DSA-65"
                )
            )
            key.write_bytes(api.export_public_key(public, "der"))
        if change != "unauthorized":
            policy["detached"]["public_key_sha256"] = digest(key.read_bytes())
    config.write_bytes(json.dumps(policy).encode())
    doc = run(args, 1, capsys)
    findings = {f["finding_id"]: f["status"] for f in doc["findings"]}
    assert findings["detached-signature"] == "BLOCKED"
    assert findings["raw-signature"] == "PASS"
    assert doc["detached"]["outcomes"] == (
        {} if change == "unauthorized" else {"cryptography": "invalid"}
    )


def test_release_guidance(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Distinguish exact verification, missing inputs, mismatch and device evidence."""
    args = signed_files(tmp_path)
    assert m.main(args[:4]) == 2
    lines = capsys.readouterr().out.splitlines()
    assert "FR-05 detached-signature" in lines[1]
    assert "--public-key" in lines[2] and "--signature" in lines[2]
    assert m.main(args) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "FR-05 detached-signature" in lines[1] and "exact payload" in lines[1]
    assert "Outside scope  device validation" in lines
    config = Path(args[3])
    policy = json.loads(config.read_bytes())
    policy["requirements"]["target_device_validation"] = True
    policy["target_environment"] = "test-board"
    config.write_text(json.dumps(policy), encoding="utf-8")
    assert m.main(args) == 2
    lines = capsys.readouterr().out.splitlines()
    assert "FR-11 target-verification" in lines[1]
    assert "--target" in lines[2] and "--trusted-target-sha256" in lines[2]
    assert any("PASS FR-05 detached-signature" in line for line in lines)
    Path(args[1]).write_bytes(b"changed")
    assert m.main(args) == 1
    assert "FR-05 detached-signature" in capsys.readouterr().out.splitlines()[1]


def test_explicit_mode(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """No implicit upgrade or downgrade between modeling and file verification."""
    args = signed_files(tmp_path)
    assert run(args[:4], 2, capsys)["detached"]["signature_sha256"] is None
    assert m.main(args[:6]) == 4
    assert m.main([*args, "--output", args[5]]) == 4
    Path(args[7]).write_bytes(bytes(8193))
    assert m.main(args) == 4
    capsys.readouterr()
    policy = json.loads(EXAMPLE.read_bytes())
    for field in ("mode", "public_key_sha256", "context_hex"):
        with pytest.raises(m.DocumentError, match=rf"detached\.{field}"):
            m.parse_policy(
                json.dumps(
                    {
                        **policy,
                        "detached": {
                            k: v for k, v in policy["detached"].items() if k != field
                        },
                    }
                ).encode()
            )
    for context in ("x", "00" * 256, "F0", "0"):
        policy["detached"]["context_hex"] = context
        with pytest.raises(m.DocumentError, match=r"detached\.context_hex.*lowercase"):
            m.parse_policy(json.dumps(policy).encode())
    del policy["detached"]
    with pytest.raises(m.DocumentError):
        m.parse_policy(json.dumps(policy).encode())
    policy["assessment_mode"] = "model-only"
    Path(args[3]).write_bytes(json.dumps(policy).encode())
    assert run(args[:4], 0, capsys)["assessment_mode"] == "model-only"
    assert m.main(args) == 4


@pytest.mark.parametrize(
    "failure,code", [(p.UnsupportedOperation, 2), (p.ProviderError, 3)]
)
def test_provider_failure(
    tmp_path: Path,
    failure: type[p.ProviderError],
    code: int,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Inject failures only when verifying the submitted payload."""
    args = signed_files(tmp_path)
    verify = p.CryptographyProvider.verify

    def checked(*values: object, **kwargs: object) -> bool:
        if values[2] == PAYLOAD:
            raise failure("private diagnostic")
        return original(*values, **kwargs) is True

    original = Mock(wraps=verify)
    with patch.object(
        p.CryptographyProvider, "verify", autospec=True, side_effect=checked
    ):
        doc = run(args, code, capsys)
    assert doc["detached"]["outcomes"] == {
        "cryptography": "unsupported" if code == 2 else "error"
    }
    assert "private diagnostic" not in json.dumps(doc)


def test_signed_target(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Only independently pinned target proof for this signed input counts."""
    args = signed_files(tmp_path)
    config = Path(args[3])
    policy = json.loads(config.read_bytes())
    policy["requirements"]["target_device_validation"] = True
    policy["target_environment"] = "test-board"
    config.write_bytes(json.dumps(policy).encode())
    doc = run(args, 2, capsys)
    assert doc["detached"]["outcomes"] == {"cryptography": "valid"}
    assert not any(m["metric"] == "target-verify-p95" for m in doc["measurements"])
    proof = dict(
        schema_version=2,
        profile=policy["profile"],
        algorithm="ML-DSA-65",
        mode="pure",
        artifact_sha256=digest(PAYLOAD),
        policy_sha256=digest(config.read_bytes()),
        public_key_sha256=digest(Path(args[5]).read_bytes()),
        signature_sha256=digest(Path(args[7]).read_bytes()),
        environment="test-board",
        context_hex="",
        outcome="valid",
        verify_p95_ns=1000,
    )
    target = tmp_path / "proof"
    target.write_bytes(json.dumps(proof).encode())
    args.extend(["--target", str(target)])
    run(args, 2, capsys)
    run([*args, "--trusted-target-sha256", "0" * 64], 2, capsys)
    for field, value in (
        ("artifact_sha256", "a" * 64),
        ("policy_sha256", "a" * 64),
        ("algorithm", "ML-DSA-44"),
        ("profile", "other"),
        ("environment", "other"),
        ("signature_sha256", "a" * 64),
        ("public_key_sha256", "a" * 64),
        ("context_hex", "ff"),
        ("outcome", "invalid"),
        ("outcome", "valid"),
    ):
        target.write_bytes(json.dumps({**proof, field: value}).encode())
        result = run(
            [*args, "--trusted-target-sha256", digest(target.read_bytes())],
            (0 if value == "valid" else 1 if value == "invalid" else 2),
            capsys,
        )
        observed = [
            v for v in result["measurements"] if v["metric"] == "target-verify-p95"
        ]
        assert [v["value"] for v in observed] == ([1000] if value == "valid" else [])
    proof.update(
        schema_version=3,
        timing_profile={
            "method_sha256": "1" * 64,
            "environment_sha256": "2" * 64,
            "workload_sha256": "3" * 64,
        },
    )
    for context, code in (("", 0), ("ff", 2)):
        target.write_bytes(json.dumps({**proof, "context_hex": context}).encode())
        assert (
            m.main(
                [
                    *args,
                    "--trusted-target-sha256",
                    digest(target.read_bytes()),
                    "--output",
                    "-",
                ]
            )
            == code
        )
        assessed = m.parse_evidence(capsys.readouterr().out.encode())
        assert ("timing_profile" in assessed) == (code == 0)
    del proof["timing_profile"]
    for name in ("profile", "signature_sha256", "public_key_sha256", "context_hex"):
        del proof[name]
    proof["schema_version"] = 1
    target.write_bytes(json.dumps(proof).encode())
    run([*args, "--trusted-target-sha256", digest(target.read_bytes())], 2, capsys)


def test_compare_detached(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Retain v1 model-only comparison and reject mixed modes or signed inputs."""
    args = signed_files(tmp_path)
    first, second = tmp_path / "first", tmp_path / "second"

    def compare(code: int) -> m.EvidenceReport:
        return run(
            [
                "compare",
                str(first),
                str(second),
                "--trusted-baseline-sha256",
                digest(first.read_bytes()),
                "--trusted-current-sha256",
                digest(second.read_bytes()),
            ],
            code,
            capsys,
        )

    one = run(args, 0, capsys)
    two = run(args, 0, capsys)
    first.write_bytes(json.dumps(one).encode())
    second.write_bytes(json.dumps(two).encode())
    compare(0)
    two["detached"]["outcomes"]["cryptography"] = "invalid"
    second.write_bytes(json.dumps(two).encode())
    compare(1)
    two["detached"]["signature_sha256"] = "a" * 64
    second.write_bytes(json.dumps(two).encode())
    compare(2)
    model = run(["assess", "--example", "local-5120"], 0, capsys)
    second.write_bytes(json.dumps(model).encode())
    assert "assessment_mode" in compare(2)["findings"][0]["observation"]
    old = json.loads(json.dumps(run(["assess", "--example", "local-5120"], 0, capsys)))
    old["schema_version"] = 1
    del old["tool_version"], old["assessment_mode"]
    first.write_bytes(json.dumps(old).encode())
    compare(0)


if CLI:

    def test_signed_pair(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """Check both adapters on the same real detached signature and context."""
        assert CLI
        args = signed_files(tmp_path, context=b"\x00public")
        config = Path(args[3])
        policy = json.loads(config.read_bytes())
        policy["requirements"]["cross_provider_verification"] = True
        config.write_bytes(json.dumps(policy).encode())
        run(args, 2, capsys)
        args.extend(["--openssl", str(Path(CLI).resolve(strict=True))])
        assert run(args, 0, capsys)["detached"]["outcomes"] == {
            "cryptography": "valid",
            "openssl": "valid",
        }
        Path(args[1]).write_bytes(b"altered")
        assert run(args, 1, capsys)["detached"]["outcomes"] == {
            "cryptography": "invalid",
            "openssl": "invalid",
        }

    def test_detached_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Remove temporary public material and payload after a verifier failure."""
        assert CLI
        args = signed_files(tmp_path)
        cli = p.OpenSSLProvider(Path(CLI).resolve(strict=True))
        cap = p.capability_for("ML-DSA-65")
        key = cli.import_public_key(Path(args[5]).read_bytes(), cap, "der")
        signature = Path(args[7]).read_bytes()
        copies: list[Path] = []

        def fail(executable: Path, command: str, *options: str, verify: bool) -> bytes:
            assert verify and command == "pkeyutl"
            for flag, expected in (
                ("-in", PAYLOAD),
                ("-inkey", Path(args[5]).read_bytes()),
                ("-sigfile", signature),
            ):
                path = Path(options[options.index(flag) + 1])
                assert path.read_bytes() == expected
                copies.append(path)
            raise p.ProviderError("synthetic execution error")

        monkeypatch.setattr(p, "_run", fail)
        with pytest.raises(p.ProviderError, match="synthetic execution error"):
            cli.verify(key, PAYLOAD, signature, cap, context=b"")
        assert len(copies) == 3 and all(not path.parent.exists() for path in copies)
