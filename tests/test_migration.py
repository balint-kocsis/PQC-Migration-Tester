"""Verify the document boundaries independently of policy evaluation."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

import migration
from migration import MAX_DOCUMENT_BYTES, DocumentError, parse_evidence, parse_policy
from pqc_migration_tester import RESOURCE_DIR

FIXTURES = Path(__file__).parent / "fixtures"
SCHEMAS = RESOURCE_DIR / "schemas"


@pytest.mark.parametrize("filename", ["policy-v1.json", "evidence-v1.json"])
def test_schemas_and_fixtures(filename: str) -> None:
    """Validate each bundled schema and its representative synthetic data."""
    schema = json.loads((SCHEMAS / filename).read_bytes())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    fixture = json.loads((FIXTURES / filename).read_bytes())
    validator.validate(fixture)
    fixture["schema_version"] = 2
    with pytest.raises(ValidationError):
        validator.validate(fixture)


def test_parse_documents() -> None:
    """Return typed documents without assigning new release decisions."""
    policy = parse_policy((FIXTURES / "policy-v1.json").read_bytes())
    report = parse_evidence((FIXTURES / "evidence-v1.json").read_bytes())
    assert policy["requirements"]["negative_tests"]
    assert policy["constraints"]["max_signature_bytes"] == 4096
    assert report["measurements"][0]["unit"] == "bytes"
    assert report["decision"] == "BLOCKED"


def test_historical_paths() -> None:
    """Continue accepting version 1 environment paths after default redaction."""
    report = json.loads((FIXTURES / "evidence-v1.json").read_bytes())
    report["environment"].update(
        cryptography_path="/old/lib", openssl_path="/old/bin/openssl"
    )
    assert (
        parse_evidence(json.dumps(report).encode())["environment"]
        == report["environment"]
    )


def test_reject_malformed_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prevent broken bundled schema definitions from accepting a document."""
    (tmp_path / "policy-v1.json").write_text('{"type": "bogus"}', encoding="utf-8")
    monkeypatch.setattr(migration, "_SCHEMA_DIRECTORY", tmp_path)
    with pytest.raises(SchemaError):
        parse_policy(b"{}")


@pytest.mark.parametrize(
    ("source", "replacement"),
    [
        (b'"schema_version": 1', b'"schema_version": 2'),
        (b'"schema_version": 1', b'"schema_version": 1.0'),
        (b'"schema_version": 1', b'"schema_version": true'),
        (b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1'),
        (b'"max_signature_bytes": 4096', b'"max_signature_bytes": true'),
        (b'"max_signature_bytes": 4096', b'"max_signature_bytes": 4096.0'),
        (b'"max_signature_bytes": 4096', b'"max_signature_bytes": -1'),
        (b'"max_signature_bytes": 4096', b'"max_signature_bytes": ' + b"9" * 10_000),
        (b'"max_signature_bytes": 4096', b'"max_signature_bytes": "4096"'),
        (b',\n    "max_verify_p95_ms": 5.0', b""),
        (b'"max_verify_p95_ms": 5.0', b'"max_verify_p95_ms": NaN'),
        (b'"max_verify_p95_ms": 5.0', b'"max_verify_p95_ms": Infinity'),
        (b'"max_verify_p95_ms": 5.0', b'"max_verify_p95_ms": 1e9999'),
        (
            b'"max_verify_p95_ms": 5.0',
            b'"max_verify_p95_ms": 0e999999999999999999999999',
        ),
        (b'"max_verify_p95_ms": 5.0', b'"max_verify_p95_us": 5.0'),
        (b'"max_verify_p95_ms": 5.0', b'"max_verify_p95_ms": 0'),
        (b'"ML-DSA-65"', b'"Dilithium3"'),
        (b'"synthetic-firmware"', b'"synthetic-firmware\\n"'),
    ],
)
def test_reject_invalid_policy(source: bytes, replacement: bytes) -> None:
    """Reject malformed, ambiguous, and unsupported policy data."""
    data = (FIXTURES / "policy-v1.json").read_text(encoding="utf-8").encode()
    assert source in data
    with pytest.raises(DocumentError):
        parse_policy(data.replace(source, replacement, 1))


@pytest.mark.parametrize(
    ("source", "replacement"),
    [
        (b'"unit": "bytes"', b'"unit": "bits"'),
        (b'"artifact": null', b'"artifact": {"sha256": "bad", "size_bytes": 1}'),
        (b'"capabilities": [', b'"private_key": "synthetic", "capabilities": ['),
        (b'"observation": "', b'"observation": "\\u001b'),
        (b'"observation": "', b'"observation": "\\ud800'),
        (b'"policy_sha256": null', b'"policy_sha256": "' + 63 * b"f" + b'\\n"'),
        (b',\n  "decision": "BLOCKED"', b""),
    ],
)
def test_reject_invalid_evidence(source: bytes, replacement: bytes) -> None:
    """Reject invalid formats, unknown fields, and missing decision fields."""
    data = (FIXTURES / "evidence-v1.json").read_text(encoding="utf-8").encode()
    assert source in data
    with pytest.raises(DocumentError):
        parse_evidence(data.replace(source, replacement, 1))


@pytest.mark.parametrize(
    "data",
    [b"\xff", b"[]", b"[[[", b"[" * 10_000 + b"]" * 10_000, b"{} extra"],
)
def test_reject_invalid_document(data: bytes) -> None:
    """Reject invalid UTF-8, document roots, syntax, and nesting."""
    with pytest.raises(DocumentError):
        parse_policy(data)


def test_document_byte_limit() -> None:
    """Accept an exact limit and reject even valid JSON above it."""
    data = (FIXTURES / "evidence-v1.json").read_bytes().ljust(MAX_DOCUMENT_BYTES)
    assert parse_evidence(data)["schema_version"] == 1
    with pytest.raises(DocumentError, match="byte limit"):
        parse_evidence(data + b" ")


def test_errors_do_not_echo_document() -> None:
    """Keep unknown input out of the public error message."""
    with pytest.raises(DocumentError) as error:
        parse_evidence(b'{"synthetic-sensitive-content": true}')
    assert "synthetic-sensitive-content" not in str(error.value)
