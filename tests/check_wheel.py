"""Run with the disposable runtime interpreter outside the source checkout."""

import hashlib
import json
import os
import subprocess
import sys
import sysconfig
from importlib.metadata import distribution, version
from pathlib import Path
from unittest import TestCase, main

import migration
import policy
import pqc_migration_tester
import providers
import regression

ROOT = pqc_migration_tester.RESOURCE_DIR
CLI = Path(sysconfig.get_path("scripts")) / (
    "pqc-migration-tester.exe" if os.name == "nt" else "pqc-migration-tester"
)


class InstalledWheel(TestCase):
    """Check the real console launcher without pytest or any development tools."""

    @classmethod
    def setUpClass(cls) -> None:
        """Require a private throwaway installation before testing missing files."""
        site = Path(sysconfig.get_path("purelib"))
        if (
            "PYTHONPATH" in os.environ
            or sys.prefix == sys.base_prefix
            or Path(sys.prefix) != Path.cwd() / "wheel env"
            or Path.cwd().is_relative_to(Path(__file__).resolve().parents[1])
            or not all(
                module.__file__ is not None
                and Path(module.__file__).resolve().is_relative_to(site)
                for module in (
                    migration,
                    policy,
                    providers,
                    regression,
                    pqc_migration_tester,
                )
            )
        ):
            raise RuntimeError("Expected installed imports in an isolated wheel env")
        print("Installed imports verified in", site)

    def invoke(self, code: int, *args: str) -> subprocess.CompletedProcess[bytes]:
        """Run the actual entry point with a standard timeout."""
        result = subprocess.run(  # noqa: S603
            [CLI, *args], capture_output=True, timeout=140, check=False
        )
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)
        return result

    def test_release_metadata(self) -> None:
        """Check the installed release identity and license."""
        package = distribution("pqc-migration-tester")
        self.assertEqual(package.version, "0.1.0a1")
        self.assertEqual(pqc_migration_tester.__version__, package.version)
        self.assertEqual(package.metadata["License-Expression"], "Apache-2.0")
        self.assertIn("Apache License", package.read_text("licenses/LICENSE") or "")
        for name in ("doctor", "discover"):
            result = self.invoke(0 if name == "doctor" else 2, name, "--output", "-")
            self.assertEqual(json.loads(result.stdout)["tool_version"], package.version)

    def test_examples(self) -> None:
        """Check storage boundaries, decisions, original bytes and trusted comparison."""
        sample = ROOT / "examples/sample.bin"
        self.assertEqual(sample.read_bytes(), bytes(range(256)) * 4)
        for slot, margin in ((4096, -531), (4626, -1), (4627, 0), (5120, 493)):
            name = f"local-{slot}"
            config = ROOT / f"examples/{name}.json"
            before = sample.read_bytes(), config.read_bytes()
            result = self.invoke(
                int(margin < 0), "assess", "--example", name, "--output", "-"
            )
            report = migration.parse_evidence(result.stdout)
            self.assertEqual(report["decision"], "BLOCKED" if margin < 0 else "PASS")
            self.assertIn(f"4627 of {slot} bytes", result.stderr.decode())
            self.assertEqual(before, (sample.read_bytes(), config.read_bytes()))
        self.invoke(1, "assess", "--example", "local-5120", "--algorithm", "Ed25519")
        self.invoke(4, "assess", "--example", "unknown")
        self.invoke(
            2,
            "assess",
            str(sample),
            "--policy",
            str(ROOT / "examples/wycheproof-65.json"),
        )
        pins = []
        for label in ("baseline", "current"):
            path = Path(f"{label} report.json")
            self.invoke(0, "assess", "--example", "local-5120", "--output", str(path))
            pins.extend(
                [
                    f"--trusted-{label}-sha256",
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                ]
            )
        compare = ["compare", "baseline report.json", "current report.json"]
        self.invoke(2, *compare)
        self.invoke(0, *compare, *pins)

    def test_tls_session(self) -> None:
        """Verify the documented synthetic pin and installed session resources."""
        args = (
            "assess",
            "--service-evidence",
            str(ROOT / "examples/tls-session.json"),
            "--policy",
            str(ROOT / "examples/tls-policy.json"),
            "--output",
            "-",
        )
        self.invoke(2, *args)
        result = self.invoke(
            0,
            *args,
            "--trusted-service-sha256",
            "30bd512bb0f4e385606d414cdf1c13a9dd0d7d59d9a51fda3431afbf9be5d456",
        )
        report = migration.parse_tls_report(result.stdout)
        self.assertEqual(report["negotiated_group"], "X25519MLKEM768")
        self.assertEqual(report["server_authentication"], "outside-scope")
        self.assertIn(b"one TLS session", result.stderr)

    def test_device_timing(self) -> None:
        """Exercise both installed v3 schemas with deterministic device readings."""
        sample = ROOT / "examples/sample.bin"
        policy_doc = json.loads((ROOT / "examples/local-5120.json").read_bytes())
        policy_doc["requirements"]["target_device_validation"] = True
        policy_doc["target_environment"] = "board-a"
        config, target = Path("device-policy.json"), Path("target.json")
        config.write_bytes(json.dumps(policy_doc).encode())
        pins = []
        for label, p95 in (("baseline", 1_000_000), ("current", 90_000_000)):
            proof = dict(
                schema_version=3,
                environment="board-a",
                mode="pure",
                algorithm="ML-DSA-87",
                artifact_sha256=hashlib.sha256(sample.read_bytes()).hexdigest(),
                policy_sha256=hashlib.sha256(config.read_bytes()).hexdigest(),
                outcome="valid",
                verify_p95_ns=p95,
                timing_profile={
                    "method_sha256": "1" * 64,
                    "workload_sha256": "2" * 64,
                    "environment_sha256": "3" * 64,
                },
            )
            target.write_bytes(json.dumps(proof).encode())
            output = Path(f"{label}.json")
            self.invoke(
                0,
                "assess",
                str(sample),
                "--policy",
                str(config),
                "--target",
                str(target),
                "--trusted-target-sha256",
                hashlib.sha256(target.read_bytes()).hexdigest(),
                "--output",
                str(output),
            )
            pins.extend(
                [
                    f"--trusted-{label}-sha256",
                    hashlib.sha256(output.read_bytes()).hexdigest(),
                ]
            )
        result = self.invoke(
            0, "compare", "baseline.json", "current.json", *pins, "--output", "-"
        )
        self.assertIn(b"1 ms -> 90 ms  delta +89 ms", result.stderr)
        comparison = migration.parse_evidence(result.stdout)
        self.assertEqual(
            [m["value"] for m in comparison["measurements"]], [1_000_000, 90_000_000]
        )

    def test_providers(self) -> None:
        """Exercise both interfaces where declared and fail closed everywhere else."""
        binary = os.environ.get("PQC_TEST_OPENSSL")
        provider = ["--openssl", binary] if binary else []
        doctor = ["doctor", *provider, "--output", "-"]
        result = self.invoke(0, *doctor)
        env = migration.parse_evidence(result.stdout)["environment"]
        self.assertNotIn("cryptography_path", env)
        self.assertNotIn("openssl_path", env)
        shown = self.invoke(0, *doctor, "--show-paths")
        paths = migration.parse_evidence(shown.stdout)["environment"]
        self.assertTrue(Path(paths["cryptography_path"]).is_absolute())
        if binary:
            self.assertEqual(Path(paths["openssl_path"]), Path(binary))
        for path in (paths["cryptography_path"], binary):
            if path:
                self.assertNotIn(path.encode(), result.stderr)
                self.assertNotIn(json.dumps(path)[1:-1].encode(), result.stdout)
        pair = [
            "interoperability",
            "--algorithm",
            "ML-DSA-65",
            "--providers",
            "cryptography",
            "openssl",
        ]
        self.invoke(2, *pair)
        if binary:
            verified = self.invoke(0, *pair, *provider, "--output", "-")
            self.assertEqual(
                len(migration.parse_evidence(verified.stdout)["tests"]), 54
            )

    def test_kem(self) -> None:
        """Check both explicit KEM profiles, including the real CLI where configured."""
        binary = os.environ.get("PQC_TEST_OPENSSL")
        for profile in ("ML-KEM-768", "ML-KEM-1024"):
            options = ["--algorithm", profile, "--output", "-"]
            if binary:
                options.extend(["--openssl", binary])
            probe = migration.parse_kem(self.invoke(0, "doctor", *options).stdout)
            self.assertEqual(len(probe["key_checks"]), 10)
            pair = self.invoke(
                0 if binary else 2,
                "interoperability",
                "--providers",
                "cryptography",
                "openssl",
                *options,
            )
            result = migration.parse_kem(pair.stdout)
            self.assertEqual(result["profile"], profile)
            self.assertEqual(
                [d["outcome"] for d in result["directions"]],
                ["passed" if binary else "unsupported"] * 2,
            )

    def test_discover(self) -> None:
        """Inventory an installed public test vector without disclosing its path."""
        case = next(
            c
            for c in regression.vector_cases("ML-DSA-65")
            if c.id == "wycheproof-ML-DSA-65-3"
        )
        key = Path("public key.der")
        key.write_bytes(bytes.fromhex(case.pk))
        result = self.invoke(0, "discover", str(key), "--output", "-")
        report = migration.parse_inventory(result.stdout)
        self.assertEqual(report["coverage"]["unique_public_keys"], 1)
        self.assertEqual(
            next(iter(report["public_keys"].values()))["name"], "ML-DSA-65"
        )
        self.assertNotIn(key.name.encode(), result.stdout + result.stderr)
        self.assertIn(b"standalone-key  ML-DSA-65  x1", result.stderr)
        self.assertIn(b"F001#1  standalone-key  ML-DSA-65", result.stderr)
        shown = self.invoke(0, "discover", str(key), "--show-paths", "--output", "-")
        self.assertIn(key.name.encode(), shown.stderr)
        self.assertIn(key.name.encode(), shown.stdout)
        partial = self.invoke(2, "discover", str(key), "unavailable.der")
        self.assertIn(b"1/2 files complete", partial.stdout)
        self.assertIn(b"F002  unreadable", partial.stdout)
        self.assertNotIn(b"unavailable.der", partial.stdout + partial.stderr)
        self.assertEqual(self.invoke(0, "discover", str(key)).stdout, result.stderr)
        self.assertEqual(key.read_bytes(), bytes.fromhex(case.pk))
        partial = self.invoke(2, "discover", str(key), "missing.der", "--output", "-")
        coverage = migration.parse_inventory(partial.stdout)["coverage"]
        self.assertEqual(
            (coverage["complete_files"], coverage["incomplete_files"]), (1, 1)
        )
        self.invoke(2, "discover")

    def test_signed_file(self) -> None:
        """Verify the installed example against a pinned public Wycheproof case."""
        case = next(
            c
            for c in regression.vector_cases("ML-DSA-65")
            if c.id == "wycheproof-ML-DSA-65-3"
        )
        for path, data in (
            ("payload.bin", case.message),
            ("signer.der", case.pk),
            ("payload.sig", case.signature),
        ):
            Path(path).write_bytes(bytes.fromhex(data))
        args = [
            "assess",
            "payload.bin",
            "--policy",
            str(ROOT / "examples/wycheproof-65.json"),
            "--public-key",
            "signer.der",
            "--signature",
            "payload.sig",
            "--output",
            "-",
        ]
        result = self.invoke(0, *args)
        doc = migration.parse_evidence(result.stdout)
        self.assertEqual(doc["tool_version"], version("pqc-migration-tester"))
        self.assertEqual(doc["assessment_mode"], "detached")
        self.assertEqual(doc["detached"]["outcomes"], {"cryptography": "valid"})
        self.assertIn(b"Detached signature verified", result.stderr)
        self.assertIn(b"FR-05 detached-signature", result.stderr)
        missing = self.invoke(2, *args[:4], "--output", "-")
        self.assertIn(b"--public-key", missing.stderr)
        self.assertIn(b"--signature", missing.stderr)
        self.assertEqual(
            migration.parse_evidence(missing.stdout)["decision"], "INCONCLUSIVE"
        )
        Path("payload.bin").write_bytes(b"altered")
        self.invoke(1, *args)

    def test_resources(self) -> None:
        """Confirm notices and verify that an incomplete installation cannot pass."""
        historical = json.loads(self.invoke(0, "doctor", "--output", "-").stdout)
        historical["schema_version"] = 1
        del historical["tool_version"], historical["assessment_mode"]
        for path in ("old.json", "new.json"):
            Path(path).write_bytes(json.dumps(historical).encode())
        compare = ["compare", "old.json", "new.json"]
        self.invoke(2, *compare)
        for name in (
            "vectors/LICENSE-Wycheproof.txt",
            "vectors/README.md",
            "schemas/target-v1.json",
            "schemas/target-v2.json",
            "schemas/policy-v2.json",
        ):
            self.assertTrue((ROOT / name).read_bytes())
        for name in (
            "schemas/kem-v1.json",
            "vectors/mlkem.json",
            "schemas/inventory-v1.json",
            "schemas/policy-v1.json",
            "schemas/evidence-v1.json",
            "schemas/evidence-v2.json",
            "vectors/acvp.json",
            "vectors/wycheproof.json",
            "examples/sample.bin",
            "examples/local-5120.json",
        ):
            resource = ROOT / name
            hidden = resource.with_suffix(".missing")
            self.assertFalse(hidden.exists())
            resource.rename(hidden)
            try:
                if name in ("schemas/kem-v1.json", "vectors/mlkem.json"):
                    self.invoke(3, "doctor", "--algorithm", "ML-KEM-768")
                    self.invoke(0, "doctor")
                    continue
                if name == "schemas/inventory-v1.json":
                    self.invoke(3, "discover")
                    continue
                if name == "schemas/evidence-v1.json":
                    self.invoke(3, *compare)
                    continue
                result = self.invoke(
                    3, "assess", "--example", "local-5120", "--output", "-"
                )
                if result.stdout:
                    self.assertEqual(
                        migration.parse_evidence(result.stdout)["decision"], "ERROR"
                    )
            finally:
                hidden.rename(resource)


if __name__ == "__main__":
    main(verbosity=2)
