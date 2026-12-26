"""Verify the exact source distribution and wheel built in a clean CI job."""

import hashlib
import tarfile
import zipfile
from pathlib import Path

STEM = "pqc_migration_tester-0.1.0a1"
DIST = Path("dist")
SOURCE = DIST / f"{STEM}.tar.gz"
WHEEL = DIST / f"{STEM}-py3-none-any.whl"


def main() -> None:
    """Compare packaged assets and notices byte for byte with the checkout."""
    if set(DIST.iterdir()) != {SOURCE, WHEEL}:
        raise SystemExit("Unexpected distribution set")
    package = Path("pqc_migration_tester")
    shared = [
        *package.glob("*.py"),
        *Path().glob("*.py"),
        *(p for p in package.glob("*/*") if p.is_file() and p.suffix != ".pyc"),
    ]
    source_only = [
        Path("README.md"),
        Path("LICENSE"),
        Path("pyproject.toml"),
        *Path().glob("requirements*.txt"),
        *Path("tests").glob("*.py"),
        *Path("tests/fixtures").glob("*.json"),
        *Path("docs").iterdir(),
    ]
    with tarfile.open(SOURCE) as archive:
        for path in shared + source_only:
            member = archive.extractfile(f"{STEM}/{path.as_posix()}")
            if member is None or member.read() != path.read_bytes():
                raise SystemExit(f"Source mismatch for {path}")
    with zipfile.ZipFile(WHEEL) as wheel:
        for path in shared:
            if wheel.read(path.as_posix()) != path.read_bytes():
                raise SystemExit(f"Wheel mismatch for {path}")
        if (
            wheel.read(f"{STEM}.dist-info/licenses/LICENSE")
            != Path("LICENSE").read_bytes()
        ):
            raise SystemExit("Wheel license mismatch")
    for artifact in (SOURCE, WHEEL):
        print(hashlib.sha256(artifact.read_bytes()).hexdigest(), artifact.name)


if __name__ == "__main__":
    main()
