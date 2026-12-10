"""The public verifier must reject internally inconsistent, rehashed packages."""

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).absolute().parents[1]
VERIFIER = ROOT / "verify.py"


@pytest.fixture(scope="module")
def verifier():
    spec = importlib.util.spec_from_file_location("mirror_verifier", VERIFIER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rewrite(root: Path, name: str, value: object) -> None:
    payload = (json.dumps(value, indent=2) + "\n").encode()
    (root / name).write_bytes(payload)
    manifest = json.loads((root / "mirror-manifest.json").read_bytes())
    entry = next(item for item in manifest["files"] if item["path"] == name)
    entry.update(bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest())
    (root / "mirror-manifest.json").write_text(json.dumps(manifest))


@pytest.fixture
def package(tmp_path: Path) -> Path:
    root = tmp_path / "mirror"
    shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(".git", ".lake", "__pycache__", ".pytest_cache"))
    release = json.loads((root / "RELEASE_MANIFEST.json").read_bytes())
    run = json.loads((root / "claims_sitrep.json").read_bytes())
    # A consistent isolated baseline, independent of the historical publication.
    release["claims_manifest_digest"] = run["claims_manifest_digest"]
    release["claims"] = {
        "total": run["total_claims"], "verified": run["verified"],
        "empirical_and_bounded": run["partial"], "experimental": run["experimental"],
        "failed": len(run["failed_claims"]),
    }
    rewrite(root, "RELEASE_MANIFEST.json", release)
    return root


def verify(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(VERIFIER), "--root", str(root), *args],
        capture_output=True, text=True, check=False,
    )


def test_consistent_unsigned_package_is_integrity_only(package: Path) -> None:
    result = verify(package)
    assert result.returncode == 0, result.stderr
    assert "Signing identity: NOT VERIFIED" in result.stdout


@pytest.mark.parametrize("corruption", ["digest", "total", "verified", "partial", "experimental", "failed"])
def test_rehashed_release_cannot_describe_different_claims(package: Path, corruption: str) -> None:
    release = json.loads((package / "RELEASE_MANIFEST.json").read_bytes())
    if corruption == "digest":
        release["claims_manifest_digest"] = "0" * 64
    else:
        key = "empirical_and_bounded" if corruption == "partial" else corruption
        release["claims"][key] += 1
    rewrite(package, "RELEASE_MANIFEST.json", release)
    result = verify(package)
    assert result.returncode == 1, result.stdout
    assert "Release" in result.stderr
    assert "INTEGRITY OK" not in result.stdout


def test_claim_run_mismatch_never_prints_success(package: Path) -> None:
    run = json.loads((package / "claims_sitrep.json").read_bytes())
    run["claims_manifest_digest"] = "0" * 64
    rewrite(package, "claims_sitrep.json", run)
    result = verify(package)
    assert result.returncode == 1
    assert "INTEGRITY OK" not in result.stdout


def test_modified_bytes_are_rejected(package: Path) -> None:
    with (package / "proof/lean/AX0.lean").open("a") as stream:
        stream.write("\n-- modified without updating the inventory\n")
    result = verify(package)
    assert result.returncode == 1
    assert "Artifact integrity failure" in result.stderr


def test_cli_requires_isolated_python() -> None:
    result = subprocess.run([sys.executable, str(VERIFIER)], capture_output=True, text=True)
    assert result.returncode == 1
    assert "python3 -I" in result.stderr


def test_inventory_rejects_an_unlisted_file(package: Path) -> None:
    (package / "notes.txt").write_text("Local notes")
    result = verify(package)
    assert result.returncode == 1
    assert "Unlisted artifact: notes.txt" in result.stderr


@pytest.mark.parametrize("value", [True, -1, "9", 1.5])
def test_claim_counts_require_nonnegative_integers(package: Path, value) -> None:
    run = json.loads((package / "claims_sitrep.json").read_bytes())
    run["verified"] = value
    rewrite(package, "claims_sitrep.json", run)
    result = verify(package)
    assert result.returncode == 1
    assert "Invalid claim-run counts" in result.stderr
    assert not result.stdout


@pytest.mark.parametrize("value", ["AUTH-001", [42], ["two words"]])
def test_failure_ids_require_a_list_of_identifiers(package: Path, value) -> None:
    run = json.loads((package / "claims_sitrep.json").read_bytes())
    run["failed_claims"] = value
    rewrite(package, "claims_sitrep.json", run)
    result = verify(package)
    assert result.returncode == 1
    assert "Invalid claim-run failure IDs" in result.stderr
    assert not result.stdout


def test_diagnostics_escape_control_characters(verifier, capsys) -> None:
    verifier.print_failure(ValueError("first line\nsecond line\t\x7f"))
    assert capsys.readouterr().err == r"VERIFICATION FAILED: ValueError: first line\nsecond line\t\u007f" + "\n"


@pytest.mark.parametrize("name", ["", "/readme.txt", "a//b", "a/../b", "logs\\today.txt",
                                  "Z:relative.txt", "logs/NUL.txt", "logs/report."])
def test_paths_must_be_portable_relative_names(verifier, name: str) -> None:
    with pytest.raises(ValueError, match="Unsafe artifact path"):
        verifier.artifact_path(name)


def test_portable_nested_artifact_is_read(verifier, package: Path) -> None:
    relative = "proof/lean/AX0.lean"
    assert verifier.read_artifact(package.resolve(), relative) == (package / relative).read_bytes()


def test_requested_signature_is_checked_before_success(package: Path) -> None:
    result = verify(package, "--release-public-key", "00" * 32)
    assert result.returncode == 1
    assert "signature is missing" in result.stderr
    assert not result.stdout


def test_a_valid_requested_signature_still_passes(package: Path) -> None:
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    key = ed25519.Ed25519PrivateKey.generate()
    trusted = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    release = json.loads((package / "RELEASE_MANIFEST.json").read_bytes())
    release.pop("signature")
    release["signing_authority"]["public_key"] = trusted
    release["signature"] = key.sign(json.dumps(release, sort_keys=True).encode()).hex()
    rewrite(package, "RELEASE_MANIFEST.json", release)
    result = verify(package, "--release-public-key", trusted)
    assert result.returncode == 0, result.stderr
    assert "Historical release signature: VALID" in result.stdout
