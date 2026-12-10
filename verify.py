#!/usr/bin/env python3
"""Verify the mirror's bytes offline. Integrity is distinct from signing identity."""

import sys

# Check before importing modules that an adjacent file could shadow.
if __name__ == "__main__" and not sys.flags.isolated:
    sys.exit("VERIFICATION FAILED: launch the verifier with python3 -I")

# ruff: noqa: E402
import argparse
import hashlib
import json
import ntpath
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat


PORTABLE_NAME = re.compile(r"[A-Za-z0-9._-]+")
LOCAL_OUTPUTS = {
    ".git", ".gitignore", ".lake", "lake-manifest.json", "__pycache__", ".pytest_cache",
    ".ruff_cache", ".DS_Store",
}
LOCAL_OUTPUT_NAMES = {name.casefold() for name in LOCAL_OUTPUTS}
WINDOWS_RESERVED = getattr(ntpath, "isreserved", lambda name: PureWindowsPath(name).is_reserved())


def artifact_path(relative: str) -> PurePosixPath:
    """Validate path syntax before any filesystem call, on every platform."""
    parts = relative.split("/") if isinstance(relative, str) else ()
    if not parts or any(
        part in (".", "..") or part.endswith(".") or part.casefold() == ".git"
        or not PORTABLE_NAME.fullmatch(part) or WINDOWS_RESERVED(part)
        for part in parts
    ):
        raise ValueError(f"Unsafe artifact path: {relative}")
    return PurePosixPath(*parts)


def artifact_stat(path: Path, relative: str) -> os.stat_result:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError(f"Linked artifact rejected: {relative}")
    return info


def read_artifact(root: Path, relative: str) -> bytes:
    path = artifact_path(relative)
    target = root
    for part in path.parts[:-1]:
        target = target / part
        if not stat.S_ISDIR(artifact_stat(target, relative).st_mode):
            raise ValueError(f"Artifact parent is not a directory: {relative}")
    target /= path.name
    if not stat.S_ISREG(artifact_stat(target, relative).st_mode):
        raise ValueError(f"Artifact is not a regular file: {relative}")
    if not target.resolve(strict=True).is_relative_to(root):
        raise ValueError(f"Artifact is outside the package: {relative}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags)
    with os.fdopen(fd, "rb") as stream:
        return stream.read()


def check_inventory(root: Path, paths: set[PurePosixPath]) -> None:
    files = paths | {PurePosixPath("mirror-manifest.json")}
    directories = {parent for path in files for parent in path.parents}
    for directory in sorted(directories):
        folder = root.joinpath(*directory.parts)
        if not stat.S_ISDIR(artifact_stat(folder, directory.as_posix()).st_mode):
            raise ValueError(f"Artifact parent is not a directory: {directory}")
        for entry in folder.iterdir():
            path = directory / entry.name
            if directory == PurePosixPath(".") and entry.name in LOCAL_OUTPUTS:
                continue
            if path not in files and path not in directories:
                raise ValueError(f"Unlisted artifact: {path}")


def claim_counts(run: dict) -> tuple[dict, list[str]]:
    failures = run.get("failed_claims", [])
    if not isinstance(failures, list) or not all(
        isinstance(claim, str) and PORTABLE_NAME.fullmatch(claim) for claim in failures
    ):
        raise ValueError("Invalid claim-run failure IDs")
    counts = {
        "total": run["total_claims"],
        "verified": run["verified"],
        "empirical_and_bounded": run["partial"],
        "experimental": run["experimental"],
        "failed": len(failures),
    }
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise ValueError("Invalid claim-run counts")
    return counts, failures


def verify_release_signature(release: dict, release_key: str) -> None:
    signature = release.get("signature")
    if not isinstance(signature, str) or not signature:
        raise ValueError("Historical release signature is missing")
    trusted = bytes.fromhex(release_key)
    embedded = bytes.fromhex(release["signing_authority"]["public_key"])
    if len(trusted) != 32 or embedded != trusted:
        raise ValueError("Release signing key does not match the independently supplied key")

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    payload = {key: value for key, value in release.items() if key != "signature"}
    Ed25519PublicKey.from_public_bytes(trusted).verify(
        bytes.fromhex(signature), json.dumps(payload, sort_keys=True).encode("utf-8")
    )


def verify(root: Path, expected_digest: str | None, release_key: str | None) -> None:
    root = root.resolve(strict=True)
    raw = read_artifact(root, "mirror-manifest.json")
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None and digest != expected_digest.lower():
        raise ValueError("Mirror manifest does not match the supplied SHA-256 pin")
    manifest = json.loads(raw)
    if manifest.get("schema") != "babylon60.verification-mirror/v1":
        raise ValueError("Unsupported mirror schema")
    entries = manifest["files"]
    paths = [entry["path"] for entry in entries]
    required = {"CLAIMS.toml", "claims_sitrep.json", "RELEASE_MANIFEST.json",
                "proof/lean/AX0.lean", "lean-toolchain", "lakefile.toml", "verify.py", "LICENSE"}
    portable_paths = {artifact_path(path) for path in paths}
    if (
        len(paths) != len({path.casefold() for path in paths})
        or not required.issubset(paths)
        or any(path.parts[0].casefold() in LOCAL_OUTPUT_NAMES for path in portable_paths)
    ):
        raise ValueError("Incomplete or duplicate artifact inventory")
    for entry in entries:
        payload = read_artifact(root, entry["path"])
        if len(payload) != entry["bytes"] or hashlib.sha256(payload).hexdigest() != entry["sha256"]:
            raise ValueError(f"Artifact integrity failure: {entry['path']}")
    check_inventory(root, portable_paths)
    sitrep = json.loads(read_artifact(root, "claims_sitrep.json"))
    claims_digest = hashlib.sha256(read_artifact(root, "CLAIMS.toml")).hexdigest()
    if sitrep["claims_manifest_digest"] != claims_digest:
        raise ValueError("Claim run does not match the packaged CLAIMS.toml")
    release = json.loads(read_artifact(root, "RELEASE_MANIFEST.json"))
    if release.get("claims_manifest_digest") != claims_digest:
        raise ValueError("Release does not match the packaged CLAIMS.toml")
    expected_counts, failures = claim_counts(sitrep)
    release_counts = release.get("claims")
    if release_counts != expected_counts or any(
        type(value) is not int for value in release_counts.values()
    ):
        raise ValueError("Release claim counts do not match the packaged claim run")
    if release_key is not None:
        verify_release_signature(release, release_key)
    print(f"INTEGRITY OK: {len(entries)} artifacts; manifest SHA-256 {digest}")
    print("Scope: packaged bytes and manifest bindings only. This does not re-run the runtime harness.")
    print(f"Recorded claim-run failures: {len(failures)} ({', '.join(failures) or 'none'})")
    print(f"Recorded claims: {expected_counts['verified']} verified; "
          f"{expected_counts['empirical_and_bounded']} bounded/partial. "
          "Historical per-row 'verified' flags may denote suite success, not proof of the property.")
    print("Secure Enclave human presence: NO_VERIFICADO by these automated tests.")
    if release_key is None:
        print("Signing identity: NOT VERIFIED. Use --release-public-key with an independently trusted key.")
        return
    print("Historical release signature: VALID against the supplied key.")
    print("This signature does not attest the current dirty source tree or the mirror itself.")


def print_failure(error: Exception) -> None:
    message = json.dumps(str(error), ensure_ascii=True)[1:-1]
    print(f"VERIFICATION FAILED: {type(error).__name__}: {message}", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).absolute().parent)
    parser.add_argument("--expected-manifest-sha256")
    parser.add_argument("--release-public-key", help="Trusted Ed25519 public key (hex); requires cryptography")
    args = parser.parse_args()
    try:
        verify(args.root, args.expected_manifest_sha256, args.release_public_key)
    except Exception as error:
        print_failure(error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
