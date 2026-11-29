"""Immutable evidence sealing and verification for Path-B diagnostic orders.

Artifacts are published once under path-b-cases/<case_id>/<report_fingerprint>.
The SQLite fee order stores both the immutable relative reference and the exact
manifest.  A per-case advisory lock serializes publication across threads and
processes; a crash releases the OS lock automatically.
"""
from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat


FORMAT = "chainshift_path_b_evidence_v1"
_CASE_RE = re.compile(r"SIM-PO-[0-9]{4,12}\Z")
_HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
_REQUIRED_FILES = {"diagnostic-report.json", "diagnostic-report.md", "shadow-case.json"}
_MAX_FILE_BYTES = 8 * 1024 * 1024
_MAX_TOTAL_BYTES = 32 * 1024 * 1024


class PathBEvidenceError(ValueError):
    """An evidence artifact is unsafe, incomplete, or no longer matches its order."""


def canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def report_fingerprint(report: dict) -> str:
    return sha256(canonical_json_bytes(report)).hexdigest()


def artifact_reference(case_id: str, fingerprint: str) -> str:
    if not isinstance(case_id, str) or not _CASE_RE.fullmatch(case_id):
        raise PathBEvidenceError("invalid de-identified Path-B case ID")
    if not isinstance(fingerprint, str) or not _HASH_RE.fullmatch(fingerprint):
        raise PathBEvidenceError("invalid Path-B report fingerprint")
    return PurePosixPath("path-b-cases", case_id, fingerprint).as_posix()


def _safe_basename(name: object) -> bool:
    return (
        isinstance(name, str) and bool(name) and name not in {".", "..", "manifest.json"}
        and Path(name).name == name and "\\" not in name and "\x00" not in name
    )


def _report_hash_maps(report: dict) -> dict[str, str]:
    merged: dict[str, str] = {}
    for key in ("input_sha256", "evidence_sha256"):
        mapping = report.get(key, {})
        if not isinstance(mapping, dict):
            raise PathBEvidenceError(f"report {key} must be an object")
        for name, digest in mapping.items():
            if not _safe_basename(name) or not isinstance(digest, str) or not _HASH_RE.fullmatch(digest):
                raise PathBEvidenceError(f"invalid {key} entry")
            if name in merged and merged[name] != digest:
                raise PathBEvidenceError(f"conflicting report hashes for {name}")
            merged[name] = digest
    return merged


def _read_regular_files(stage: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    total = 0
    for item in sorted(stage.iterdir(), key=lambda p: p.name):
        if not _safe_basename(item.name):
            raise PathBEvidenceError("staging directory contains an unsafe filename")
        mode = item.lstat().st_mode
        if not stat.S_ISREG(mode):
            raise PathBEvidenceError("staging evidence must contain regular files only")
        data = item.read_bytes()
        if not data or len(data) > _MAX_FILE_BYTES:
            raise PathBEvidenceError(f"invalid evidence file size: {item.name}")
        total += len(data)
        if total > _MAX_TOTAL_BYTES:
            raise PathBEvidenceError("Path-B evidence bundle exceeds total size limit")
        files[item.name] = data
    return files


def prepare_staged_artifact(stage_dir: str | Path, report: dict) -> dict:
    """Normalize report/shadow bytes, then hash every staged original exactly once."""
    stage = Path(stage_dir).resolve(strict=True)
    if not isinstance(report, dict) or not isinstance(report.get("case_id"), str):
        raise PathBEvidenceError("diagnostic report and case ID are required")
    fingerprint = report_fingerprint(report)

    # Store the exact canonical report and its strict shadow-case payload.  This
    # makes their byte hashes independently reproducible from the DB-bound report.
    (stage / "diagnostic-report.json").write_bytes(canonical_json_bytes(report))
    shadow = report.get("shadow_case")
    if not isinstance(shadow, dict):
        raise PathBEvidenceError("diagnostic report lacks its shadow-case payload")
    (stage / "shadow-case.json").write_bytes(canonical_json_bytes(shadow))

    files = _read_regular_files(stage)
    if not _REQUIRED_FILES <= files.keys():
        raise PathBEvidenceError("staging bundle lacks report, markdown or shadow-case original")

    report_hashes = _report_hash_maps(report)
    for name, expected in report_hashes.items():
        observed = sha256(files[name]).hexdigest() if name in files else None
        if observed != expected:
            raise PathBEvidenceError(f"staged original does not match report SHA-256: {name}")

    if sha256(files["diagnostic-report.json"]).hexdigest() != fingerprint:
        raise PathBEvidenceError("canonical report bytes do not match result fingerprint")
    if files["shadow-case.json"] != canonical_json_bytes(shadow):
        raise PathBEvidenceError("shadow-case bytes do not match the diagnostic report")

    manifest = {
        "format": FORMAT,
        "case_id": report["case_id"],
        "result_fingerprint": fingerprint,
        "file_count": len(files),
        "files_sha256": {name: sha256(data).hexdigest() for name, data in sorted(files.items())},
    }
    return manifest


def validate_manifest_contract(report: dict, evidence_ref: str, manifest: dict) -> None:
    """Validate the DB order's immutable reference and manifest without disk I/O."""
    fingerprint = report_fingerprint(report)
    if evidence_ref != artifact_reference(report.get("case_id"), fingerprint):
        raise PathBEvidenceError("Path-B evidence reference is not bound to this report fingerprint")
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise PathBEvidenceError("unsupported Path-B evidence manifest")
    if (manifest.get("case_id") != report.get("case_id")
            or manifest.get("result_fingerprint") != fingerprint):
        raise PathBEvidenceError("Path-B evidence manifest/report binding mismatch")
    hashes = manifest.get("files_sha256")
    if not isinstance(hashes, dict) or manifest.get("file_count") != len(hashes):
        raise PathBEvidenceError("Path-B evidence manifest file set is invalid")
    if not _REQUIRED_FILES <= hashes.keys():
        raise PathBEvidenceError("Path-B evidence manifest omits required report originals")
    for name, digest in hashes.items():
        if not _safe_basename(name) or not isinstance(digest, str) or not _HASH_RE.fullmatch(digest):
            raise PathBEvidenceError("Path-B evidence manifest contains an invalid file entry")
    report_hashes = _report_hash_maps(report)
    for name, digest in report_hashes.items():
        if hashes.get(name) != digest:
            raise PathBEvidenceError(f"Path-B manifest does not bind report original: {name}")
    if hashes.get("diagnostic-report.json") != fingerprint:
        raise PathBEvidenceError("Path-B manifest report hash is inconsistent")
    shadow_hash = sha256(canonical_json_bytes(report.get("shadow_case"))).hexdigest()
    if hashes.get("shadow-case.json") != shadow_hash:
        raise PathBEvidenceError("Path-B manifest shadow-case hash is inconsistent")


@contextmanager
def case_issue_lock(base_dir: str | Path, case_id: str):
    """Cross-thread/process lock; kernel releases it automatically on crash/restart."""
    if not isinstance(case_id, str) or not _CASE_RE.fullmatch(case_id):
        raise PathBEvidenceError("invalid de-identified Path-B case ID")
    base = Path(base_dir).resolve()
    lock_dir = base / "path-b-case-locks"
    if lock_dir.is_symlink():
        raise PathBEvidenceError("Path-B lock directory cannot be a symlink")
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / f"{case_id}.lock"
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    with os.fdopen(fd, "a+b") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _verify_directory(root: Path, report: dict, expected_manifest: dict) -> dict[str, bytes]:
    if root.is_symlink() or not root.is_dir():
        raise PathBEvidenceError("sealed Path-B evidence directory is missing or unsafe")
    manifest_path = root / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise PathBEvidenceError("sealed Path-B evidence manifest is missing")
    raw_manifest = manifest_path.read_bytes()
    try:
        disk_manifest = json.loads(raw_manifest)
    except (ValueError, UnicodeError) as exc:
        raise PathBEvidenceError("sealed Path-B evidence manifest is malformed") from exc
    if raw_manifest != canonical_json_bytes(disk_manifest):
        raise PathBEvidenceError("sealed Path-B evidence manifest is not canonical")
    if disk_manifest != expected_manifest:
        raise PathBEvidenceError("sealed Path-B evidence manifest differs from the paid order")
    validate_manifest_contract(report, artifact_reference(report["case_id"], report_fingerprint(report)), disk_manifest)

    expected_names = set(disk_manifest["files_sha256"])
    actual_names = {item.name for item in root.iterdir() if item.name != "manifest.json"}
    if actual_names != expected_names:
        missing = sorted(expected_names - actual_names)
        extra = sorted(actual_names - expected_names)
        raise PathBEvidenceError(f"sealed Path-B evidence set changed (missing={missing}, extra={extra})")

    result: dict[str, bytes] = {}
    total = 0
    for name, expected_hash in disk_manifest["files_sha256"].items():
        if not _safe_basename(name):
            raise PathBEvidenceError("sealed Path-B evidence contains an unsafe filename")
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise PathBEvidenceError(f"sealed Path-B original is missing or not a regular file: {name}")
        data = path.read_bytes()
        total += len(data)
        if not data or len(data) > _MAX_FILE_BYTES or total > _MAX_TOTAL_BYTES:
            raise PathBEvidenceError(f"sealed Path-B original has invalid size: {name}")
        if sha256(data).hexdigest() != expected_hash:
            raise PathBEvidenceError(f"sealed Path-B original SHA-256 mismatch: {name}")
        result[name] = data

    report_bytes = canonical_json_bytes(report)
    if result.get("diagnostic-report.json") != report_bytes:
        raise PathBEvidenceError("sealed diagnostic report bytes differ from the paid report")
    if result.get("shadow-case.json") != canonical_json_bytes(report.get("shadow_case")):
        raise PathBEvidenceError("sealed shadow-case bytes differ from the paid report")
    return result


def seal_staged_artifact(stage_dir: str | Path, base_dir: str | Path,
                         report: dict, manifest: dict) -> str:
    """Publish once. Caller must hold case_issue_lock for the case."""
    validate_manifest_contract(report, artifact_reference(report["case_id"], report_fingerprint(report)), manifest)
    base = Path(base_dir).resolve()
    case_id = report["case_id"]
    fingerprint = report_fingerprint(report)
    relative = artifact_reference(case_id, fingerprint)
    cases_root = base / "path-b-cases"
    if cases_root.is_symlink():
        raise PathBEvidenceError("Path-B artifact root cannot be a symlink")
    cases_root.mkdir(parents=True, exist_ok=True)
    parent = cases_root / case_id
    if parent.is_symlink():
        raise PathBEvidenceError("Path-B case artifact parent cannot be a symlink")
    parent.mkdir(parents=True, exist_ok=True)
    try:
        parent.resolve(strict=True).relative_to(base)
    except (OSError, ValueError) as exc:
        raise PathBEvidenceError("Path-B artifact parent escapes its execution directory") from exc
    final = parent / fingerprint

    stage = Path(stage_dir).resolve(strict=True)
    (stage / "manifest.json").write_bytes(canonical_json_bytes(manifest))
    if final.exists() or final.is_symlink():
        _verify_directory(final, report, manifest)
    else:
        for item in stage.iterdir():
            if item.is_symlink() or not item.is_file():
                raise PathBEvidenceError("staged Path-B artifact contains a non-regular file")
            with item.open("rb") as handle:
                os.fsync(handle.fileno())
            item.chmod(0o444)
        # macOS requires the moved directory to be writable when changing parents.
        os.rename(stage, final)  # same filesystem; atomic publication under the case lock
    # The order is committed only after the artifact is published and synced.
    # Permissions guard against accidental edits; export verifies the bytes.
    final.chmod(0o555)
    for directory in (final, parent):
        directory_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    return relative


def load_verified_artifact(base_dir: str | Path, evidence_ref: str,
                           report: dict, evidence_manifest: dict) -> dict[str, bytes]:
    """Return only verified bytes bound to the exact report and fee order."""
    fingerprint = report_fingerprint(report)
    expected_ref = artifact_reference(report.get("case_id"), fingerprint)
    if evidence_ref != expected_ref:
        raise PathBEvidenceError("paid Path-B order points to a different evidence artifact")
    validate_manifest_contract(report, evidence_ref, evidence_manifest)

    base = Path(base_dir).resolve(strict=True)
    candidate = base.joinpath(*PurePosixPath(evidence_ref).parts)
    # Reject symlinks in every path component, not just the leaf directory.
    current = base
    for part in PurePosixPath(evidence_ref).parts:
        current = current / part
        if current.is_symlink():
            raise PathBEvidenceError("Path-B evidence path contains a symlink")
    try:
        root = candidate.resolve(strict=True)
        root.relative_to(base)
    except (OSError, ValueError) as exc:
        raise PathBEvidenceError("Path-B evidence reference escapes its execution directory") from exc
    return _verify_directory(root, report, evidence_manifest)
