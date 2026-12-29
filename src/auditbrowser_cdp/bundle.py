"""Deterministic audit bundle creation and independent SHA-256 / Merkle verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any

from auditbrowser_cdp import __version__
from auditbrowser_cdp.snapshot import TabSnapshot, canonical_json

TOOL_NAME = "AuditBrowser CDP"
TOOL_VERSION = __version__
BUNDLE_SCHEMA_VERSION = 1
MANIFEST_NAME = "manifest.json"
MERKLE_CHUNK_SIZE = 65536  # 64 KiB chunking for pinpointed tamper detection
_LEAF_PREFIX = b"AUDITBROWSER-CDP-LEAF-V1\x00"
_NODE_PREFIX = b"AUDITBROWSER-CDP-NODE-V1\x00"
_KEY_ID_PREFIX = b"AUDITBROWSER-CDP-HMAC-KEY-ID-V1\x00"
_README_TEMPLATE = (
    "AuditBrowser CDP — Audit bundle verification\n"
    "=============================================\n\n"
    "audit_id: {audit_id}\n"
    "created_at: {created_at}\n\n"
    "Independent verification:\n"
    "1. Verify the archive checksum with the sidecar file:\n"
    "   sha256sum <bundle-file>\n"
    "2. Verify payload files and manifest with AuditBrowser CDP:\n"
    "   auditbrowser verify-bundle <bundle-file>\n"
    "3. Or inspect manifest.json and hash each file yourself with SHA-256.\n\n"
    "See manifest.json for file inventory, Merkle root, content bundle SHA-256,\n"
    "manifest SHA-256, and optional HMAC-SHA256.\n"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_bytes(obj: Any) -> bytes:
    return canonical_json(obj).encode("utf-8")


def _as_key_bytes(hmac_key: bytes | str | None) -> bytes | None:
    if hmac_key is None:
        return None
    if isinstance(hmac_key, bytes):
        return hmac_key if hmac_key else None
    text = str(hmac_key)
    return text.encode("utf-8") if text else None


def compute_hmac_key_id(hmac_key: bytes | str) -> str:
    """Derive a non-reversible 16-hex-char fingerprint identifying an HMAC key."""
    key_bytes = _as_key_bytes(hmac_key)
    if not key_bytes:
        return ""
    return hashlib.sha256(_KEY_ID_PREFIX + key_bytes).hexdigest()[:16]


def load_hmac_key(
    *,
    env_name: str | None = None,
    key_file: str | os.PathLike[str] | None = None,
) -> bytes | None:
    """Load an optional HMAC-SHA256 key from a file or environment variable (never logged)."""
    if key_file is not None and str(key_file).strip():
        p = Path(key_file).expanduser()
        if not p.is_file():
            raise ValueError(f"HMAC key file not found: {p}")
        raw = p.read_bytes().strip()
        if not raw:
            raise ValueError(f"HMAC key file is empty: {p}")
        return raw
    name = str(env_name or "").strip()
    if name:
        val = os.environ.get(name, "")
        if val:
            return val.encode("utf-8")
    return None


def compute_file_chunks(data: bytes, *, chunk_size: int = MERKLE_CHUNK_SIZE) -> dict[str, Any]:
    """Compute fixed-size chunk SHA-256 digests so corruption pinpoints exact byte regions."""
    size = max(1024, int(chunk_size))
    chunks: list[str] = []
    if not data:
        chunks.append(sha256_bytes(b""))
    else:
        for offset in range(0, len(data), size):
            chunks.append(sha256_bytes(data[offset : offset + size]))
    return {"chunk_size": size, "chunk_count": len(chunks), "chunks_sha256": chunks}


def build_merkle_proof(
    bundle_or_files: str | os.PathLike[str] | list[dict[str, Any]],
    target_path: str,
) -> dict[str, Any]:
    """Build a verifiable Merkle inclusion proof for one payload member."""
    if isinstance(bundle_or_files, list):
        inventory = sorted(
            (
                {"path": str(item["path"]), "size": int(item.get("size") or 0), "sha256": str(item["sha256"])}
                for item in bundle_or_files
            ),
            key=lambda x: x["path"],
        )
        merkle_root = compute_merkle_root_sha256(inventory)
        audit_id = ""
    else:
        bundle_path = Path(bundle_or_files).expanduser()
        with zipfile.ZipFile(bundle_path, "r") as zf:
            manifest_bytes = _read_member_bounded(zf, MANIFEST_NAME, 10 * 1024 * 1024)
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("Manifest is not a JSON object.")
        inventory = sorted(
            (
                {"path": str(item["path"]), "size": int(item.get("size") or 0), "sha256": str(item["sha256"])}
                for item in (manifest.get("files") or [])
                if isinstance(item, dict) and item.get("path")
            ),
            key=lambda x: x["path"],
        )
        merkle_root = str(manifest.get("merkle_root_sha256") or compute_merkle_root_sha256(inventory))
        audit_id = str(manifest.get("audit_id") or "")

    target = str(target_path).replace("\\", "/")
    target_idx: int | None = None
    for idx, entry in enumerate(inventory):
        if entry["path"] == target:
            target_idx = idx
            break
    if target_idx is None:
        raise ValueError(f"Target member {target!r} not found in bundle manifest.")

    level = [hashlib.sha256(_LEAF_PREFIX + bytes.fromhex(entry["sha256"])).digest() for entry in inventory]
    siblings: list[dict[str, str]] = []
    idx = target_idx
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        is_right = (idx % 2) == 1
        sib_idx = idx - 1 if is_right else idx + 1
        siblings.append({"position": "left" if is_right else "right", "hash": level[sib_idx].hex()})
        level = [hashlib.sha256(_NODE_PREFIX + level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
        idx //= 2

    entry = inventory[target_idx]
    return {
        "schema_version": 1,
        "algorithm": "domain-separated-binary-SHA-256-v1",
        "audit_id": audit_id,
        "target_path": entry["path"],
        "file_size": entry["size"],
        "file_sha256": entry["sha256"],
        "leaf_index": target_idx,
        "leaf_count": len(inventory),
        "siblings": siblings,
        "merkle_root_sha256": merkle_root,
    }


def verify_merkle_proof(
    proof: dict[str, Any],
    *,
    file_bytes: bytes | None = None,
    expected_merkle_root: str | None = None,
) -> dict[str, Any]:
    """Independently verify a Merkle inclusion proof against optional bytes and expected root."""
    errors: list[str] = []
    if not isinstance(proof, dict):
        return {"ok": False, "errors": ["Proof must be a JSON object."], "computed_merkle_root_sha256": ""}
    file_sha = str(proof.get("file_sha256") or "").strip().lower()
    declared_root = str(proof.get("merkle_root_sha256") or "").strip().lower()
    if file_bytes is not None:
        actual_sha = sha256_bytes(file_bytes)
        if not hmac.compare_digest(actual_sha, file_sha):
            errors.append("File bytes SHA-256 does not match proof file_sha256.")
        declared_size = proof.get("file_size")
        if declared_size is not None and int(declared_size) != len(file_bytes):
            errors.append("File byte length does not match proof file_size.")
    try:
        node = hashlib.sha256(_LEAF_PREFIX + bytes.fromhex(file_sha)).digest()
    except ValueError:
        return {"ok": False, "errors": ["Invalid hex in proof file_sha256."], "computed_merkle_root_sha256": ""}

    for step in proof.get("siblings") or []:
        if not isinstance(step, dict):
            errors.append("Invalid sibling entry in proof.")
            continue
        pos = str(step.get("position") or "")
        sib_hex = str(step.get("hash") or "").strip().lower()
        try:
            sib = bytes.fromhex(sib_hex)
        except ValueError:
            errors.append("Invalid hex in sibling hash.")
            continue
        if pos == "left":
            node = hashlib.sha256(_NODE_PREFIX + sib + node).digest()
        elif pos == "right":
            node = hashlib.sha256(_NODE_PREFIX + node + sib).digest()
        else:
            errors.append(f"Invalid sibling position: {pos!r}")

    computed_root = node.hex()
    if not hmac.compare_digest(computed_root, declared_root):
        errors.append("Computed Merkle root does not match proof merkle_root_sha256.")
    if expected_merkle_root is not None:
        exp_clean = str(expected_merkle_root).strip().lower()
        if not hmac.compare_digest(computed_root, exp_clean):
            errors.append("Computed Merkle root does not match expected_merkle_root.")
    return {
        "ok": not errors,
        "target_path": str(proof.get("target_path") or ""),
        "computed_merkle_root_sha256": computed_root,
        "merkle_root_sha256": declared_root,
        "errors": errors,
    }


def compute_merkle_root_sha256(files: list[dict[str, Any]]) -> str:
    """Compute a domain-separated binary Merkle root from sorted file SHA-256 digests."""
    leaves = [
        hashlib.sha256(_LEAF_PREFIX + bytes.fromhex(str(entry["sha256"]))).digest()
        for entry in sorted(files, key=lambda item: str(item["path"]))
    ]
    if not leaves:
        return hashlib.sha256(_LEAF_PREFIX).hexdigest()
    while len(leaves) > 1:
        if len(leaves) % 2 == 1:
            leaves.append(leaves[-1])
        leaves = [hashlib.sha256(_NODE_PREFIX + leaves[i] + leaves[i + 1]).digest() for i in range(0, len(leaves), 2)]
    return leaves[0].hex()


def compute_content_bundle_sha256(files: list[dict[str, Any]]) -> str:
    inventory = sorted(
        ({"path": str(item["path"]), "size": int(item["size"]), "sha256": str(item["sha256"])} for item in files),
        key=lambda item: item["path"],
    )
    return sha256_bytes(canonical_bytes(inventory))


def _compute_manifest_core(manifest: dict[str, Any]) -> dict[str, Any]:
    core = dict(manifest)
    core.pop("manifest_sha256", None)
    core.pop("hmac_sha256", None)
    core.pop("hmac_algorithm", None)
    core.pop("hmac_key_id", None)
    return core


def _build_manifest(
    payload_files: dict[str, bytes],
    *,
    audit_id: str,
    created_at: float,
    metadata: dict[str, Any] | None,
    hmac_key: bytes | None,
    redaction: dict[str, Any] | None,
    chunk_size: int = MERKLE_CHUNK_SIZE,
) -> dict[str, Any]:
    inventory: list[dict[str, Any]] = []
    file_chunks: dict[str, dict[str, Any]] = {}
    for path in sorted(payload_files):
        data = payload_files[path]
        inventory.append({"path": path, "size": len(data), "sha256": sha256_bytes(data)})
        file_chunks[path] = compute_file_chunks(data, chunk_size=chunk_size)
    core: dict[str, Any] = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "bundle_type": "auditbrowser-cdp-audit-bundle",
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
        "audit_id": audit_id,
        "created_at": float(created_at),
        "created_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(created_at)),
        "hash_algorithm": "SHA-256",
        "merkle_algorithm": "domain-separated-binary-SHA-256-v1",
        "merkle_chunk_size": max(1024, int(chunk_size)),
        "files": inventory,
        "file_chunks": file_chunks,
        "file_count": len(inventory),
        "merkle_root_sha256": compute_merkle_root_sha256(inventory),
        "content_bundle_sha256": compute_content_bundle_sha256(inventory),
        "redaction": dict(redaction or {}),
        "metadata": dict(metadata or {}),
    }
    core_bytes = canonical_bytes(core)
    manifest = dict(core)
    manifest["manifest_sha256"] = sha256_bytes(core_bytes)
    if hmac_key:
        manifest["hmac_algorithm"] = "HMAC-SHA256"
        manifest["hmac_key_id"] = compute_hmac_key_id(hmac_key)
        manifest["hmac_sha256"] = hmac.new(hmac_key, core_bytes, hashlib.sha256).hexdigest()
    return manifest


def _add_zip_entry(zf: zipfile.ZipFile, name: str, data: bytes, *, compress: bool) -> None:
    info = zipfile.ZipInfo(filename=name, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    info.compress_type = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    zf.writestr(info, data, compress_type=info.compress_type)


def build_bundle(
    report: dict[str, Any],
    snapshots: list[TabSnapshot],
    *,
    output_path: str | os.PathLike[str],
    audit_id: str | None = None,
    created_at: float | None = None,
    metadata: dict[str, Any] | None = None,
    hmac_key: bytes | str | None = None,
    compress: bool = True,
    extra_files: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    """Create a deterministic ZIP audit bundle with manifest, Merkle root, SHA-256 and sidecar."""
    target = Path(output_path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    audit_id = audit_id or f"audit-{uuid.uuid4().hex[:16]}"
    created_at = float(created_at if created_at is not None else time.time())
    key_bytes = _as_key_bytes(hmac_key)

    payload: dict[str, bytes] = {}
    payload["report.json"] = canonical_bytes(report)
    for idx, snapshot in enumerate(snapshots):
        sid = snapshot.snapshot_id or f"snapshot-{idx + 1}"
        safe_sid = "".join(ch if (ch.isalnum() or ch in "-_.") else "_" for ch in sid) or f"snapshot-{idx + 1}"
        candidate = safe_sid
        suffix = 1
        while (
            f"snapshots/{candidate}.json" in payload
            or f"logs/{candidate}.raw.jsonl" in payload
            or f"logs/{candidate}.network.jsonl" in payload
            or f"logs/{candidate}.console.jsonl" in payload
        ):
            suffix += 1
            candidate = f"{safe_sid}-{suffix}"
        safe_sid = candidate
        payload[f"snapshots/{safe_sid}.json"] = canonical_bytes(snapshot.to_dict())
        if snapshot.raw_events:
            raw_lines = "\n".join(canonical_json(event) for event in snapshot.raw_events) + "\n"
            payload[f"logs/{safe_sid}.raw.jsonl"] = raw_lines.encode("utf-8")
        if snapshot.network:
            lines = "\n".join(canonical_json(record.to_dict()) for record in snapshot.network) + "\n"
            payload[f"logs/{safe_sid}.network.jsonl"] = lines.encode("utf-8")
        if snapshot.console:
            lines = "\n".join(canonical_json(record.to_dict()) for record in snapshot.console) + "\n"
            payload[f"logs/{safe_sid}.console.jsonl"] = lines.encode("utf-8")
    for rel_path, content in sorted((extra_files or {}).items()):
        clean = str(rel_path).replace("\\", "/")
        unsafe = _unsafe_zip_member(clean)
        if unsafe:
            raise ValueError(f"Unsafe extra bundle path ({unsafe}): {rel_path!r}")
        if clean in (MANIFEST_NAME, "README_AUDIT.txt") or clean in payload:
            raise ValueError(f"Extra bundle path conflicts with generated bundle file: {rel_path!r}")
        payload[clean] = bytes(content)

    redaction_info: dict[str, Any] = {}
    if snapshots:
        redaction_info = dict(snapshots[0].capture.get("redaction") or {})
    readme = _README_TEMPLATE.format(
        audit_id=str(audit_id).replace(chr(13), ' ').replace(chr(10), ' '),
        created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(created_at)),
    )
    payload["README_AUDIT.txt"] = readme.encode("utf-8")
    manifest = _build_manifest(
        payload,
        audit_id=audit_id,
        created_at=created_at,
        metadata=metadata,
        hmac_key=key_bytes,
        redaction=redaction_info,
    )

    tmp = target.with_suffix(target.suffix + f".{os.getpid()}.tmp")
    with zipfile.ZipFile(tmp, "w") as zf:
        for path in sorted(payload):
            _add_zip_entry(zf, path, payload[path], compress=compress)
        _add_zip_entry(zf, MANIFEST_NAME, canonical_bytes(manifest), compress=compress)
    os.replace(tmp, target)
    archive_sha256 = sha256_file(target)
    sidecar = Path(str(target) + ".sha256")
    sidecar.write_text(f"{archive_sha256}  {target.name}\n", encoding="utf-8")
    return {
        "ok": True,
        "path": str(target),
        "sidecar_path": str(sidecar),
        "audit_id": audit_id,
        "created_at": created_at,
        "archive_sha256": archive_sha256,
        "manifest_sha256": manifest["manifest_sha256"],
        "merkle_root_sha256": manifest["merkle_root_sha256"],
        "content_bundle_sha256": manifest["content_bundle_sha256"],
        "hmac_sha256": manifest.get("hmac_sha256", ""),
        "hmac_key_id": manifest.get("hmac_key_id", ""),
        "file_count": manifest["file_count"],
        "size_bytes": target.stat().st_size,
    }


def _unsafe_zip_member(name: str) -> str | None:
    if not name or "\x00" in name:
        return "empty/null zip member name"
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or ":" in normalized.split("/")[0]:
        return "absolute/drive path in zip member"
    segments = normalized.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        return "path traversal or non-canonical path in zip member"
    return None


def _read_member_bounded(zf: zipfile.ZipFile, name: str, max_bytes: int) -> bytes:
    """Read a ZIP member with a hard decompressed-size limit (guards against forged headers)."""
    limit = max(0, int(max_bytes))
    with zf.open(name, "r") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"ZIP member {name!r} exceeds the decompressed size limit.")
    return data


def read_bundle_member_safe(
    zf: zipfile.ZipFile,
    name: str,
    *,
    max_bytes: int = 64 * 1024 * 1024,
    max_compression_ratio: float = 200.0,
) -> bytes:
    """Validate and safely read a single ZIP member (guards against Zip-Slip, symlinks, encryption, bombs)."""
    unsafe = _unsafe_zip_member(name)
    if unsafe:
        raise ValueError(f"{unsafe}: {name!r}")
    info = zf.getinfo(name)
    mode = (info.external_attr >> 16) & 0o170000
    if mode == 0o120000:
        raise ValueError(f"Symlink member is not allowed: {name!r}")
    if int(info.flag_bits or 0) & 0x1:
        raise ValueError(f"Encrypted ZIP member is not allowed: {name!r}")
    member_size = max(0, int(info.file_size or 0))
    compress_size = max(0, int(info.compress_size or 0))
    limit = max(1024, int(max_bytes))
    if member_size > limit:
        raise ValueError(f"ZIP member exceeds single-member limit ({member_size} > {limit}): {name!r}")
    if member_size > 0:
        ratio_cap = max(1.0, float(max_compression_ratio))
        ratio = float("inf") if compress_size == 0 else member_size / compress_size
        if ratio > ratio_cap:
            raise ValueError(f"Suspicious compression ratio {ratio:.1f} > {ratio_cap:.1f}: {name!r}")
    return _read_member_bounded(zf, name, limit)


def verify_bundle(
    path: str | os.PathLike[str],
    *,
    expected_sha256: str | None = None,
    hmac_key: bytes | str | None = None,
    require_hmac: bool = False,
    max_members: int = 5000,
    max_total_uncompressed_bytes: int = 512 * 1024 * 1024,
    max_single_member_bytes: int = 64 * 1024 * 1024,
    max_compression_ratio: float = 200.0,
) -> dict[str, Any]:
    """Independently verify archive hash, manifest, file hashes, Merkle root, content hash and HMAC."""
    bundle_path = Path(path).expanduser()
    errors: list[str] = []
    result: dict[str, Any] = {
        "ok": False,
        "path": str(bundle_path),
        "errors": errors,
        "archive_sha256": "",
        "manifest_sha256": "",
        "merkle_root_sha256": "",
        "content_bundle_sha256": "",
        "hmac_status": "not_present",
        "hmac_key_id": "",
        "tampered_chunks": {},
        "files_checked": 0,
    }
    if not bundle_path.is_file():
        errors.append(f"Bundle not found: {bundle_path}")
        return result
    archive_sha256 = sha256_file(bundle_path)
    result["archive_sha256"] = archive_sha256
    if expected_sha256:
        if archive_sha256.casefold() != str(expected_sha256).strip().casefold():
            errors.append("Archive SHA-256 does not match expected_sha256.")
    sidecar = Path(str(bundle_path) + ".sha256")
    if sidecar.is_file():
        try:
            tokens = sidecar.read_text(encoding="utf-8").strip().split()
            sidecar_hash = tokens[0] if tokens else ""
            if sidecar_hash.casefold() != archive_sha256.casefold():
                errors.append("Archive SHA-256 does not match sidecar .sha256 file.")
            result["sidecar_verified"] = sidecar_hash.casefold() == archive_sha256.casefold()
        except Exception as exc:
            errors.append(f"Could not read sidecar checksum: {exc}")
    else:
        result["sidecar_verified"] = False

    try:
        with zipfile.ZipFile(bundle_path, "r") as zf:
            infos = zf.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                errors.append("Duplicate member names in bundle ZIP.")
            if len(infos) > max(1, int(max_members)):
                errors.append(f"Bundle has too many ZIP members ({len(infos)} > {max_members}).")
                return result
            total_uncompressed = sum(max(0, int(info.file_size or 0)) for info in infos)
            if total_uncompressed > max(1024, int(max_total_uncompressed_bytes)):
                errors.append(
                    f"Bundle uncompressed size exceeds limit ({total_uncompressed} > {max_total_uncompressed_bytes})."
                )
                return result
            for info in infos:
                unsafe = _unsafe_zip_member(info.filename)
                if unsafe:
                    errors.append(f"{unsafe}: {info.filename!r}")
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    errors.append(f"Symlink member is not allowed: {info.filename!r}")
                if int(info.flag_bits or 0) & 0x1:
                    errors.append(f"Encrypted ZIP member is not allowed: {info.filename!r}")
                member_size = max(0, int(info.file_size or 0))
                compress_size = max(0, int(info.compress_size or 0))
                if member_size > max(1024, int(max_single_member_bytes)):
                    errors.append(f"ZIP member exceeds single-member limit: {info.filename!r}")
                if member_size > 0:
                    ratio_cap = max(1.0, float(max_compression_ratio))
                    ratio = float("inf") if compress_size == 0 else member_size / compress_size
                    if ratio > ratio_cap:
                        errors.append(
                            f"Suspicious compression ratio {ratio:.1f} > {ratio_cap:.1f}: {info.filename!r}"
                        )
            if MANIFEST_NAME not in names:
                errors.append("manifest.json is missing.")
                return result
            if int(next(i.file_size for i in infos if i.filename == MANIFEST_NAME) or 0) > 10 * 1024 * 1024:
                errors.append("manifest.json exceeds 10 MiB safety limit.")
                return result
            try:
                manifest_bytes = _read_member_bounded(zf, MANIFEST_NAME, 10 * 1024 * 1024)
            except ValueError as exc:
                errors.append(str(exc))
                return result
            try:
                manifest = json.loads(manifest_bytes.decode("utf-8"))
            except Exception as exc:
                errors.append(f"Invalid manifest JSON: {exc}")
                return result
            if not isinstance(manifest, dict):
                errors.append("Manifest is not a JSON object.")
                return result
            if manifest.get("schema_version") != BUNDLE_SCHEMA_VERSION:
                errors.append(f"Unsupported bundle schema_version: {manifest.get('schema_version')!r}")
            if manifest.get("bundle_type") != "auditbrowser-cdp-audit-bundle":
                errors.append("Unexpected bundle_type in manifest.")
            core = _compute_manifest_core(manifest)
            expected_manifest_sha = sha256_bytes(canonical_bytes(core))
            manifest_sha = str(manifest.get("manifest_sha256") or "")
            result["manifest_sha256"] = manifest_sha
            if not hmac.compare_digest(expected_manifest_sha, manifest_sha):
                errors.append("Manifest SHA-256 mismatch (manifest content was altered).")
            files = manifest.get("files") if isinstance(manifest.get("files"), list) else []
            if int(manifest.get("file_count") or -1) != len(files):
                errors.append("Manifest file_count does not match files inventory.")
            inventory_by_path: dict[str, dict[str, Any]] = {}
            for entry in files:
                if not isinstance(entry, dict) or not entry.get("path"):
                    errors.append("Manifest contains an invalid file entry.")
                    continue
                path_str = str(entry["path"])
                if path_str == MANIFEST_NAME:
                    errors.append("Manifest files inventory must not include manifest.json itself.")
                unsafe_inventory = _unsafe_zip_member(path_str)
                if unsafe_inventory:
                    errors.append(f"Unsafe manifest path ({unsafe_inventory}): {path_str!r}")
                if path_str in inventory_by_path:
                    errors.append(f"Duplicate manifest path: {path_str}")
                inventory_by_path[path_str] = {
                    "path": path_str,
                    "size": int(entry.get("size") or 0),
                    "sha256": str(entry.get("sha256") or ""),
                }
            expected_zip_payload = set(inventory_by_path) | {MANIFEST_NAME}
            actual_names = set(names)
            if actual_names != expected_zip_payload:
                missing = sorted(expected_zip_payload - actual_names)
                extra = sorted(actual_names - expected_zip_payload)
                if missing:
                    errors.append(f"Files missing from ZIP: {missing[:10]}")
                if extra:
                    errors.append(f"Unexpected files in ZIP: {extra[:10]}")
            computed_files: list[dict[str, Any]] = []
            tampered_chunks: dict[str, list[int]] = {}
            manifest_chunks = manifest.get("file_chunks") if isinstance(manifest.get("file_chunks"), dict) else {}
            remaining_budget = max(1024, int(max_total_uncompressed_bytes)) - len(manifest_bytes)
            for path_str in sorted(inventory_by_path):
                if path_str not in names:
                    errors.append(f"Inventory file missing from ZIP: {path_str!r}")
                    continue
                try:
                    data = _read_member_bounded(zf, path_str, remaining_budget)
                except ValueError as exc:
                    errors.append(str(exc))
                    continue
                remaining_budget -= len(data)
                computed = {"path": path_str, "size": len(data), "sha256": sha256_bytes(data)}
                computed_files.append(computed)
                declared = inventory_by_path[path_str]
                if declared["size"] != computed["size"]:
                    errors.append(f"Size mismatch for {path_str}")
                if not hmac.compare_digest(declared["sha256"].casefold(), computed["sha256"]):
                    errors.append(f"SHA-256 mismatch for {path_str}")
                chunk_meta = manifest_chunks.get(path_str)
                if isinstance(chunk_meta, dict) and isinstance(chunk_meta.get("chunks_sha256"), list):
                    decl_chunk_size = max(1024, int(chunk_meta.get("chunk_size") or MERKLE_CHUNK_SIZE))
                    actual_chunks = compute_file_chunks(data, chunk_size=decl_chunk_size)["chunks_sha256"]
                    decl_chunks = [str(h).lower() for h in chunk_meta["chunks_sha256"]]
                    bad_indices: list[int] = []
                    for c_idx in range(max(len(actual_chunks), len(decl_chunks))):
                        a_h = actual_chunks[c_idx] if c_idx < len(actual_chunks) else ""
                        d_h = decl_chunks[c_idx] if c_idx < len(decl_chunks) else ""
                        if not (a_h and d_h and hmac.compare_digest(a_h, d_h)):
                            bad_indices.append(c_idx)
                    if bad_indices:
                        tampered_chunks[path_str] = bad_indices
                        errors.append(
                            f"Chunk SHA-256 mismatch for {path_str} at chunk(s) {bad_indices[:10]}"
                        )
            result["tampered_chunks"] = tampered_chunks
            recomputed_merkle = compute_merkle_root_sha256(computed_files)
            recomputed_content = compute_content_bundle_sha256(computed_files)
            result["merkle_root_sha256"] = recomputed_merkle
            result["content_bundle_sha256"] = recomputed_content
            if not hmac.compare_digest(recomputed_merkle, str(manifest.get("merkle_root_sha256") or "")):
                errors.append("Merkle root mismatch.")
            if not hmac.compare_digest(recomputed_content, str(manifest.get("content_bundle_sha256") or "")):
                errors.append("Content bundle SHA-256 mismatch.")
            result["files_checked"] = len(computed_files)
            result["audit_id"] = str(manifest.get("audit_id") or "")
            result["created_at"] = manifest.get("created_at")
            result["tool"] = manifest.get("tool")
            result["metadata"] = manifest.get("metadata") or {}
            if "hmac_sha256" in manifest:
                result["hmac_key_id"] = str(manifest.get("hmac_key_id") or "")
                if manifest.get("hmac_algorithm") != "HMAC-SHA256":
                    errors.append("HMAC manifest is missing hmac_algorithm='HMAC-SHA256'.")
                declared_hmac = str(manifest.get("hmac_sha256") or "")
                key_bytes = _as_key_bytes(hmac_key)
                if not key_bytes:
                    result["hmac_status"] = "key_missing"
                    if require_hmac:
                        errors.append("Bundle has HMAC-SHA256 but no HMAC key was supplied.")
                else:
                    expected_hmac = hmac.new(key_bytes, canonical_bytes(core), hashlib.sha256).hexdigest()
                    if hmac.compare_digest(expected_hmac, declared_hmac):
                        result["hmac_status"] = "verified"
                    else:
                        result["hmac_status"] = "failed"
                        errors.append("HMAC-SHA256 verification failed.")
            elif require_hmac:
                errors.append("HMAC-SHA256 is required but not present in manifest.")
    except zipfile.BadZipFile:
        errors.append("Not a valid ZIP archive.")
    except Exception as exc:
        errors.append(f"Verification error: {exc}")

    result["ok"] = not errors
    return result


def inspect_bundle(path: str | os.PathLike[str]) -> dict[str, Any]:
    bundle_path = Path(path).expanduser()
    if not bundle_path.is_file():
        return {"ok": False, "error": "Bundle not found", "path": str(bundle_path)}
    try:
        with zipfile.ZipFile(bundle_path, "r") as zf:
            info = zf.getinfo(MANIFEST_NAME)
            if int(info.file_size or 0) > 10 * 1024 * 1024:
                return {"ok": False, "error": "manifest.json exceeds 10 MiB safety limit.", "path": str(bundle_path)}
            manifest = json.loads(_read_member_bounded(zf, MANIFEST_NAME, 10 * 1024 * 1024).decode("utf-8"))
            names = zf.namelist()
        if not isinstance(manifest, dict):
            return {"ok": False, "error": "Manifest is not a JSON object.", "path": str(bundle_path)}
        return {
            "ok": True,
            "path": str(bundle_path),
            "archive_sha256": sha256_file(bundle_path),
            "audit_id": manifest.get("audit_id"),
            "created_at": manifest.get("created_at"),
            "created_at_iso": manifest.get("created_at_iso"),
            "tool": manifest.get("tool"),
            "file_count": manifest.get("file_count"),
            "files": manifest.get("files") or [],
            "merkle_root_sha256": manifest.get("merkle_root_sha256"),
            "content_bundle_sha256": manifest.get("content_bundle_sha256"),
            "manifest_sha256": manifest.get("manifest_sha256"),
            "hmac_present": "hmac_sha256" in manifest,
            "hmac_key_id": str(manifest.get("hmac_key_id") or ""),
            "chunked_merkle": isinstance(manifest.get("file_chunks"), dict),
            "zip_member_count": len(names),
            "metadata": manifest.get("metadata") or {},
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc), "path": str(bundle_path)}
