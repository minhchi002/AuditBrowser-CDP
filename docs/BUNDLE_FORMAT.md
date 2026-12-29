# Audit Bundle Format & Independent Verification

An AuditBrowser CDP bundle is a deterministic ZIP archive with `.abzip` (or `.zip`) extension.

## Contents

| Path | Description |
|---|---|
| `manifest.json` | Canonical manifest: file inventory, hashes, Merkle root, optional HMAC |
| `report.json` | Canonical comparison report (`comparison` or `multi_tab_comparison`) |
| `snapshots/<snapshot_id>.json` | Normalized tab snapshot |
| `logs/<snapshot_id>.raw.jsonl` | Sanitized raw CDP events (one JSON object per line) |
| `logs/<snapshot_id>.network.jsonl` | Normalized network records |
| `logs/<snapshot_id>.console.jsonl` | Normalized console/log records |
| `README_AUDIT.txt` | Human-readable verification instructions |

ZIP entries are written in sorted order with fixed timestamps (`1980-01-01T00:00:00`) and fixed permissions (`0644`), so identical inputs produce an identical archive SHA-256.

## Hash chain

1. For each payload file (everything except `manifest.json`): `size` and `SHA-256` are computed.
2. `files` inventory is sorted by `path`.
3. `content_bundle_sha256 = SHA-256(canonical_json(files_inventory))`.
4. `merkle_root_sha256` is computed from sorted file SHA-256 digests:
   - leaf: `SHA-256(b"AUDITBROWSER-CDP-LEAF-V1\x00" + raw_file_digest)`
   - node: `SHA-256(b"AUDITBROWSER-CDP-NODE-V1\x00" + left_digest + right_digest)`
   - odd node count: last node is duplicated
   - empty bundle: `SHA-256(b"AUDITBROWSER-CDP-LEAF-V1\x00")`
5. `manifest_core` = manifest without `manifest_sha256`, `hmac_sha256`, `hmac_algorithm`, `hmac_key_id`.
6. `manifest_sha256 = SHA-256(canonical_json(manifest_core))` where canonical JSON uses sorted keys, UTF-8, separators `(",", ":")`, `ensure_ascii=False`.
7. Optional: `hmac_sha256 = HMAC-SHA256(key, canonical_json(manifest_core))`, paired with `hmac_key_id = SHA-256(b"AUDITBROWSER-CDP-HMAC-KEY-ID-V1\x00" + key)[:16]`.
8. `file_chunks` stores fixed-size (`65536` byte) SHA-256 digests per payload file so corruption pinpoints exact chunk indices while `files` remains the exact 3-key inventory (`path`, `size`, `sha256`) used for `content_bundle_sha256` and the Merkle tree.
9. The archive is written with `manifest.json` last. The SHA-256 of the final ZIP bytes is written to `<bundle>.sha256` as `<hex>  <filename>`.

## Determinism

For the same report, snapshots, `audit_id`, `created_at`, metadata, HMAC key, and `extra_files`, the archive bytes and SHA-256 are identical regardless of the output directory or bundle filename (the README inside does not embed the output filename).

## Verification hardening (`verify-bundle`)

- Rejects duplicate member names, path traversal / absolute paths / drive paths / `.` or empty segments, symlink entries (`0o120000`), and encrypted members.
- Rejects ZIP archives above the member limit (default 5000), single-member size limit (default 64 MiB), total decompressed-size limit (default 512 MiB), or compression ratio limit (default 200:1), and uses bounded decompression reads so forged central-directory sizes cannot bypass the budget.
- Caps `manifest.json` at 10 MiB, requires the expected schema/bundle type, and rejects manifest inventories that include `manifest.json` itself or unsafe paths.
- Verifies all inventory files exist in the archive, byte sizes and SHA-256 match, then recomputes content bundle SHA-256 and Merkle root.
- `manifest_sha256` and optional `HMAC-SHA256` are computed over `manifest_core` (manifest without `manifest_sha256`, `hmac_sha256`, `hmac_algorithm`, `hmac_key_id`).
- When `file_chunks` is present in `manifest.json`, `verify-bundle` also validates every 64 KiB chunk digest and reports exact `tampered_chunks` indices.
- Single-file Merkle inclusion proofs can be exported and verified offline with `auditbrowser merkle-proof` and `auditbrowser verify-proof`.
- Continuous integrity monitoring (tamper, silent replacement, sidecar tamper/delete, bundle deletion) is supported via `auditbrowser watch-bundles`.

## Independent verification without AuditBrowser CDP

The following standard-library snippet verifies payload files, manifest hash, content hash, and Merkle root. It does not require the package.

```python
import hashlib, hmac, json, pathlib, zipfile

LEAF = b"AUDITBROWSER-CDP-LEAF-V1\x00"
NODE = b"AUDITBROWSER-CDP-NODE-V1\x00"

def cjson(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def merkle(files):
    leaves = [hashlib.sha256(LEAF + bytes.fromhex(f["sha256"])).digest() for f in sorted(files, key=lambda x: x["path"])]
    if not leaves:
        return sha(LEAF)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [hashlib.sha256(NODE + leaves[i] + leaves[i+1]).digest() for i in range(0, len(leaves), 2)]
    return leaves[0].hex()

def verify(bundle_path: str):
    path = pathlib.Path(bundle_path)
    archive_sha = sha(path.read_bytes())
    with zipfile.ZipFile(path) as zf:
        manifest_bytes = zf.read("manifest.json")
        manifest = json.loads(manifest_bytes)
        core = {k: v for k, v in manifest.items() if k not in ("manifest_sha256", "hmac_sha256", "hmac_algorithm", "hmac_key_id")}
        assert sha(cjson(core)) == manifest["manifest_sha256"]
        files = sorted(manifest["files"], key=lambda x: x["path"])
        for item in files:
            data = zf.read(item["path"])
            assert len(data) == item["size"]
            assert sha(data) == item["sha256"]
        assert sha(cjson(files)) == manifest["content_bundle_sha256"]
        assert merkle(files) == manifest["merkle_root_sha256"]
    print("archive_sha256:", archive_sha)
    print("manifest_sha256:", manifest["manifest_sha256"])
    print("merkle_root_sha256:", manifest["merkle_root_sha256"])
    print("integrity OK")

verify("out/audit.abzip")
```

For HMAC authenticity, compute `HMAC-SHA256(key, cjson(core))` and compare with `manifest["hmac_sha256"]` using `hmac.compare_digest`.

Note: `manifest_sha256` and `hmac_sha256` are computed over `manifest_core` (the manifest with those two fields, `hmac_algorithm`, and `hmac_key_id` removed), matching `auditbrowser verify-bundle`.
