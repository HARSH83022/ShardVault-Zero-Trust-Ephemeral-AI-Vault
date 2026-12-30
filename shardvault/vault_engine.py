"""Core encrypted, compressed, deduplicated, lazy-loaded vault engine.

Binary format for each isolated ``.svault`` shard:
    [8 bytes]  Magic header: b"SVAULT01"
    [1 byte]   Format version (1)
    [4 bytes]  PBKDF2 iteration count (big-endian uint32, default 100_000)
    [16 bytes] Random PBKDF2 salt
    [12 bytes] Random AES-256-GCM nonce (freshly generated on every write)
    [N bytes]  AES-256-GCM ciphertext + 16-byte authentication tag
               (plaintext is UTF-8 JSON compressed with Zstandard level 10;
                the 41-byte header is authenticated via AAD)
"""

from __future__ import annotations

import gc
import hashlib
import json
import os
import re
import struct
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import zstandard as zstd
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"SVAULT01"
LEGACY_MAGIC = b"QVAULT01"
FORMAT_VERSION = 1
HEADER_STRUCT = struct.Struct(">8sBI16s12s")  # 41 bytes total
HEADER_SIZE = HEADER_STRUCT.size
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
DEFAULT_ITERATIONS = 100_000
DEFAULT_ZSTD_LEVEL = 10
SCHEMA_VERSION = 1

VAULT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
DEFAULT_VAULTS: tuple[str, ...] = ("code", "notes", "finance", "tasks", "personal")


class VaultError(Exception):
    """Base exception for ShardVault operations."""


class VaultAuthError(VaultError):
    """Raised when decryption fails due to an invalid key or tampered file."""


class VaultNotFoundError(VaultError):
    """Raised when a requested vault shard does not exist."""


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_iso_timestamp(value: str) -> datetime:
    """Parse an ISO UTC timestamp and reject naive/non-UTC values."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise VaultError("expires_at must include a UTC timezone.")
    return parsed.astimezone(timezone.utc)


def is_expired(item: dict[str, Any], now: datetime | None = None) -> bool:
    """Return whether an item has reached its ISO UTC expiry timestamp."""
    expires_at = item.get("expires_at")
    if not expires_at:
        return False
    try:
        expiry = parse_iso_timestamp(str(expires_at))
    except (TypeError, ValueError, VaultError):
        return False
    return expiry <= (now or datetime.now(timezone.utc))


def sanitize_vault_name(name: str) -> str:
    """Validate and normalize a vault shard name to prevent path traversal."""
    normalized = name.strip().lower()
    for suffix in (".svault", ".qvault"):
        if normalized.endswith(suffix):
            normalized = normalized[: -len(suffix)]
            break
    if not VAULT_NAME_RE.match(normalized):
        raise VaultError(
            f"Invalid vault name {name!r}. Use 1-48 lowercase letters, digits, hyphens, or underscores."
        )
    return normalized


def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """Derive a 256-bit AES key from a master password using PBKDF2-HMAC-SHA256."""
    if not password:
        raise VaultAuthError("Master password cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def content_hash(text: str) -> str:
    """Compute SHA-256 hex digest of normalized item content for deduplication."""
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def _encrypt_payload(
    raw_json: bytes,
    password: str,
    zstd_level: int = DEFAULT_ZSTD_LEVEL,
    iterations: int = DEFAULT_ITERATIONS,
) -> tuple[bytes, int]:
    """Compress JSON with Zstandard and encrypt with AES-256-GCM.

    Returns (sealed_blob, compressed_size_bytes).
    """
    compressor = zstd.ZstdCompressor(level=zstd_level)
    compressed = compressor.compress(raw_json)
    compressed_len = len(compressed)

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    header = HEADER_STRUCT.pack(MAGIC, FORMAT_VERSION, iterations, salt, nonce)
    key = derive_key(password, salt, iterations)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, compressed, associated_data=header)

    del key, aesgcm, compressed
    return header + ciphertext, compressed_len


def _decrypt_payload(blob: bytes, password: str) -> tuple[bytes, int]:
    """Verify header, decrypt AES-256-GCM ciphertext, and decompress Zstandard bytes.

    Returns (raw_json_bytes, compressed_size_bytes).
    """
    if len(blob) < HEADER_SIZE + 16:
        raise VaultAuthError("Corrupted vault file: payload is truncated.")

    header = blob[:HEADER_SIZE]
    ciphertext = blob[HEADER_SIZE:]
    magic, version, iterations, salt, nonce = HEADER_STRUCT.unpack(header)

    if magic not in {MAGIC, LEGACY_MAGIC}:
        raise VaultError("Not a valid ShardVault (.svault or .qvault) file.")
    if version != FORMAT_VERSION:
        raise VaultError(f"Unsupported ShardVault format version: {version}.")
    if iterations < 10_000 or iterations > 5_000_000:
        raise VaultError(f"Invalid KDF iteration count in vault header: {iterations}.")

    key = derive_key(password, salt, iterations)
    aesgcm = AESGCM(key)
    try:
        compressed = aesgcm.decrypt(nonce, ciphertext, associated_data=header)
    except InvalidTag as exc:
        raise VaultAuthError("Decryption failed: wrong master password or corrupted vault.") from exc
    finally:
        del key, aesgcm

    compressed_len = len(compressed)
    decompressor = zstd.ZstdDecompressor()
    try:
        raw_json = decompressor.decompress(compressed)
    except zstd.ZstdError as exc:
        raise VaultError(f"Decompression failed: {exc}") from exc
    finally:
        del compressed

    return raw_json, compressed_len


def _atomic_write(path: Path, data: bytes) -> None:
    """Write bytes atomically using a temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with open(tmp_path, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)


def _secure_unlink(path: Path) -> None:
    """Overwrite every byte with os.urandom data before unlinking."""
    try:
        size = path.stat().st_size
        with open(path, "r+b") as handle:
            offset = 0
            while offset < size:
                chunk_size = min(65536, size - offset)
                handle.seek(offset)
                handle.write(os.urandom(chunk_size))
                offset += chunk_size
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        pass
    path.unlink(missing_ok=True)


class ShardVault:
    """Isolated, single-shard encrypted vault with strict lazy loading.

    Decrypted data is never retained on the instance between operations.
    """

    def __init__(
        self,
        name: str,
        master_password: str,
        vault_dir: str | Path = "vaults",
        zstd_level: int = DEFAULT_ZSTD_LEVEL,
        iterations: int = DEFAULT_ITERATIONS,
    ) -> None:
        if not master_password:
            raise VaultAuthError("Master password cannot be empty.")
        self.name = sanitize_vault_name(name)
        self.vault_dir = Path(vault_dir)
        self.path = self.vault_dir / f"{self.name}.svault"
        self.legacy_path = self.vault_dir / f"{self.name}.qvault"
        self._password = master_password
        self._zstd_level = zstd_level
        self._iterations = iterations
        self._lock = threading.RLock()
        self._resident_payload: dict[str, Any] | None = None

    @property
    def exists(self) -> bool:
        return self.path.is_file() or self.legacy_path.is_file()

    def _resolve_path(self) -> Path:
        """Return the primary shard path, falling back to a legacy .qvault file."""
        if self.path.is_file():
            return self.path
        if self.legacy_path.is_file():
            return self.legacy_path
        return self.path

    @property
    def is_loaded(self) -> bool:
        """True only while an operation actively holds decrypted data in memory."""
        return self._resident_payload is not None

    def unload(self) -> None:
        """Explicitly dereference any transient decrypted payload."""
        if self._resident_payload is not None:
            self._resident_payload.clear()
            self._resident_payload = None

    def _empty_payload(self) -> dict[str, Any]:
        now = utc_now_iso()
        return {
            "schema": SCHEMA_VERSION,
            "vault": self.name,
            "created_at": now,
            "updated_at": now,
            "items": [],
        }

    def _load_payload(self) -> tuple[dict[str, Any], int, int]:
        """Decrypt the vault shard into memory for a single operation.

        Returns (payload_dict, raw_json_bytes, compressed_bytes).
        """
        if not self.exists:
            payload = self._empty_payload()
            raw_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self._resident_payload = payload
            return payload, len(raw_bytes), 0

        blob = self._resolve_path().read_bytes()
        raw_json, compressed_len = _decrypt_payload(blob, self._password)
        raw_len = len(raw_json)
        try:
            payload = json.loads(raw_json.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultError(f"Corrupted JSON inside vault {self.name!r}: {exc}") from exc
        finally:
            del raw_json, blob

        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise VaultError(f"Invalid schema inside vault {self.name!r}.")

        self._resident_payload = payload
        return payload, raw_len, compressed_len

    def _save_payload(self, payload: dict[str, Any]) -> tuple[int, int, int]:
        """Compress and encrypt payload to disk with a fresh salt and 12-byte nonce.

        Returns (raw_json_bytes, compressed_bytes, encrypted_file_bytes).
        """
        payload["updated_at"] = utc_now_iso()
        raw_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        raw_len = len(raw_json)
        blob, compressed_len = _encrypt_payload(
            raw_json,
            self._password,
            zstd_level=self._zstd_level,
            iterations=self._iterations,
        )
        del raw_json
        _atomic_write(self.path, blob)
        encrypted_len = len(blob)
        del blob
        return raw_len, compressed_len, encrypted_len

    def ensure_created(self) -> dict[str, Any]:
        """Create an empty encrypted `.svault` shard if it does not yet exist."""
        with self._lock:
            if not self.exists:
                payload = self._empty_payload()
                self._resident_payload = payload
                try:
                    self._save_payload(payload)
                finally:
                    self.unload()
            return self.stats()

    def add(
        self,
        content: str,
        tags: list[str] | None = None,
        source: str = "manual",
        expires_at: str | None = None,
        burn_after_read: bool = False,
    ) -> dict[str, Any]:
        """Add an entry to this vault with automatic SHA-256 deduplication."""
        cleaned = content.strip()
        if not cleaned:
            raise VaultError("Cannot store empty content.")

        digest = content_hash(cleaned)
        item_tags = sorted({t.strip().lower() for t in (tags or []) if t.strip()})
        expiry_value = expires_at.strip() if isinstance(expires_at, str) else None
        if expiry_value:
            parse_iso_timestamp(expiry_value)

        with self._lock:
            try:
                payload, _, _ = self._load_payload()
                for existing in payload["items"]:
                    if existing.get("hash") == digest:
                        return {
                            "vault": self.name,
                            "added": False,
                            "status": "duplicate",
                            "item": dict(existing),
                        }

                entry = {
                    "id": digest[:12],
                    "hash": digest,
                    "content": cleaned,
                    "tags": item_tags,
                    "source": source,
                    "created_at": utc_now_iso(),
                    "expires_at": expiry_value,
                    "burn_after_read": bool(burn_after_read),
                }
                payload["items"].append(entry)
                raw_len, compressed_len, encrypted_len = self._save_payload(payload)
                return {
                    "vault": self.name,
                    "added": True,
                    "status": "added",
                    "item": dict(entry),
                    "raw_bytes": raw_len,
                    "compressed_bytes": compressed_len,
                    "encrypted_bytes": encrypted_len,
                }
            finally:
                self.unload()

    def get_all(self) -> list[dict[str, Any]]:
        """Return copies of all items, then immediately unload the vault from memory."""
        items, _ = self.read_all()
        return items

    def read_all(self) -> tuple[list[dict[str, Any]], list[str]]:
        """Read all items and consume expired/burn-after-read entries."""
        with self._lock:
            if not self.exists:
                return [], []
            try:
                payload, _, _ = self._load_payload()
                items = [dict(item) for item in payload["items"]]
                removed = self._remove_consumed(payload)
                if removed:
                    self._save_payload(payload)
                return [
                    item for item in items if not is_expired(item)
                ], removed
            finally:
                self.unload()

    def search(self, query: str) -> list[dict[str, Any]]:
        """Case-insensitive keyword search inside this vault shard."""
        results, _ = self.search_with_consumed(query)
        return results

    def search_with_consumed(self, query: str) -> tuple[list[dict[str, Any]], list[str]]:
        """Search and consume expired/burn-after-read entries."""
        q = query.strip().lower()
        with self._lock:
            if not self.exists:
                return [], []
            try:
                payload, _, _ = self._load_payload()
                original_items = [dict(item) for item in payload["items"]]
                removed = self._remove_consumed(payload)
                readable_items = [
                    item
                    for item in original_items
                    if not is_expired(item)
                ]
                if not q:
                    results = [dict(item) for item in readable_items]
                else:
                    terms = [t for t in q.split() if t]
                    results = []
                    for item in readable_items:
                        haystack = " ".join(
                            [
                                item.get("content", ""),
                                item.get("id", ""),
                                " ".join(item.get("tags", [])),
                            ]
                        ).lower()
                        if all(term in haystack for term in terms):
                            results.append(dict(item))
                if removed:
                    self._save_payload(payload)
                return results, removed
            finally:
                self.unload()

    def _remove_consumed(self, payload: dict[str, Any]) -> list[str]:
        """Remove expired entries and mark burn-after-read entries for deletion."""
        now = datetime.now(timezone.utc)
        removed: list[str] = []
        retained: list[dict[str, Any]] = []
        for item in payload["items"]:
            if is_expired(item, now) or item.get("burn_after_read") is True:
                removed.append(str(item.get("id", "")))
            else:
                retained.append(item)
        payload["items"] = retained
        return removed

    def purge_expired(self) -> list[str]:
        """Remove expired items and return their short IDs."""
        with self._lock:
            if not self.exists:
                return []
            try:
                payload, _, _ = self._load_payload()
                now = datetime.now(timezone.utc)
                removed = [
                    str(item.get("id", ""))
                    for item in payload["items"]
                    if is_expired(item, now)
                ]
                if removed:
                    payload["items"] = [
                        item for item in payload["items"] if not is_expired(item, now)
                    ]
                    self._save_payload(payload)
                return removed
            finally:
                self.unload()

    def cryptographic_forget(self) -> dict[str, Any]:
        """Overwrite and unlink this shard, returning a cryptographic receipt."""
        with self._lock:
            if not self.exists:
                raise VaultNotFoundError(f"Vault {self.name!r} does not exist.")
            source_path = self._resolve_path()
            before = source_path.read_bytes()
            digest = hashlib.sha256(before).hexdigest()
            del before
            self.unload()
            for shard_path in (self.path, self.legacy_path):
                if shard_path.is_file():
                    _secure_unlink(shard_path)
            gc.collect()
            return {
                "vault": self.name,
                "timestamp_utc": utc_now_iso(),
                "sha256_before_wipe": digest,
                "status": "cryptographically_forgotten",
            }

    def delete_item(self, item_id: str) -> bool:
        """Delete an item by its short ID or full SHA-256 hash."""
        target = item_id.strip().lower()
        with self._lock:
            if not self.exists:
                return False
            try:
                payload, _, _ = self._load_payload()
                before = len(payload["items"])
                payload["items"] = [
                    item
                    for item in payload["items"]
                    if item.get("id", "").lower() != target and item.get("hash", "").lower() != target
                ]
                if len(payload["items"]) == before:
                    return False
                self._save_payload(payload)
                return True
            finally:
                self.unload()

    def export_data(self) -> dict[str, Any]:
        """Return the full decrypted vault structure for safe user export."""
        with self._lock:
            if not self.exists:
                raise VaultNotFoundError(f"Vault {self.name!r} does not exist.")
            try:
                payload, _, _ = self._load_payload()
                return {
                    "vault": self.name,
                    "schema": payload.get("schema", SCHEMA_VERSION),
                    "created_at": payload.get("created_at"),
                    "updated_at": payload.get("updated_at"),
                    "exported_at": utc_now_iso(),
                    "items": [dict(item) for item in payload["items"]],
                }
            finally:
                self.unload()

    def stats(self) -> dict[str, Any]:
        """Return storage, item count, and compression metrics for this vault."""
        with self._lock:
            if not self.exists:
                return {
                    "vault": self.name,
                    "exists": False,
                    "item_count": 0,
                    "raw_bytes": 0,
                    "raw_content_bytes": 0,
                    "compressed_bytes": 0,
                    "encrypted_bytes": 0,
                    "ephemeral_active": 0,
                    "compression_ratio": 0.0,
                    "space_saved_pct": 0.0,
                    "updated_at": None,
                    "file_path": str(self.path),
                }

            source_path = self._resolve_path()
            encrypted_len = source_path.stat().st_size
            try:
                payload, raw_len, compressed_len = self._load_payload()
                item_count = len(payload["items"])
                ephemeral_active = sum(
                    1
                    for item in payload["items"]
                    if item.get("burn_after_read") is True
                    or item.get("expires_at")
                )
                raw_content_bytes = sum(
                    len(item.get("content", "").encode("utf-8")) for item in payload["items"]
                )
                updated_at = payload.get("updated_at")
            finally:
                self.unload()

            ratio = round(raw_len / encrypted_len, 2) if encrypted_len > 0 else 0.0
            saved_pct = round((1.0 - (encrypted_len / raw_len)) * 100.0, 2) if raw_len > 0 else 0.0

            return {
                "vault": self.name,
                "exists": True,
                "item_count": item_count,
                "raw_bytes": raw_len,
                "raw_content_bytes": raw_content_bytes,
                "compressed_bytes": compressed_len,
                "encrypted_bytes": encrypted_len,
                "ephemeral_active": ephemeral_active,
                "compression_ratio": ratio,
                "space_saved_pct": saved_pct,
                "updated_at": updated_at,
                "file_path": str(source_path),
            }

    def wipe(self) -> bool:
        """Securely delete the `.svault` shard file from disk."""
        with self._lock:
            self.unload()
            if not self.exists:
                return False
            for shard_path in (self.path, self.legacy_path):
                if not shard_path.is_file():
                    continue
                try:
                    size = shard_path.stat().st_size
                    if size > 0:
                        with open(shard_path, "r+b") as handle:
                            handle.write(os.urandom(min(size, 65536)))
                            handle.flush()
                            os.fsync(handle.fileno())
                except OSError:
                    pass
                shard_path.unlink()
            gc.collect()
            return True


class VaultManager:
    """Coordinates isolated `.svault` shards using a session-scoped master password."""

    def __init__(
        self,
        master_password: str,
        vault_dir: str | Path = "vaults",
        zstd_level: int = DEFAULT_ZSTD_LEVEL,
        iterations: int = DEFAULT_ITERATIONS,
    ) -> None:
        if not master_password:
            raise VaultAuthError("Master password cannot be empty.")
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self._password = master_password
        self._zstd_level = zstd_level
        self._iterations = iterations
        self._lock = threading.RLock()

    def vault_files(self) -> list[Path]:
        """List all existing `.svault` and legacy `.qvault` shard files on disk."""
        if not self.vault_dir.exists():
            return []
        paths: dict[str, Path] = {}
        for path in self.vault_dir.iterdir():
            if not path.is_file() or path.suffix not in {".svault", ".qvault"}:
                continue
            existing = paths.get(path.stem)
            if existing is None or path.suffix == ".svault":
                paths[path.stem] = path
        return sorted(paths.values(), key=lambda p: p.stem)

    def list_vault_names(self) -> list[str]:
        """Return sorted list of existing vault shard names."""
        names: list[str] = []
        for path in self.vault_files():
            try:
                names.append(sanitize_vault_name(path.stem))
            except VaultError:
                continue
        return sorted(names)

    def get_vault(self, name: str) -> ShardVault:
        """Instantiate a lazy-loaded ShardVault handle for a shard."""
        clean = sanitize_vault_name(name)
        return ShardVault(
            name=clean,
            master_password=self._password,
            vault_dir=self.vault_dir,
            zstd_level=self._zstd_level,
            iterations=self._iterations,
        )

    def verify_password(self) -> bool:
        """Verify the master password against an existing shard if any exist."""
        files = self.vault_files()
        if not files:
            return True
        name = sanitize_vault_name(files[0].stem)
        vault = self.get_vault(name)
        vault.stats()  # decrypts, verifies tag, and immediately unloads
        return True

    def create_vault(self, name: str) -> dict[str, Any]:
        """Explicitly create a new empty isolated `.svault` shard."""
        with self._lock:
            vault = self.get_vault(name)
            return vault.ensure_created()

    def delete_vault(self, name: str) -> bool:
        """Safely wipe and remove a `.svault` shard."""
        with self._lock:
            vault = self.get_vault(name)
            return vault.wipe()

    def cryptographic_forget(self, name: str) -> dict[str, Any]:
        """Cryptographically forget one shard and return its receipt."""
        with self._lock:
            vault = self.get_vault(name)
            return vault.cryptographic_forget()

    def all_stats(self) -> dict[str, Any]:
        """Aggregate metrics across all existing `.svault` shards."""
        vault_stats: list[dict[str, Any]] = []
        total_items = 0
        total_raw = 0
        total_content = 0
        total_compressed = 0
        total_encrypted = 0
        total_ephemeral = 0

        for name in self.list_vault_names():
            st = self.get_vault(name).stats()
            vault_stats.append(st)
            total_items += st["item_count"]
            total_raw += st["raw_bytes"]
            total_content += st["raw_content_bytes"]
            total_compressed += st["compressed_bytes"]
            total_encrypted += st["encrypted_bytes"]
            total_ephemeral += st["ephemeral_active"]

        ratio = round(total_raw / total_encrypted, 2) if total_encrypted > 0 else 0.0
        saved_pct = (
            round((1.0 - (total_encrypted / total_raw)) * 100.0, 2)
            if total_raw > 0
            else 0.0
        )
        return {
            "total_vaults": len(vault_stats),
            "total_items": total_items,
            "total_raw_bytes": total_raw,
            "total_raw_content_bytes": total_content,
            "total_compressed_bytes": total_compressed,
            "total_encrypted_bytes": total_encrypted,
            "ephemeral_active": total_ephemeral,
            "compression_ratio": ratio,
            "space_saved_pct": saved_pct,
            "vaults": vault_stats,
        }
