"""Passphrase-encrypted portable ShardVault cartridges."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .vault_engine import VaultError, VaultNotFoundError, sanitize_vault_name

MAGIC = b"SVCRT001"
FORMAT_VERSION = 1
ITERATIONS = 250_000
HEADER_STRUCT = struct.Struct(">8sBI16s12s")
HEADER_SIZE = HEADER_STRUCT.size


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise VaultError("Cartridge passphrase cannot be empty.")
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    ).derive(passphrase.encode("utf-8"))


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def export_cartridge(
    vault_dir: str | Path,
    vault_name: str,
    passphrase: str,
) -> bytes:
    """Bundle a shard and its pre-built vector database into an encrypted cartridge."""
    directory = Path(vault_dir)
    clean = sanitize_vault_name(vault_name)
    shard_path = directory / f"{clean}.svault"
    legacy_path = directory / f"{clean}.qvault"
    vector_path = directory / f"{clean}.vec.db"
    source_path = shard_path if shard_path.is_file() else legacy_path
    if not source_path.is_file():
        raise VaultNotFoundError(f"Vault {clean!r} does not exist.")

    payload = {
        "format": "shardvault-cartridge",
        "version": 1,
        "vault": clean,
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "svault_b64": base64.b64encode(source_path.read_bytes()).decode(),
        "vec_db_b64": (
            base64.b64encode(vector_path.read_bytes()).decode()
            if vector_path.is_file()
            else ""
        ),
        "metadata": {
            "source_format": source_path.suffix,
            "sha256_svault": hashlib.sha256(source_path.read_bytes()).hexdigest(),
        },
    }
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    header = HEADER_STRUCT.pack(MAGIC, FORMAT_VERSION, ITERATIONS, salt, nonce)
    ciphertext = AESGCM(_derive_key(passphrase, salt)).encrypt(
        nonce, raw, associated_data=header
    )
    return header + ciphertext


def import_cartridge(
    vault_dir: str | Path,
    cartridge_data: bytes,
    passphrase: str,
) -> dict[str, Any]:
    """Decrypt and restore a cartridge's .svault and .vec.db without re-embedding."""
    if len(cartridge_data) < HEADER_SIZE + 16:
        raise VaultError("Invalid or truncated cartridge.")
    header = cartridge_data[:HEADER_SIZE]
    magic, version, iterations, salt, nonce = HEADER_STRUCT.unpack(header)
    if magic != MAGIC or version != FORMAT_VERSION:
        raise VaultError("Unsupported cartridge format.")
    if iterations != ITERATIONS:
        raise VaultError("Unsupported cartridge KDF configuration.")

    try:
        raw = AESGCM(_derive_key(passphrase, salt)).decrypt(
            nonce,
            cartridge_data[HEADER_SIZE:],
            associated_data=header,
        )
    except InvalidTag as exc:
        raise VaultError("Cartridge passphrase is incorrect or data is corrupted.") from exc

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("Corrupted cartridge payload.") from exc
    if payload.get("format") != "shardvault-cartridge":
        raise VaultError("Invalid cartridge payload.")

    clean = sanitize_vault_name(str(payload.get("vault", "")))
    try:
        shard_bytes = base64.b64decode(payload["svault_b64"], validate=True)
        vector_bytes = (
            base64.b64decode(payload["vec_db_b64"], validate=True)
            if payload.get("vec_db_b64")
            else None
        )
    except (KeyError, ValueError) as exc:
        raise VaultError("Corrupted cartridge contents.") from exc

    directory = Path(vault_dir)
    directory.mkdir(parents=True, exist_ok=True)
    _atomic_write(directory / f"{clean}.svault", shard_bytes)
    if vector_bytes is not None:
        _atomic_write(directory / f"{clean}.vec.db", vector_bytes)
    return {
        "vault": clean,
        "status": "imported",
        "restored_vector_index": vector_bytes is not None,
        "timestamp_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
