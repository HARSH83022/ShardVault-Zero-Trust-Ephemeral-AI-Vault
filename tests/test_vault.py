"""Automated pytest suite for ShardVault engine, AI router, and REST API."""

from __future__ import annotations

import os
import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader, PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from shardvault import ShardVault
from shardvault.ai_router import AIRouter
from shardvault.server import create_app
from shardvault.vector_store import VectorStore
from shardvault.watcher import InboxWatcher, extract_text
from shardvault.vault_engine import (
    HEADER_SIZE,
    HEADER_STRUCT,
    LEGACY_MAGIC,
    MAGIC,
    VaultAuthError,
    VaultError,
    VaultManager,
    sanitize_vault_name,
)

PASSWORD = "Correct-Horse-Battery-Staple-99!"


def test_sanitize_vault_name_rejects_traversal() -> None:
    assert sanitize_vault_name("Code") == "code"
    assert sanitize_vault_name("my_vault-1.qvault") == "my_vault-1"
    assert sanitize_vault_name("my_vault-1.svault") == "my_vault-1"
    for bad in ("../secret", "a/b", "a\\b", "", "has space", "a" * 50, ".hidden"):
        with pytest.raises(VaultError):
            sanitize_vault_name(bad)


def test_encryption_roundtrip_and_unique_nonces(tmp_path: Path) -> None:
    vault = ShardVault("notes", PASSWORD, vault_dir=tmp_path)
    assert not vault.exists
    assert not vault.is_loaded

    res1 = vault.add("First encrypted secret note about offline AI systems.")
    assert res1["added"] is True
    assert not vault.is_loaded  # strict lazy unload after write

    blob1 = vault.path.read_bytes()
    assert b"First encrypted secret note" not in blob1  # plaintext never on disk
    _, _, _, salt1, nonce1 = HEADER_STRUCT.unpack(blob1[:HEADER_SIZE])

    res2 = vault.add("Second encrypted secret note about AES-256-GCM nonces.")
    assert res2["added"] is True
    assert not vault.is_loaded

    blob2 = vault.path.read_bytes()
    _, _, _, salt2, nonce2 = HEADER_STRUCT.unpack(blob2[:HEADER_SIZE])
    assert nonce1 != nonce2, "Every write must use a fresh 12-byte random nonce"
    assert salt1 != salt2, "Every write must use a fresh 16-byte random salt"

    items = vault.get_all()
    assert len(items) == 2
    assert items[0]["content"].startswith("First encrypted")
    assert not vault.is_loaded  # strict lazy unload after read


def test_wrong_password_rejected(tmp_path: Path) -> None:
    vault = ShardVault("finance", PASSWORD, vault_dir=tmp_path)
    vault.add("Quarterly tax estimate $1,250.00 due April 15.")

    wrong = ShardVault("finance", "wrong-password-123", vault_dir=tmp_path)
    with pytest.raises(VaultAuthError):
        wrong.get_all()
    assert not wrong.is_loaded

    with pytest.raises(VaultAuthError):
        wrong.add("Should fail before writing.")
    assert not wrong.is_loaded


def test_tampered_ciphertext_or_header_rejected(tmp_path: Path) -> None:
    vault = ShardVault("code", PASSWORD, vault_dir=tmp_path)
    vault.add("def hello(): return 'world'")
    data = bytearray(vault.path.read_bytes())
    data[-1] ^= 0xFF  # flip last tag bit
    vault.path.write_bytes(bytes(data))

    with pytest.raises(VaultAuthError):
        vault.get_all()


def test_sha256_deduplication(tmp_path: Path) -> None:
    vault = ShardVault("tasks", PASSWORD, vault_dir=tmp_path)
    first = vault.add("  Submit quarterly report by Friday  ")
    second = vault.add("Submit quarterly report by Friday")
    assert first["added"] is True
    assert second["added"] is False
    assert second["status"] == "duplicate"
    assert first["item"]["hash"] == second["item"]["hash"]
    assert vault.stats()["item_count"] == 1


def test_compression_ratio_positive(tmp_path: Path) -> None:
    vault = ShardVault("notes", PASSWORD, vault_dir=tmp_path)
    # Realistic repetitive structured text compresses sharply with Zstd level 10
    for i in range(40):
        vault.add(
            f"Architecture meeting note #{i}: offline-first quantized vault using "
            "Zstandard level 10 compression, AES-256-GCM authenticated encryption, "
            "PBKDF2-HMAC-SHA256 key derivation, and local Ollama inference."
        )
    st = vault.stats()
    assert st["item_count"] == 40
    assert st["encrypted_bytes"] < st["raw_bytes"]
    assert st["compressed_bytes"] < st["raw_bytes"]
    assert st["compression_ratio"] > 1.0
    assert st["space_saved_pct"] > 0.0
    assert not vault.is_loaded


def test_search_delete_and_wipe(tmp_path: Path) -> None:
    vault = ShardVault("personal", PASSWORD, vault_dir=tmp_path)
    a = vault.add("Dentist appointment on Tuesday morning")
    vault.add("Flight confirmation to Tokyo in November")

    hits = vault.search("dentist")
    assert len(hits) == 1
    assert hits[0]["id"] == a["item"]["id"]
    assert not vault.is_loaded

    assert vault.delete_item(a["item"]["id"]) is True
    assert vault.delete_item("nonexistent") is False
    assert vault.stats()["item_count"] == 1

    assert vault.wipe() is True
    assert not vault.exists
    assert vault.wipe() is False


def test_ai_router_keyword_fallback_and_non_local_rejection() -> None:
    with pytest.raises(ValueError):
        AIRouter(base_url="https://api.openai.com")

    router = AIRouter(base_url="http://127.0.0.1:19999", timeout=0.5)
    assert router.status(force_refresh=True)["mode"] == "fallback"

    assert router.auto_route("def merge_sort(arr): import heapq\nreturn arr") == "code"
    assert router.auto_route("Paid invoice #42 for $450.00 via bank transfer") == "finance"
    assert router.auto_route("TODO: remind me to submit the report tomorrow deadline") == "tasks"
    assert router.auto_route("Doctor appointment and mom's birthday gift idea") == "personal"
    assert router.auto_route("Architecture brainstorm and meeting minutes outline") == "notes"

    summary = router.summarize_vault(
        [
            {"content": "Alpha note about offline cryptography and security."},
            {"content": "Beta note about offline compression with Zstandard."},
        ]
    )
    assert summary.startswith("-")
    assert "2 item(s)" in summary


def test_ai_router_uses_ollama_when_available() -> None:
    router = AIRouter(base_url="http://localhost:11434")
    with patch.object(
        router,
        "status",
        return_value={"online": True, "model_available": True, "model": "qwen2.5:1.5b", "mode": "ollama"},
    ), patch.object(router, "_call_ollama", return_value="finance") as call_ollama:
        detail = router.auto_route_detailed("Check my monthly budget")
        assert detail["vault"] == "finance"
        assert detail["engine"] == "ollama"
        assert call_ollama.call_args.kwargs["num_predict"] == 10


def test_ai_router_ollama_payload_keeps_model_warm_and_limits_tokens() -> None:
    router = AIRouter(base_url="http://localhost:11434")
    with patch("shardvault.ai_router.requests.post") as post:
        post.return_value.ok = True
        post.return_value.json.return_value = {"response": "finance"}
        router._call_ollama("Classify this", num_predict=10)

    payload = post.call_args.kwargs["json"]
    assert payload["keep_alive"] == "10m"
    assert payload["options"] == {"temperature": 0, "num_predict": 10}


def test_legacy_qvault_file_is_read_and_migrated(tmp_path: Path) -> None:
    vault = ShardVault("legacy", PASSWORD, vault_dir=tmp_path)
    with patch("shardvault.vault_engine.MAGIC", LEGACY_MAGIC):
        vault.add("Legacy encrypted content")
    old_blob = vault.path.read_bytes().replace(MAGIC, LEGACY_MAGIC, 1)
    vault.path.unlink()
    vault.legacy_path.write_bytes(old_blob)

    legacy = ShardVault("legacy", PASSWORD, vault_dir=tmp_path)
    assert legacy.get_all()[0]["content"] == "Legacy encrypted content"
    assert legacy.legacy_path.is_file()

    legacy.add("New content after migration")
    assert legacy.path.is_file()
    assert legacy.get_all()[1]["content"] == "New content after migration"


def test_vector_store_keyword_fallback(tmp_path: Path) -> None:
    store = VectorStore(tmp_path, "notes", base_url="http://127.0.0.1:19999")
    items = [
        {"id": "a", "content": "Offline RAG vector search", "source": "manual", "created_at": ""},
        {"id": "b", "content": "Garden notes", "source": "manual", "created_at": ""},
        {"id": "c", "content": "Local encrypted vault", "source": "manual", "created_at": ""},
    ]
    with patch.object(store, "_embed", return_value=None):
        sources, engine = store.search("offline vector", items, top_k=3)

    assert engine == "keyword"
    assert sources[0]["item_id"] == "a"
    assert len(sources) == 3


def test_pdf_and_text_ingestion(tmp_path: Path) -> None:
    text_file = tmp_path / "note.txt"
    text_file.write_text("Family birthday reminder", encoding="utf-8")
    assert extract_text(text_file) == "Family birthday reminder"

    pdf_file = tmp_path / "note.pdf"
    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    font_ref = writer._add_object(font)
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 12 Tf 72 720 Td (PDF ingestion) Tj ET")
    stream_ref = writer._add_object(stream)
    page[NameObject("/Contents")] = stream_ref
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
    )
    with pdf_file.open("wb") as handle:
        writer.write(handle)

    assert extract_text(pdf_file) == "PDF ingestion"
    assert PdfReader(str(pdf_file)).pages[0].extract_text() == "PDF ingestion"


def test_inbox_watcher_ingests_and_moves_text(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vaults"
    inbox_dir = tmp_path / "inbox"
    manager = VaultManager(PASSWORD, vault_dir=vault_dir)
    router = AIRouter(base_url="http://127.0.0.1:19999", timeout=0.5)
    watcher = InboxWatcher(vault_dir, inbox_dir, router, base_url="http://127.0.0.1:19999")
    watcher.start(manager)
    try:
        source = inbox_dir / "family.txt"
        source.write_text("Family birthday reminder", encoding="utf-8")
        with patch("shardvault.watcher.VectorStore.index_item", return_value=True):
            assert watcher.process_file(source) is True
        assert not source.exists()
        assert (inbox_dir / "processed" / "family.txt").is_file()
        assert manager.get_vault("personal").get_all()[0]["content"] == "Family birthday reminder"
    finally:
        watcher.stop()


def test_ephemeral_expiration_and_burn_after_read(tmp_path: Path) -> None:
    vault = ShardVault("tasks", PASSWORD, vault_dir=tmp_path)
    expired = (
        datetime.now(timezone.utc) - timedelta(minutes=1)
    ).replace(microsecond=0).isoformat()
    vault.add("Expired item", expires_at=expired)
    assert vault.get_all() == []

    vault.add("One-shot item", burn_after_read=True)
    assert vault.get_all()[0]["content"] == "One-shot item"
    assert vault.get_all() == []

    vault.add("Still active")
    assert vault.purge_expired() == []
    assert vault.get_all()[0]["content"] == "Still active"


def test_cryptographic_forget_receipt(tmp_path: Path) -> None:
    vault = ShardVault("personal", PASSWORD, vault_dir=tmp_path)
    vault.add("Private item")
    vector = VectorStore(tmp_path, "personal", base_url="http://127.0.0.1:19999")
    vector.index_item("private", "Private item")

    receipt = vault.cryptographic_forget()
    assert receipt["status"] == "cryptographically_forgotten"
    assert len(receipt["sha256_before_wipe"]) == 64
    assert not vault.path.exists()
    assert not vault.legacy_path.exists()


def test_cartridge_export_import_round_trip(tmp_path: Path) -> None:
    vault = ShardVault("notes", PASSWORD, vault_dir=tmp_path)
    vault.add("Portable private note")
    vector = VectorStore(tmp_path, "notes", base_url="http://127.0.0.1:19999")
    vector.index_item("portable", "Portable private note")

    from shardvault.cartridge import export_cartridge, import_cartridge

    cartridge = export_cartridge(tmp_path, "notes", "Strong-Cartridge-Key")
    vault.cryptographic_forget()
    vector.cryptographic_forget()

    result = import_cartridge(tmp_path, cartridge, "Strong-Cartridge-Key")
    assert result["status"] == "imported"
    assert result["restored_vector_index"] is True
    restored = ShardVault("notes", PASSWORD, vault_dir=tmp_path)
    assert restored.get_all()[0]["content"] == "Portable private note"
    assert (tmp_path / "notes.vec.db").is_file()


def test_api_end_to_end(tmp_path: Path) -> None:
    # Point router at an unused local port so tests run fast in deterministic fallback mode
    router = AIRouter(base_url="http://127.0.0.1:19999", timeout=0.5)
    app = create_app(vault_dir=tmp_path, ai_router=router)
    client = TestClient(app)

    # Dashboard HTML loads offline with zero external CDN references
    html_resp = client.get("/")
    assert html_resp.status_code == 200
    assert "https://" not in html_resp.text
    assert "http://" not in html_resp.text
    assert "ShardVault" in html_resp.text

    # Unauthenticated access is blocked
    assert client.get("/api/stats").status_code == 401
    assert client.get("/api/vaults").status_code == 401

    # Unlock session
    unlock_resp = client.post("/api/unlock", json={"password": PASSWORD})
    assert unlock_resp.status_code == 200
    token = unlock_resp.json()["token"]
    headers = {"X-ShardVault-Token": token}

    # Auto-route & save
    auto_resp = client.post(
        "/api/auto-route",
        json={"content": "Paid electricity bill $120.50 receipt saved", "save": True},
        headers=headers,
    )
    assert auto_resp.status_code == 200
    auto_data = auto_resp.json()
    assert auto_data["routing"]["vault"] == "finance"
    assert auto_data["added"] is True

    # Duplicate rejected gracefully
    dup_resp = client.post(
        "/api/vaults/finance/items",
        json={"content": "Paid electricity bill $120.50 receipt saved"},
        headers=headers,
    )
    assert dup_resp.status_code == 200
    assert dup_resp.json()["added"] is False
    assert dup_resp.json()["status"] == "duplicate"

    # Stats & search & summarize & export
    stats_resp = client.get("/api/stats", headers=headers)
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["total_vaults"] == 1
    assert stats["total_items"] == 1
    assert stats["system"]["ram_mb"] > 0

    search_resp = client.get("/api/vaults/finance/search?q=electricity", headers=headers)
    assert search_resp.status_code == 200
    assert search_resp.json()["count"] == 1

    with patch("shardvault.vector_store.VectorStore._embed", return_value=None):
        ask_resp = client.post(
            "/api/vaults/finance/ask",
            json={"question": "What bill was paid?"},
            headers=headers,
        )
    assert ask_resp.status_code == 200
    ask_data = ask_resp.json()
    assert ask_data["search_engine"] == "keyword"
    assert ask_data["sources"][0]["item_id"]
    assert "Relevant snippets" in ask_data["answer"]
    assert ask_data["firewall_audit"]["allowed_shard"] == "finance"
    assert ask_data["firewall_audit"]["cross_shard_leak"] is False

    sum_resp = client.post("/api/vaults/finance/summarize", headers=headers)
    assert sum_resp.status_code == 200
    assert sum_resp.json()["summary"].startswith("-")
    assert sum_resp.json()["firewall_audit"]["allowed_shard"] == "finance"

    export_resp = client.get("/api/vaults/finance/export", headers=headers)
    assert export_resp.status_code == 200
    assert "attachment" in export_resp.headers["content-disposition"]
    assert export_resp.json()["vault"] == "finance"

    cartridge_resp = client.post(
        "/api/vaults/finance/export-cartridge?passphrase=Cartridge-Key",
        headers=headers,
    )
    assert cartridge_resp.status_code == 200
    assert cartridge_resp.content.startswith(b"SVCRT001")

    forget_resp = client.delete("/api/vaults/finance/forget", headers=headers)
    assert forget_resp.status_code == 200
    assert forget_resp.json()["status"] == "cryptographically_forgotten"

    import_resp = client.post(
        "/api/cartridges/import",
        json={
            "cartridge_b64": base64.b64encode(cartridge_resp.content).decode(),
            "passphrase": "Cartridge-Key",
        },
        headers=headers,
    )
    assert import_resp.status_code == 200
    assert import_resp.json()["status"] == "imported"

    # Safe deletion requires confirm=true
    assert client.delete("/api/vaults/finance", headers=headers).status_code == 400
    assert client.delete("/api/vaults/finance?confirm=true", headers=headers).status_code == 200

    # Wrong password rejected once a vault exists
    client.post("/api/vaults", json={"name": "code"}, headers=headers)
    client.post("/api/lock", headers=headers)
    assert client.get("/api/stats", headers=headers).status_code == 401
    bad_unlock = client.post("/api/unlock", json={"password": "wrong-password"})
    assert bad_unlock.status_code == 401

    # Verify manager itself accepts right password
    mgr = VaultManager(PASSWORD, vault_dir=tmp_path)
    assert mgr.verify_password() is True
    assert os.path.isfile(tmp_path / "code.svault")
