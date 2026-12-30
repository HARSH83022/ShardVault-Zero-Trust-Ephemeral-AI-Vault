# ShardVault v2.0 — Zero-Trust Ephemeral AI Vault

ShardVault is a 100% offline, local-first encrypted vault workspace for private notes, code, finance records, tasks, and personal knowledge. It combines Zstandard level 10 compression, PBKDF2-HMAC-SHA256 (100,000 iterations), AES-256-GCM encryption, SHA-256 deduplication, per-shard `sqlite-vec` indexes, and a zero-CDN dark-mode dashboard.

The v2.0 dashboard provides a Linear/Raycast-inspired security workspace with compact KPI metrics, isolated shard cards, ephemeral controls, an Offline RAG answer panel, AI Firewall audit strip, inbox watcher status, and portable encrypted cartridges.

---

## v2.0 Differentiators

1. **Ephemeral Self-Destructing Memory**
   - Items support optional ISO UTC `expires_at` timestamps and `burn_after_read` flags.
   - Reads, searches, `/ask`, and `/summarize` automatically purge expired entries.
   - Burn-after-read items are returned once and deleted from both `.svault` and `.vec.db`.
   - `POST /api/vaults/{name}/purge` explicitly removes expired entries.

2. **Cryptographic Unlearning**
   - `DELETE /api/vaults/{name}/forget` overwrites `.svault` and `.vec.db` with random bytes before unlinking.
   - Returns a JSON unlearning receipt containing `vault`, `timestamp_utc`, `sha256_before_wipe`, and `status`.

3. **Zero-Trust AI Firewall**
   - `/ask` and `/summarize` decrypt only the explicitly requested shard.
   - Responses include `allowed_shard`, `locked_shards`, and `cross_shard_leak: false`.
   - The dashboard displays the audit strip alongside query latency.

4. **Portable Brain Cartridges**
   - `POST /api/vaults/{name}/export-cartridge` bundles an encrypted shard and its pre-built vector database.
   - `POST /api/cartridges/import` restores both files without re-embedding.
   - Cartridge payloads use PBKDF2-HMAC-SHA256 + AES-256-GCM.

---

## UI Overview

- **Top Status Bar:** Brand badge, Ollama/Fallback engine pill, inbox watcher toggle, Zero-Trust Shield indicator, refresh, and lock session.
- **KPI Metric Cards:** Isolated shards, total items, space saved, live RAM, and active ephemeral count.
- **Sidebar:** Shard cards with item count and compressed size, inline new-shard creator, and cartridge import/export controls.
- **Quick Add:** Target shard selector, TTL (`Never`, `1h`, `24h`, `7d`), burn-after-read toggle, save selected, and auto-route.
- **Vault Inspector:** Compression ratio badge, AI summarize, purge expired, export JSON, and Cryptographic Forget.
- **Ask Vault (Offline RAG):** Natural-language query input, answer card, collapsible matched source snippets, and AI Firewall audit strip.
- **Item Feed:** SHA-256 badge, routing source, TTL countdown, burn badge, and delete button.
- **Keyboard Shortcuts:** `Ctrl+Enter` captures Quick Add; `Enter` submits an Ask Vault query.

---

## Architecture

```mermaid
flowchart LR
    U["User / Browser"] --> UI["v2.0 Offline Dashboard"]
    U --> CLI["ShardVault CLI"]
    UI --> API["FastAPI Session API"]
    CLI --> ENG["ShardVault Engine"]
    API --> ENG
    API --> ROUTER["AIRouter"]
    ROUTER -->|"Generate / Classify"| OLLAMA["Ollama\nqwen2.5:1.5b"]
    ROUTER -->|"Fallback"| FALLBACK["Keyword Router"]
    API --> RAG["VectorStore\nsqlite-vec"]
    RAG --> EMB["Ollama Embeddings\nnomic-embed-text"]
    API --> WATCH["InboxWatcher"]
    WATCH --> ENG
    WATCH --> RAG
    ENG -->|"Ephemeral purge / burn"| SHARDS["vaults/*.svault"]
    RAG --> VECS["vaults/*.vec.db"]
    API --> CART["Encrypted Cartridge"]
    CART -->|"PBKDF2 + AES-GCM"| PORTABLE["*.cartridge"]
```

---

## Format Compatibility

The primary format is `.svault` (`SVAULT01`). Legacy `.qvault` (`QVAULT01`) shards remain readable and automatically migrate to `.svault` on the next write.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 B | Magic |
| 8 | 1 B | Format version |
| 9 | 4 B | PBKDF2 iterations |
| 13 | 16 B | Random salt |
| 29 | 12 B | Random nonce |
| 41 | N+16 B | Zstd JSON + AES-GCM tag |

---

## Quick Start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
winget install -e --id Ollama.Ollama
ollama pull qwen2.5:1.5b
ollama pull nomic-embed-text
python -m shardvault.cli serve
```

Open `http://127.0.0.1:8000`.

Optional lightweight embedding model:

```powershell
$env:SHARDVAULT_EMBED_MODEL = "all-minilm"
```

---

## Core API

```text
POST   /api/vaults/{name}/ask
POST   /api/vaults/{name}/summarize
POST   /api/vaults/{name}/purge
DELETE /api/vaults/{name}/forget
POST   /api/vaults/{name}/export-cartridge?passphrase=<passphrase>
POST   /api/cartridges/import
POST   /api/watcher
```

The `/ask` endpoint returns the generated answer, top-3 matched source snippets, search engine used, latency, and `firewall_audit`.

---

## Inbox Drop-Zone

Drop `.txt`, `.md`, `.py`, `.json`, or `.pdf` files into `./inbox`. The watcher extracts text, routes it to the target shard, compresses and encrypts it, indexes its embedding, and moves the processed file to `./inbox/processed`.

---

## Testing

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_vault.py -q
.\.venv\Scripts\python.exe -m compileall -q shardvault
```

Current test count: **18 passing**. Coverage includes encryption, legacy `.qvault` compatibility, TTL expiry, burn-after-read deletion, cryptographic forget receipts, AI firewall isolation, cartridge export/import round-trip, vector fallback, PDF/text ingestion, inbox processing, and API endpoints.

---

## Benchmark

Windows / Python 3.13 / 5 shards × 100 items:

| Vault | Raw JSON | Zstd-10 | .svault | Ratio | Saved | Avg Write | Avg Read |
|---|---:|---:|---:|---:|---:|---:|---:|
| code | 40.05 KB | 4.66 KB | 4.71 KB | 8.50x | 88.23% | 34.80 ms | 13.00 ms |
| notes | 38.97 KB | 4.63 KB | 4.68 KB | 8.32x | 87.99% | 36.15 ms | 13.59 ms |
| finance | 32.25 KB | 4.56 KB | 4.61 KB | 6.99x | 85.70% | 34.52 ms | 13.38 ms |
| tasks | 32.92 KB | 4.53 KB | 4.58 KB | 7.18x | 86.07% | 40.76 ms | 20.53 ms |
| personal | 34.09 KB | 4.57 KB | 4.62 KB | 7.38x | 86.45% | 45.14 ms | 17.23 ms |
| **Total / Avg** | **178.29 KB** | **22.93 KB** | **23.21 KB** | **7.68x** | **86.98%** | **38.27 ms** | **15.55 ms** |

---

## Security Notes

- Zero external CDN, font, or remote asset dependencies.
- Master key stays in RAM for the active session only.
- All `/api/*` responses include `Cache-Control: no-store`.
- `.svault` and `.vec.db` files are isolated per shard.
- `AIRouter` rejects non-loopback hosts.
- Cryptographic forget performs a best-effort physical overwrite; SSD wear leveling can prevent absolute hardware-level erasure.
- Python strings cannot guarantee hardware-level memory zeroization. Maintain strong offline backups and use a unique master passphrase.

---

## License

MIT License — see [LICENSE](LICENSE).
