"""ShardVault performance, compression ratio, latency, and RAM benchmark."""

from __future__ import annotations

import gc
import os
import tempfile
import time
from pathlib import Path

import psutil

from shardvault.vault_engine import ShardVault


def _build_samples() -> list[tuple[str, str]]:
    """Generate realistic multi-category vault entries for benchmarking."""
    templates = [
        (
            "code",
            "def encrypt_shard(payload: bytes, key: bytes) -> bytes:\n"
            "    nonce = os.urandom(12)\n"
            "    return nonce + AESGCM(key).encrypt(nonce, payload, associated_data=None)\n"
            "# Entry #{i}: Offline AES-256-GCM authenticated encryption helper.",
        ),
        (
            "notes",
            "Architecture note #{i}: ShardVault keeps each category isolated inside its own "
            ".qvault shard, compressing UTF-8 JSON with Zstandard level 10 before sealing "
            "with AES-256-GCM and a PBKDF2-HMAC-SHA256 derived 256-bit key.",
        ),
        (
            "finance",
            "Invoice #{i:04d} | Vendor: Local Utility Corp | Amount: $142.80 | "
            "Category: Utilities | Status: Paid via bank transfer | Notes: Monthly recurring bill.",
        ),
        (
            "tasks",
            "[ ] Task #{i}: Review quarterly security audit checklist, verify backup integrity, "
            "rotate master passphrase if required, and archive completed project logs.",
        ),
        (
            "personal",
            "Journal entry #{i}: Focused on offline-first computing workflows, local quantized "
            "models for private summarization, and minimalist encrypted personal knowledge storage.",
        ),
    ]
    return templates


def _fmt_kb(b: int) -> str:
    return f"{b / 1024:.2f} KB"


def run_benchmark(items_per_vault: int = 100) -> dict[str, object]:
    proc = psutil.Process(os.getpid())
    gc.collect()
    ram_start = proc.memory_info().rss / (1024 * 1024)

    results = []
    with tempfile.TemporaryDirectory(prefix="sv_bench_") as tmp:
        vault_dir = Path(tmp)
        password = "Benchmark-Master-Password-2026!"

        for category, template in _build_samples():
            vault = ShardVault(category, password, vault_dir=vault_dir)

            # Seed vault (bulk write simulation item by item for small realistic batches)
            write_latencies = []
            for i in range(items_per_vault):
                text = template.format(i=i)
                t0 = time.perf_counter()
                vault.add(text, source="benchmark")
                write_latencies.append((time.perf_counter() - t0) * 1000.0)

            # Read + search latencies (each decrypts, queries, and unloads)
            read_latencies = []
            for _ in range(10):
                t0 = time.perf_counter()
                _ = vault.get_all()
                read_latencies.append((time.perf_counter() - t0) * 1000.0)

            st = vault.stats()
            avg_write = sum(write_latencies) / len(write_latencies)
            avg_read = sum(read_latencies) / len(read_latencies)
            results.append(
                {
                    "vault": category,
                    "items": st["item_count"],
                    "raw_bytes": st["raw_bytes"],
                    "zstd_bytes": st["compressed_bytes"],
                    "sealed_bytes": st["encrypted_bytes"],
                    "ratio": st["compression_ratio"],
                    "saved_pct": st["space_saved_pct"],
                    "write_ms": avg_write,
                    "read_ms": avg_read,
                }
            )

    gc.collect()
    ram_end = proc.memory_info().rss / (1024 * 1024)

    total_raw = sum(r["raw_bytes"] for r in results)
    total_zstd = sum(r["zstd_bytes"] for r in results)
    total_sealed = sum(r["sealed_bytes"] for r in results)
    total_items = sum(r["items"] for r in results)
    overall_ratio = round(total_raw / total_sealed, 2) if total_sealed else 0.0
    overall_saved = round((1.0 - total_sealed / total_raw) * 100.0, 2) if total_raw else 0.0
    avg_write_all = sum(r["write_ms"] for r in results) / len(results)
    avg_read_all = sum(r["read_ms"] for r in results) / len(results)

    print("\n=== ShardVault Benchmark (Zstd Level 10 + AES-256-GCM + PBKDF2 100k) ===")
    print(f"Dataset: {len(results)} isolated shards x {items_per_vault} items = {total_items} items\n")
    header = (
        f"{'VAULT':<10} {'ITEMS':>5} {'RAW JSON':>10} {'ZSTD-10':>10} "
        f"{'.SVAULT':>10} {'RATIO':>7} {'SAVED':>8} {'WRITE ms':>9} {'READ ms':>8}"
    )
    print(header)
    print("-" * len(header))
    for r in results:
        print(
            f"{r['vault']:<10} {r['items']:>5} "
            f"{_fmt_kb(r['raw_bytes']):>10} "
            f"{_fmt_kb(r['zstd_bytes']):>10} "
            f"{_fmt_kb(r['sealed_bytes']):>10} "
            f"{r['ratio']:>6.2f}x "
            f"{r['saved_pct']:>7.2f}% "
            f"{r['write_ms']:>8.2f} "
            f"{r['read_ms']:>7.2f}"
        )
    print("-" * len(header))
    print(
        f"{'TOTAL/AVG':<10} {total_items:>5} "
        f"{_fmt_kb(total_raw):>10} "
        f"{_fmt_kb(total_zstd):>10} "
        f"{_fmt_kb(total_sealed):>10} "
        f"{overall_ratio:>6.2f}x "
        f"{overall_saved:>7.2f}% "
        f"{avg_write_all:>8.2f} "
        f"{avg_read_all:>7.2f}"
    )
    print(f"\nProcess RAM (baseline -> post-unload): {ram_start:.2f} MB -> {ram_end:.2f} MB (delta {ram_end - ram_start:+.2f} MB)\n")

    return {
        "results": results,
        "total_items": total_items,
        "total_raw": total_raw,
        "total_zstd": total_zstd,
        "total_sealed": total_sealed,
        "overall_ratio": overall_ratio,
        "overall_saved": overall_saved,
        "avg_write_ms": round(avg_write_all, 2),
        "avg_read_ms": round(avg_read_all, 2),
        "ram_start_mb": round(ram_start, 2),
        "ram_end_mb": round(ram_end, 2),
    }


if __name__ == "__main__":
    run_benchmark(items_per_vault=100)
