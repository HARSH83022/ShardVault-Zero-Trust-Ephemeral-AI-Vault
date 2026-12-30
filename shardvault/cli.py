"""Minimal CLI and interactive shell for ShardVault.

Commands:
    auto <text>             Auto-route and save text using local AI (or fallback)
    add <vault> <text>      Save text into a specific isolated vault shard
    search <vault> <query>  Keyword search inside a vault shard
    summarize <vault>       Generate offline bullet-point summary of a vault
    stats                   Show compression, item count, and Ollama status
    serve [--host] [--port] Launch the local offline web dashboard
    exit                    Exit interactive mode
"""

from __future__ import annotations

import argparse
import getpass
import os
import shlex
import sys
from pathlib import Path

import psutil
import uvicorn

from .ai_router import AIRouter, DEFAULT_CATEGORIES
from .vault_engine import VaultAuthError, VaultError, VaultManager


def _fmt_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.2f} KB"
    return f"{num / (1024 * 1024):.2f} MB"


def _get_password(prompt_text: str = "Master password: ") -> str:
    env_pw = os.environ.get("SHARDVAULT_PASSWORD")
    if env_pw:
        return env_pw
    pw = getpass.getpass(prompt_text)
    if not pw:
        print("Error: master password cannot be empty.", file=sys.stderr)
        sys.exit(1)
    return pw


def _print_stats(manager: VaultManager, router: AIRouter) -> None:
    agg = manager.all_stats()
    ai = router.status(force_refresh=True)
    ram_mb = psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024)

    ai_label = (
        f"ONLINE ({ai['model']})"
        if ai["online"] and ai["model_available"]
        else f"FALLBACK MODE ({ai['model']} unavailable)"
    )
    print(f"\nShardVault Summary | AI: {ai_label} | RAM: {ram_mb:.1f} MB")
    print(
        f"Vaults: {agg['total_vaults']} | Items: {agg['total_items']} | "
        f"Raw: {_fmt_bytes(agg['total_raw_bytes'])} | "
        f"Encrypted: {_fmt_bytes(agg['total_encrypted_bytes'])} | "
        f"Ratio: {agg['compression_ratio']}x | Saved: {agg['space_saved_pct']}%"
    )
    if not agg["vaults"]:
        print("  (no .qvault shards yet)")
        return
    print("\n  " + f"{'VAULT':<16} {'ITEMS':>6} {'RAW':>10} {'ZSTD+ENC':>10} {'RATIO':>7} {'SAVED':>8}")
    print("  " + "-" * 61)
    for st in agg["vaults"]:
        print(
            f"  {st['vault']:<16} {st['item_count']:>6} "
            f"{_fmt_bytes(st['raw_bytes']):>10} "
            f"{_fmt_bytes(st['encrypted_bytes']):>10} "
            f"{st['compression_ratio']:>6}x "
            f"{st['space_saved_pct']:>7.1f}%"
        )
    print()


def _run_action(
    cmd: str,
    args: list[str],
    manager: VaultManager | None,
    router: AIRouter,
    vault_dir: Path,
) -> bool:
    """Execute one CLI command. Returns False if the REPL should exit."""
    if cmd == "exit" or cmd == "quit":
        return False

    if cmd == "help":
        print(__doc__)
        return True

    if cmd == "serve":
        host = os.environ.get("SHARDVAULT_HOST", "127.0.0.1")
        port = int(os.environ.get("SHARDVAULT_PORT", "8000"))
        i = 0
        while i < len(args):
            if args[i] == "--host" and i + 1 < len(args):
                host = args[i + 1]
                i += 2
            elif args[i] == "--port" and i + 1 < len(args):
                port = int(args[i + 1])
                i += 2
            else:
                i += 1
        os.environ["SHARDVAULT_DIR"] = str(vault_dir.resolve())
        print(f"Starting ShardVault dashboard at http://{host}:{port} (offline-only)")
        from .server import create_app

        uvicorn.run(create_app(vault_dir=vault_dir, ai_router=router), host=host, port=port)
        return True

    if manager is None:
        raise VaultError("Vault manager is not unlocked.")

    if cmd == "auto":
        text = " ".join(args).strip()
        if not text:
            print("Usage: auto <text>")
            return True
        route = router.auto_route_detailed(text, DEFAULT_CATEGORIES)
        res = manager.get_vault(route["vault"]).add(text, source=f"auto:{route['engine']}")
        tag = "ADDED" if res["added"] else "DUPLICATE"
        print(
            f"[{tag}] -> vault '{route['vault']}' "
            f"(id={res['item']['id']}, engine={route['engine']}, {route['latency_ms']} ms)"
        )
        return True

    if cmd == "add":
        if len(args) < 2:
            print("Usage: add <vault> <text>")
            return True
        vault_name, text = args[0], " ".join(args[1:]).strip()
        res = manager.get_vault(vault_name).add(text, source="cli")
        tag = "ADDED" if res["added"] else "DUPLICATE"
        print(f"[{tag}] -> vault '{res['vault']}' (id={res['item']['id']})")
        return True

    if cmd == "search":
        if len(args) < 1:
            print("Usage: search <vault> <query>")
            return True
        vault_name = args[0]
        query = " ".join(args[1:]).strip()
        vault = manager.get_vault(vault_name)
        if not vault.exists:
            print(f"Vault '{vault_name}' does not exist.")
            return True
        hits = vault.search(query)
        print(f"Found {len(hits)} match(es) in '{vault.name}':")
        for item in hits:
            snippet = " ".join(item["content"].split())
            if len(snippet) > 140:
                snippet = snippet[:137] + "..."
            print(f"  [{item['id']}] {snippet}")
        return True

    if cmd == "summarize":
        if len(args) < 1:
            print("Usage: summarize <vault>")
            return True
        vault = manager.get_vault(args[0])
        if not vault.exists:
            print(f"Vault '{args[0]}' does not exist.")
            return True
        items = vault.get_all()
        detail = router.summarize_vault_detailed(items)
        print(
            f"\nSummary of '{vault.name}' "
            f"({detail['item_count']} items, engine={detail['engine']}, {detail['latency_ms']} ms):\n"
        )
        print(detail["summary"])
        print()
        return True

    if cmd == "stats":
        _print_stats(manager, router)
        return True

    print(f"Unknown command: {cmd!r}. Available: auto, add, search, summarize, stats, serve, exit")
    return True


def _repl(manager: VaultManager, router: AIRouter, vault_dir: Path) -> None:
    print("ShardVault Interactive CLI — type 'help' for commands, 'exit' to quit.")
    while True:
        try:
            line = input("shardvault> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            print(f"Parse error: {exc}")
            continue
        try:
            keep_going = _run_action(parts[0].lower(), parts[1:], manager, router, vault_dir)
            if not keep_going:
                break
        except (VaultAuthError, VaultError) as exc:
            print(f"Error: {exc}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="shardvault",
        description="Offline-first autonomous quantized encrypted vault CLI.",
    )
    parser.add_argument(
        "--vault-dir",
        default=os.environ.get("SHARDVAULT_DIR", "vaults"),
        help="Directory storing isolated .qvault shards (default: ./vaults)",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=["auto", "add", "search", "summarize", "stats", "serve", "exit", "help"],
        help="Command to execute (omit to enter interactive shell)",
    )
    parser.add_argument("args", nargs=argparse.REMAINDER, help="Arguments for the command")
    parsed = parser.parse_args(argv)

    vault_dir = Path(parsed.vault_dir)
    router = AIRouter()

    if parsed.command == "serve":
        _run_action("serve", parsed.args, None, router, vault_dir)
        return 0
    if parsed.command == "exit":
        return 0
    if parsed.command == "help":
        print(__doc__)
        return 0

    password = _get_password()
    try:
        manager = VaultManager(master_password=password, vault_dir=vault_dir)
        manager.verify_password()
    except VaultAuthError as exc:
        print(f"Authentication error: {exc}", file=sys.stderr)
        return 1
    except VaultError as exc:
        print(f"Vault error: {exc}", file=sys.stderr)
        return 1

    if parsed.command is None:
        _repl(manager, router, vault_dir)
        return 0

    try:
        _run_action(parsed.command, parsed.args, manager, router, vault_dir)
        return 0
    except (VaultAuthError, VaultError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
