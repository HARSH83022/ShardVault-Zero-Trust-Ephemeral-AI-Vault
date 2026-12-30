"""Watchdog-backed inbox ingestion for automatic local vault routing."""

from __future__ import annotations

import shutil
import threading
import time
from pathlib import Path
from typing import Any

from pypdf import PdfReader
from pypdf.errors import PdfReadError
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .ai_router import AIRouter, DEFAULT_CATEGORIES
from .vector_store import VectorStore
from .vault_engine import VaultError, VaultManager

SUPPORTED_EXTENSIONS = frozenset({".txt", ".md", ".py", ".json", ".pdf"})


def extract_text(path: Path) -> str:
    """Extract UTF-8 text or PDF text from a supported inbox file."""
    if path.suffix.lower() == ".pdf":
        reader = PdfReader(str(path))
        return "\n".join(page.extract_text() or "" for page in reader.pages).strip()
    return path.read_text(encoding="utf-8", errors="replace").strip()


class _InboxHandler(FileSystemEventHandler):
    def __init__(self, watcher: InboxWatcher) -> None:
        super().__init__()
        self.watcher = watcher

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.watcher.schedule_file(Path(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.watcher.schedule_file(Path(event.dest_path))


class InboxWatcher:
    """Monitor ./inbox and ingest supported files into encrypted shards."""

    def __init__(
        self,
        vault_dir: str | Path,
        inbox_dir: str | Path,
        router: AIRouter,
        base_url: str = "http://localhost:11434",
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.inbox_dir = Path(inbox_dir)
        self.processed_dir = self.inbox_dir / "processed"
        self.router = router
        self.base_url = base_url
        self._manager: VaultManager | None = None
        self._observer: Observer | None = None
        self._lock = threading.RLock()
        self._process_lock = threading.Lock()
        self._timers: set[threading.Timer] = set()
        self._processed_count = 0
        self._last_file = ""
        self._last_error = ""

    @property
    def running(self) -> bool:
        with self._lock:
            return self._observer is not None and self._observer.is_alive()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "inbox_dir": str(self.inbox_dir),
                "processed_dir": str(self.processed_dir),
                "processed_count": self._processed_count,
                "last_file": self._last_file,
                "last_error": self._last_error,
            }

    def start(self, manager: VaultManager) -> dict[str, Any]:
        with self._lock:
            if self.running:
                return self.status()
            self.inbox_dir.mkdir(parents=True, exist_ok=True)
            self.processed_dir.mkdir(parents=True, exist_ok=True)
            self._manager = manager
            observer = Observer()
            observer.schedule(_InboxHandler(self), str(self.inbox_dir), recursive=False)
            observer.start()
            self._observer = observer

        for path in sorted(self.inbox_dir.iterdir()):
            if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS:
                self.schedule_file(path)
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            observer = self._observer
            self._observer = None
            self._manager = None
            timers = list(self._timers)
            self._timers.clear()
        for timer in timers:
            timer.cancel()
        if observer is not None:
            observer.stop()
            observer.join(timeout=5)
        return self.status()

    def schedule_file(self, path: Path) -> None:
        if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            return
        timer = threading.Timer(0.5, self._process_scheduled, args=(path,))
        timer.daemon = True
        with self._lock:
            self._timers.add(timer)
        timer.start()

    def _process_scheduled(self, path: Path) -> None:
        with self._lock:
            self._timers.discard(threading.current_thread())
        self.process_file(path)

    def process_file(self, path: Path) -> bool:
        """Extract, route, encrypt, index, and move one inbox file."""
        with self._process_lock:
            with self._lock:
                manager = self._manager
            if manager is None:
                self._set_error("Watcher is not running.")
                return False
            if not path.is_file() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                return False

            try:
                text = extract_text(path)
                if not text:
                    raise VaultError(f"File '{path.name}' contains no extractable text.")
                route = self.router.auto_route_detailed(text, DEFAULT_CATEGORIES)
                vault = manager.get_vault(route["vault"])
                result = vault.add(
                    text,
                    source=f"inbox:{path.suffix.lower().lstrip('.')}",
                )
                item = result["item"]
                vector_store = VectorStore(
                    self.vault_dir,
                    vault.name,
                    base_url=self.base_url,
                )
                vector_store.index_item(
                    item["id"],
                    item["content"],
                    source=item["source"],
                    created_at=item["created_at"],
                )
                target = self._processed_target(path.name)
                shutil.move(str(path), str(target))
                with self._lock:
                    self._processed_count += 1
                    self._last_file = path.name
                    self._last_error = ""
                return True
            except (OSError, UnicodeError, VaultError, PdfReadError) as exc:
                self._set_error(f"{path.name}: {exc}")
                return False

    def _processed_target(self, filename: str) -> Path:
        self.processed_dir.mkdir(parents=True, exist_ok=True)
        target = self.processed_dir / filename
        if not target.exists():
            return target
        stamp = time.strftime("%Y%m%d-%H%M%S")
        return self.processed_dir / f"{Path(filename).stem}-{stamp}{Path(filename).suffix}"

    def _set_error(self, message: str) -> None:
        with self._lock:
            self._last_error = message
