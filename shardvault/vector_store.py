"""Per-shard local vector index backed by sqlite-vec and Ollama embeddings."""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

import requests
import sqlite_vec

DEFAULT_EMBED_MODEL = os.environ.get(
    "SHARDVAULT_EMBED_MODEL", "nomic-embed-text"
)
FALLBACK_EMBED_MODEL = os.environ.get(
    "SHARDVAULT_FALLBACK_EMBED_MODEL", "all-minilm"
)


class VectorStore:
    """Maintain an isolated vector index for one vault shard."""

    def __init__(
        self,
        vault_dir: str | Path,
        shard_name: str,
        base_url: str = "http://localhost:11434",
        embedding_model: str = DEFAULT_EMBED_MODEL,
        fallback_model: str = FALLBACK_EMBED_MODEL,
        timeout: float = 8.0,
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.shard_name = shard_name
        self.db_path = self.vault_dir / f"{shard_name}.vec.db"
        self.embeddings_url = f"{base_url.rstrip('/')}/api/embeddings"
        self.embedding_model = embedding_model
        self.fallback_model = fallback_model
        self.timeout = timeout
        self._lock = threading.RLock()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.enable_load_extension(True)
        sqlite_vec.load(conn)
        return conn

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS entries (
                rowid INTEGER PRIMARY KEY,
                item_id TEXT NOT NULL UNIQUE,
                content TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )

    def _ensure_vector_table(
        self, conn: sqlite3.Connection, dimension: int
    ) -> None:
        row = conn.execute(
            "SELECT value FROM meta WHERE key = 'embedding_dimension'"
        ).fetchone()
        current_dimension = int(row[0]) if row else None
        table_exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vec_items'"
        ).fetchone()
        if current_dimension == dimension and table_exists:
            return

        conn.execute("DROP TABLE IF EXISTS vec_items")
        conn.execute("DELETE FROM entries")
        conn.execute(
            f"CREATE VIRTUAL TABLE vec_items USING vec0(embedding float[{dimension}])"
        )
        conn.execute(
            """
            INSERT INTO meta(key, value) VALUES ('embedding_dimension', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (str(dimension),),
        )

    def _embed(self, text: str) -> list[float] | None:
        for model in (self.embedding_model, self.fallback_model):
            try:
                resp = requests.post(
                    self.embeddings_url,
                    json={
                        "model": model,
                        "prompt": text,
                        "keep_alive": "10m",
                    },
                    timeout=self.timeout,
                )
                if not resp.ok:
                    continue
                payload = resp.json()
                values = payload.get("embedding")
                if not isinstance(values, list) or not values:
                    continue
                embedding = [float(value) for value in values]
                if embedding:
                    return embedding
            except (requests.RequestException, ValueError, TypeError, KeyError):
                continue
        return None

    def index_item(
        self,
        item_id: str,
        content: str,
        source: str = "manual",
        created_at: str = "",
    ) -> bool:
        """Embed and index one vault item. Returns False when embeddings fail."""
        with self._lock:
            conn: sqlite3.Connection | None = None
            try:
                conn = self._connect()
                self._ensure_schema(conn)
                existing = conn.execute(
                    "SELECT rowid FROM entries WHERE item_id = ?", (item_id,)
                ).fetchone()
                if existing:
                    conn.commit()
                    return True

                embedding = self._embed(content)
                if embedding is None:
                    conn.rollback()
                    return False
                self._ensure_vector_table(conn, len(embedding))

                rowid = conn.execute(
                    "SELECT COALESCE(MAX(rowid), 0) + 1 FROM entries"
                ).fetchone()[0]
                conn.execute(
                    """
                    INSERT INTO entries(rowid, item_id, content, source, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (rowid, item_id, content, source, created_at),
                )
                conn.execute(
                    "INSERT INTO vec_items(rowid, embedding) VALUES (?, ?)",
                    (rowid, sqlite_vec.serialize_float32(embedding)),
                )
                conn.commit()
                return True
            except (sqlite3.Error, TypeError, ValueError):
                if conn is not None:
                    conn.rollback()
                return False
            finally:
                if conn is not None:
                    conn.close()

    def index_items(self, items: list[dict[str, Any]]) -> int:
        """Index missing items and return the number successfully indexed."""
        indexed = 0
        for item in items:
            item_id = str(item.get("id", ""))
            content = str(item.get("content", "")).strip()
            if not item_id or not content:
                continue
            if self.index_item(
                item_id,
                content,
                source=str(item.get("source", "manual")),
                created_at=str(item.get("created_at", "")),
            ):
                indexed += 1
        return indexed

    def delete_item(self, item_id: str) -> bool:
        """Delete one item and its vector row from this shard index."""
        with self._lock:
            conn: sqlite3.Connection | None = None
            try:
                conn = self._connect()
                row = conn.execute(
                    "SELECT rowid FROM entries WHERE item_id = ?", (item_id,)
                ).fetchone()
                if row is None:
                    return False
                conn.execute("DELETE FROM entries WHERE rowid = ?", (row[0],))
                conn.execute("DELETE FROM vec_items WHERE rowid = ?", (row[0],))
                conn.commit()
                return True
            except sqlite3.Error:
                if conn is not None:
                    conn.rollback()
                return False
            finally:
                if conn is not None:
                    conn.close()

    def cryptographic_forget(self) -> bool:
        """Overwrite and unlink this shard's vector database."""
        with self._lock:
            if not self.db_path.is_file():
                return False
            try:
                size = self.db_path.stat().st_size
                with open(self.db_path, "r+b") as handle:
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
            self.db_path.unlink(missing_ok=True)
            return True

    def _keyword_fallback(
        self, query: str, items: list[dict[str, Any]], top_k: int
    ) -> list[dict[str, Any]]:
        terms = [term for term in query.lower().split() if term]
        scored: list[tuple[int, dict[str, Any]]] = []
        for item in items:
            haystack = str(item.get("content", "")).lower()
            score = sum(haystack.count(term) for term in terms)
            scored.append((score, item))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [
            {
                "item_id": str(item.get("id", "")),
                "content": str(item.get("content", "")),
                "source": str(item.get("source", "manual")),
                "created_at": str(item.get("created_at", "")),
                "distance": None,
            }
            for _, item in scored[:top_k]
        ]

    def search(
        self,
        query: str,
        items: list[dict[str, Any]],
        top_k: int = 3,
    ) -> tuple[list[dict[str, Any]], str]:
        """Search the vector index, falling back to local keyword matching."""
        self.index_items(items)
        embedding = self._embed(query)
        if embedding is None:
            return self._keyword_fallback(query, items, top_k), "keyword"

        with self._lock:
            conn: sqlite3.Connection | None = None
            try:
                conn = self._connect()
                rows = conn.execute(
                    """
                    SELECT rowid, distance
                    FROM vec_items
                    WHERE embedding MATCH ? AND k = ?
                    ORDER BY distance
                    """,
                    (sqlite_vec.serialize_float32(embedding), top_k),
                ).fetchall()
                sources: list[dict[str, Any]] = []
                for rowid, distance in rows:
                    entry = conn.execute(
                        """
                        SELECT item_id, content, source, created_at
                        FROM entries WHERE rowid = ?
                        """,
                        (rowid,),
                    ).fetchone()
                    if entry:
                        sources.append(
                            {
                                "item_id": entry[0],
                                "content": entry[1],
                                "source": entry[2],
                                "created_at": entry[3],
                                "distance": round(float(distance), 6),
                            }
                        )
                if sources:
                    return sources, "vector"
            except (sqlite3.Error, TypeError, ValueError):
                pass
            finally:
                if conn is not None:
                    conn.close()

        return self._keyword_fallback(query, items, top_k), "keyword"
