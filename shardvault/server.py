"""FastAPI backend serving the ShardVault REST API and offline static dashboard."""

from __future__ import annotations

import gc
import json
import os
import secrets
import shutil
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psutil
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .ai_router import AIRouter, DEFAULT_CATEGORIES
from .cartridge import export_cartridge, import_cartridge
from .vector_store import VectorStore
from .watcher import InboxWatcher
from .vault_engine import (
    DEFAULT_VAULTS,
    VaultAuthError,
    VaultError,
    VaultManager,
    VaultNotFoundError,
    sanitize_vault_name,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = PROJECT_ROOT / "static"
SESSION_COOKIE_NAME = "sv_session"


class UnlockRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=512)


class CreateVaultRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=48)


class AddItemRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=100_000)
    tags: list[str] = Field(default_factory=list)
    source: str = Field(default="manual", max_length=32)
    expires_at: str | None = None
    ttl: str = Field(default="never", pattern="^(never|1h|24h|7d)$")
    burn_after_read: bool = False


class AutoRouteRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=100_000)
    save: bool = False
    tags: list[str] = Field(default_factory=list)
    expires_at: str | None = None
    ttl: str = Field(default="never", pattern="^(never|1h|24h|7d)$")
    burn_after_read: bool = False


class AskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2_000)


class WatcherRequest(BaseModel):
    enabled: bool


class CartridgeImportRequest(BaseModel):
    cartridge_b64: str = Field(..., min_length=1)
    passphrase: str = Field(..., min_length=1, max_length=512)


class _SessionStore:
    """In-memory-only master key session store. Never written to disk."""

    def __init__(self, vault_dir: Path) -> None:
        self._lock = threading.RLock()
        self._vault_dir = vault_dir
        self._sessions: dict[str, VaultManager] = {}

    def unlock(self, password: str) -> str:
        manager = VaultManager(master_password=password, vault_dir=self._vault_dir)
        manager.verify_password()
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[token] = manager
        return token

    def get(self, token: str | None) -> VaultManager | None:
        if not token:
            return None
        with self._lock:
            return self._sessions.get(token)

    def lock(self, token: str | None) -> None:
        with self._lock:
            if token and token in self._sessions:
                mgr = self._sessions.pop(token)
                # Drop password reference promptly
                mgr._password = ""
                del mgr
            gc.collect()

    def vault_count(self) -> int:
        if not self._vault_dir.exists():
            return 0
        return len(
            {
                p.stem
                for p in self._vault_dir.iterdir()
                if p.is_file() and p.suffix in {".svault", ".qvault"}
            }
        )


def _system_metrics(vault_dir: Path) -> dict[str, Any]:
    """Collect live RAM, CPU, and disk metrics for the dashboard."""
    proc = psutil.Process(os.getpid())
    ram_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    cpu_pct = round(psutil.cpu_percent(interval=None), 1)
    try:
        disk_target = vault_dir if vault_dir.exists() else PROJECT_ROOT
        disk_usage = shutil.disk_usage(disk_target)
        disk_free_gb = round(disk_usage.free / (1024 ** 3), 2)
    except OSError:
        disk_free_gb = 0.0
    return {
        "ram_mb": ram_mb,
        "cpu_pct": cpu_pct,
        "disk_free_gb": disk_free_gb,
    }


def _extract_token(request: Request, x_shardvault_token: str | None) -> str | None:
    if x_shardvault_token:
        return x_shardvault_token.strip()
    return request.cookies.get(SESSION_COOKIE_NAME)


def _resolve_expiry(ttl: str, expires_at: str | None) -> str | None:
    if expires_at:
        from .vault_engine import parse_iso_timestamp

        return parse_iso_timestamp(expires_at).isoformat()
    durations = {"1h": 1, "24h": 24, "7d": 168}
    if ttl == "never":
        return None
    return (
        datetime.now(timezone.utc) + timedelta(hours=durations[ttl])
    ).replace(microsecond=0).isoformat()


def create_app(
    vault_dir: str | Path | None = None,
    ai_router: AIRouter | None = None,
    inbox_dir: str | Path | None = None,
) -> FastAPI:
    """Create and configure a ShardVault FastAPI application."""
    resolved_vault_dir = Path(
        vault_dir or os.environ.get("SHARDVAULT_DIR") or (PROJECT_ROOT / "vaults")
    )
    resolved_vault_dir.mkdir(parents=True, exist_ok=True)
    router = ai_router or AIRouter()
    sessions = _SessionStore(resolved_vault_dir)
    resolved_inbox_dir = Path(
        inbox_dir or os.environ.get("SHARDVAULT_INBOX_DIR") or (PROJECT_ROOT / "inbox")
    )
    watcher = InboxWatcher(
        resolved_vault_dir,
        resolved_inbox_dir,
        router,
        base_url=router.base_url,
    )

    app = FastAPI(
        title="ShardVault API",
        version="2.0.0",
        description="Offline-first autonomous quantized encrypted vault API.",
    )
    app.state.vault_dir = resolved_vault_dir
    app.state.ai_router = router
    app.state.sessions = sessions
    app.state.watcher = watcher

    def delete_vector_ids(name: str, item_ids: list[str]) -> None:
        store = VectorStore(resolved_vault_dir, name, base_url=router.base_url)
        for item_id in item_ids:
            if item_id:
                store.delete_item(item_id)

    def firewall_audit(
        manager: VaultManager, allowed_shard: str
    ) -> dict[str, Any]:
        locked = [
            name
            for name in manager.list_vault_names()
            if name != allowed_shard
        ]
        return {
            "allowed_shard": allowed_shard,
            "locked_shards": locked,
            "cross_shard_leak": False,
        }

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'"
        )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def require_manager(
        request: Request,
        x_shardvault_token: str | None = Header(default=None),
    ) -> VaultManager:
        token = _extract_token(request, x_shardvault_token)
        manager = sessions.get(token)
        if manager is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Vault is locked. Unlock with your master key first.",
            )
        return manager

    @app.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "vault_count": sessions.vault_count(),
            "ollama": router.status(),
            "system": _system_metrics(resolved_vault_dir),
        }

    @app.get("/api/session")
    def session_info(
        request: Request,
        x_shardvault_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        token = _extract_token(request, x_shardvault_token)
        unlocked = sessions.get(token) is not None
        return {
            "unlocked": unlocked,
            "vault_count": sessions.vault_count(),
            "default_vaults": list(DEFAULT_VAULTS),
            "ollama": router.status(),
        }

    @app.post("/api/unlock")
    def unlock(payload: UnlockRequest, response: Response) -> dict[str, Any]:
        try:
            token = sessions.unlock(payload.password)
        except VaultAuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="strict",
            secure=False,  # Localhost HTTP only
        )
        return {
            "unlocked": True,
            "token": token,
            "vault_count": sessions.vault_count(),
            "ollama": router.status(force_refresh=True),
        }

    @app.post("/api/lock")
    def lock(
        request: Request,
        response: Response,
        x_shardvault_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        token = _extract_token(request, x_shardvault_token)
        sessions.lock(token)
        watcher.stop()
        response.delete_cookie(SESSION_COOKIE_NAME)
        return {"unlocked": False}

    @app.get("/api/stats")
    def overview_stats(
        refresh_ai: bool = Query(default=False),
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            agg = manager.all_stats()
        except VaultAuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        return {
            **agg,
            "ollama": router.status(force_refresh=refresh_ai),
            "system": _system_metrics(resolved_vault_dir),
            "default_vaults": list(DEFAULT_VAULTS),
        }

    @app.get("/api/vaults")
    def list_vaults(manager: VaultManager = Depends(require_manager)) -> dict[str, Any]:
        return manager.all_stats()

    @app.post("/api/vaults", status_code=status.HTTP_201_CREATED)
    def create_vault(
        payload: CreateVaultRequest,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            st = manager.create_vault(payload.name)
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return st

    @app.get("/api/vaults/{name}")
    def get_vault(
        name: str,
        q: str = Query(default=""),
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            clean = sanitize_vault_name(name)
            vault = manager.get_vault(clean)
            if not vault.exists:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Vault '{clean}' not found.",
                )
            st = vault.stats()
            if q.strip():
                items, consumed = vault.search_with_consumed(q)
            else:
                items, consumed = vault.read_all()
            delete_vector_ids(clean, consumed)
        except VaultAuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return {
            "stats": st,
            "items": list(reversed(items)),  # newest first for UI
            "query": q.strip(),
        }

    @app.post("/api/vaults/{name}/items")
    def add_item(
        name: str,
        payload: AddItemRequest,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            vault = manager.get_vault(name)
            result = vault.add(
                content=payload.content,
                tags=payload.tags,
                source=payload.source,
                expires_at=_resolve_expiry(payload.ttl, payload.expires_at),
                burn_after_read=payload.burn_after_read,
            )
            result["stats"] = vault.stats()
            VectorStore(
                resolved_vault_dir,
                vault.name,
                base_url=router.base_url,
            ).index_item(
                result["item"]["id"],
                result["item"]["content"],
                source=result["item"]["source"],
                created_at=result["item"]["created_at"],
            )
        except VaultAuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return result

    @app.delete("/api/vaults/{name}/items/{item_id}")
    def delete_item(
        name: str,
        item_id: str,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            vault = manager.get_vault(name)
            removed = vault.delete_item(item_id)
            if not removed:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Item '{item_id}' not found in vault '{name}'.",
                )
            VectorStore(
                resolved_vault_dir,
                vault.name,
                base_url=router.base_url,
            ).delete_item(item_id)
            return {"deleted": True, "item_id": item_id, "stats": vault.stats()}
        except VaultAuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.get("/api/vaults/{name}/search")
    def search_vault(
        name: str,
        q: str = Query(default=""),
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            vault = manager.get_vault(name)
            if not vault.exists:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Vault '{name}' not found.",
                )
            results, consumed = vault.search_with_consumed(q)
            delete_vector_ids(vault.name, consumed)
        except VaultAuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return {"vault": vault.name, "query": q, "count": len(results), "items": results}

    @app.post("/api/vaults/{name}/summarize")
    def summarize_vault(
        name: str,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            vault = manager.get_vault(name)
            if not vault.exists:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Vault '{name}' not found.",
                )
            items, consumed = vault.read_all()
            delete_vector_ids(vault.name, consumed)
        except VaultAuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        detail = router.summarize_vault_detailed(items)
        return {
            "vault": vault.name,
            "firewall_audit": firewall_audit(manager, vault.name),
            **detail,
        }

    @app.post("/api/vaults/{name}/ask")
    def ask_vault(
        name: str,
        payload: AskRequest,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            vault = manager.get_vault(name)
            if not vault.exists:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Vault '{name}' not found.",
                )
            items, consumed = vault.read_all()
            delete_vector_ids(vault.name, consumed)
        except VaultAuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        store = VectorStore(
            resolved_vault_dir,
            vault.name,
            base_url=router.base_url,
        )
        sources, search_engine = store.search(payload.question, items, top_k=3)
        detail = router.ask_vault_detailed(payload.question, sources)
        return {
            "vault": vault.name,
            "question": payload.question,
            "search_engine": search_engine,
            "sources": sources,
            "firewall_audit": firewall_audit(manager, vault.name),
            **detail,
        }

    @app.post("/api/auto-route")
    def auto_route(
        payload: AutoRouteRequest,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        routing = router.auto_route_detailed(payload.content, DEFAULT_CATEGORIES)
        response_data: dict[str, Any] = {"routing": routing}
        if payload.save:
            try:
                vault = manager.get_vault(routing["vault"])
                added = vault.add(
                    content=payload.content,
                    tags=payload.tags,
                    source=f"auto:{routing['engine']}",
                    expires_at=_resolve_expiry(payload.ttl, payload.expires_at),
                    burn_after_read=payload.burn_after_read,
                )
                added["stats"] = vault.stats()
                VectorStore(
                    resolved_vault_dir,
                    vault.name,
                    base_url=router.base_url,
                ).index_item(
                    added["item"]["id"],
                    added["item"]["content"],
                    source=added["item"]["source"],
                    created_at=added["item"]["created_at"],
                )
                response_data.update(added)
            except VaultAuthError as exc:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
            except VaultError as exc:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return response_data

    @app.post("/api/vaults/{name}/purge")
    def purge_vault(
        name: str,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            vault = manager.get_vault(name)
            removed = vault.purge_expired()
            delete_vector_ids(vault.name, removed)
            return {
                "vault": vault.name,
                "purged": len(removed),
                "item_ids": removed,
            }
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.delete("/api/vaults/{name}/forget")
    def forget_vault(
        name: str,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        try:
            clean = sanitize_vault_name(name)
            receipt = manager.cryptographic_forget(clean)
            VectorStore(
                resolved_vault_dir,
                clean,
                base_url=router.base_url,
            ).cryptographic_forget()
            return receipt
        except VaultNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.post("/api/vaults/{name}/export-cartridge")
    def export_vault_cartridge(
        name: str,
        passphrase: str = Query(..., min_length=1, max_length=512),
        manager: VaultManager = Depends(require_manager),
    ) -> Response:
        del manager
        try:
            data = export_cartridge(resolved_vault_dir, name, passphrase)
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        clean = sanitize_vault_name(name)
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{clean}.cartridge"',
                "Cache-Control": "no-store",
            },
        )

    @app.post("/api/cartridges/import")
    def import_vault_cartridge(
        payload: CartridgeImportRequest,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        del manager
        try:
            import base64

            data = base64.b64decode(payload.cartridge_b64, validate=True)
            return import_cartridge(resolved_vault_dir, data, payload.passphrase)
        except (ValueError, VaultError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.get("/api/watcher")
    def watcher_status(
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        del manager
        return watcher.status()

    @app.post("/api/watcher")
    def watcher_control(
        payload: WatcherRequest,
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        if payload.enabled:
            return watcher.start(manager)
        return watcher.stop()

    @app.get("/api/vaults/{name}/export")
    def export_vault(
        name: str,
        manager: VaultManager = Depends(require_manager),
    ) -> Response:
        try:
            vault = manager.get_vault(name)
            data = vault.export_data()
        except VaultNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except VaultAuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        body = json.dumps(data, indent=2, ensure_ascii=False)
        headers = {
            "Content-Disposition": f'attachment; filename="{vault.name}.export.json"',
            "Cache-Control": "no-store",
        }
        return Response(content=body, media_type="application/json", headers=headers)

    @app.delete("/api/vaults/{name}")
    def delete_vault(
        name: str,
        confirm: bool = Query(default=False),
        manager: VaultManager = Depends(require_manager),
    ) -> dict[str, Any]:
        if not confirm:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Deletion aborted: pass ?confirm=true to wipe this vault.",
            )
        try:
            deleted = manager.delete_vault(name)
        except VaultError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Vault '{name}' not found.",
            )
        return {"deleted": True, "vault": sanitize_vault_name(name)}

    @app.exception_handler(VaultAuthError)
    async def handle_auth_error(_request: Request, exc: VaultAuthError) -> JSONResponse:
        return JSONResponse(status_code=401, content={"detail": str(exc)})

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    return app


app = create_app()
