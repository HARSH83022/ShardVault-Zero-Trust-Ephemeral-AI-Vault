"""ShardVault — Offline-first autonomous quantized encrypted vault system."""

from .ai_router import AIRouter, DEFAULT_CATEGORIES, DEFAULT_MODEL, DEFAULT_OLLAMA_URL
from .vault_engine import (
    DEFAULT_VAULTS,
    ShardVault,
    VaultAuthError,
    VaultError,
    VaultManager,
    VaultNotFoundError,
    sanitize_vault_name,
)

__version__ = "2.0.0"

__all__ = [
    "__version__",
    "AIRouter",
    "DEFAULT_CATEGORIES",
    "DEFAULT_MODEL",
    "DEFAULT_OLLAMA_URL",
    "DEFAULT_VAULTS",
    "ShardVault",
    "VaultAuthError",
    "VaultError",
    "VaultManager",
    "VaultNotFoundError",
    "sanitize_vault_name",
]
