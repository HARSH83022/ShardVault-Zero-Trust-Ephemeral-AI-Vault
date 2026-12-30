"""Offline local AI router using Ollama with deterministic keyword fallback.

Connects strictly to the local Ollama HTTP endpoint (default:
``http://localhost:11434/api/generate``) using ``qwen2.5:1.5b`` or the model
specified via ``SHARDVAULT_MODEL``. If Ollama is offline, slow, or missing the
model, every operation transparently falls back to fast local heuristics.
"""

from __future__ import annotations

import os
import re
import time
from collections import Counter
from typing import Any
from urllib.parse import urlparse

import requests

DEFAULT_OLLAMA_URL = os.environ.get(
    "SHARDVAULT_OLLAMA_URL", "http://localhost:11434"
).rstrip("/")
DEFAULT_MODEL = os.environ.get("SHARDVAULT_MODEL", "qwen2.5:1.5b")
DEFAULT_CATEGORIES: tuple[str, ...] = ("code", "notes", "finance", "tasks", "personal")

_KEYWORD_RULES: dict[str, tuple[str, ...]] = {
    "code": (
        "def ", "class ", "function ", "const ", "let ", "import ", "from ",
        "return ", "async ", "await ", "SELECT ", "INSERT ", "CREATE TABLE",
        "git ", "docker", "kubernetes", "pytest", "npm ", "pip ", "curl ",
        "api", "endpoint", "json", "regex", "bug", "stacktrace", "traceback",
        "exception", "refactor", "algorithm", "sql", "python", "javascript",
        "typescript", "rust", "golang", "powershell", "bash", "dockerfile",
        "github", "commit", "branch", "merge", "http", "localhost", "port",
    ),
    "finance": (
        "invoice", "receipt", "payment", "paid", "salary", "budget", "tax",
        "expense", "expenses", "revenue", "profit", "refund", "bank", "account",
        "credit card", "debit", "mortgage", "rent", "subscription", "dividend",
        "stock", "etf", "crypto", "investment", "portfolio", "savings", "loan",
        "interest", "apr", "bill", "utilities", "insurance", "usd", "inr", "eur",
        "gbp", "$", "₹", "€", "£", "balance", "transfer", "wire", "upi",
    ),
    "tasks": (
        "todo", "to-do", "task", "deadline", "due ",
        "follow up", "follow-up", "schedule", "action item", "checklist",
        "urgent", "asap", "submit", "send ", "call ", "email ", "buy ", "book ",
        "fix ", "ship ", "review ", "prepare ", "finish ", "complete ",
        "tomorrow", "monday", "tuesday", "wednesday", "thursday", "friday",
        "next week", "[ ]", "[x]",
    ),
    "personal": (
        "birthday", "anniversary", "family", "reminder", "remind", "mom", "dad", "sister", "brother",
        "friend", "vacation", "trip", "flight", "hotel", "passport", "doctor",
        "dentist", "prescription", "workout", "gym", "diet", "recipe", "gift",
        "journal", "diary", "gratitude", "dream", "hobby", "movie", "book list",
        "grocery", "home", "address", "phone", "emergency", "health", "sleep",
    ),
    "notes": (
        "note", "meeting", "minutes", "summary", "idea", "brainstorm", "concept",
        "research", "article", "lecture", "chapter", "outline", "reference",
        "architecture", "design", "spec", "draft", "quote", "definition",
        "overview", " takeaways", "learn", "study", "plan", "strategy",
    ),
}

_STOPWORDS = frozenset(
    {
        "the", "and", "for", "that", "this", "with", "from", "have", "will",
        "your", "about", "into", "over", "after", "before", "been", "were",
        "are", "was", "but", "not", "all", "can", "had", "has", "its", "our",
        "out", "you", "they", "them", "their", "then", "than", "when", "what",
        "which", "who", "how", "more", "some", "such", "also", "just", "very",
        "like", "one", "two", "three", "use", "using", "used", "need", "make",
    }
)


def _ensure_local_url(url: str) -> str:
    """Validate that the configured Ollama endpoint is strictly local."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError(
            f"ShardVault enforces offline-only AI routing. Non-local host rejected: {host!r}"
        )
    return url.rstrip("/")


class AIRouter:
    """Autonomous local classifier and summarizer backed by Ollama + fallback."""

    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        timeout: float = 15.0,
        status_ttl: float = 5.0,
    ) -> None:
        self.model = model or os.environ.get("SHARDVAULT_MODEL", DEFAULT_MODEL)
        raw_url = base_url or os.environ.get("SHARDVAULT_OLLAMA_URL", DEFAULT_OLLAMA_URL)
        self.base_url = _ensure_local_url(raw_url)
        self.generate_url = f"{self.base_url}/api/generate"
        self.tags_url = f"{self.base_url}/api/tags"
        self.timeout = timeout
        self._status_ttl = status_ttl
        self._cached_status: dict[str, Any] | None = None
        self._cached_at: float = 0.0

    def status(self, force_refresh: bool = False) -> dict[str, Any]:
        """Check whether the local Ollama daemon and configured model are reachable."""
        now = time.monotonic()
        if (
            not force_refresh
            and self._cached_status is not None
            and (now - self._cached_at) < self._status_ttl
        ):
            return dict(self._cached_status)

        info: dict[str, Any] = {
            "online": False,
            "model_available": False,
            "model": self.model,
            "url": self.base_url,
            "mode": "fallback",
            "available_models": [],
        }
        try:
            resp = requests.get(self.tags_url, timeout=1.5)
            if resp.ok:
                data = resp.json()
                models = [
                    m.get("name", "")
                    for m in data.get("models", [])
                    if isinstance(m, dict) and m.get("name")
                ]
                model_base = self.model.split(":")[0]
                has_model = any(
                    m == self.model or m.startswith(f"{self.model}-") or m.split(":")[0] == model_base
                    for m in models
                )
                info["online"] = True
                info["available_models"] = models
                info["model_available"] = has_model
                info["mode"] = "ollama" if has_model else "fallback"
        except Exception:
            pass

        self._cached_status = info
        self._cached_at = now
        return dict(info)

    def _call_ollama(self, prompt: str, num_predict: int = 128) -> str | None:
        """Send a non-streaming generation request to localhost Ollama."""
        try:
            resp = requests.post(
                self.generate_url,
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "keep_alive": "10m",
                    "options": {
                        "temperature": 0,
                        "num_predict": num_predict,
                    },
                },
                timeout=self.timeout,
            )
            if not resp.ok:
                return None
            payload = resp.json()
            text = str(payload.get("response", "")).strip()
            return text or None
        except Exception:
            return None

    def _keyword_route(
        self,
        text: str,
        categories: tuple[str, ...] = DEFAULT_CATEGORIES,
    ) -> tuple[str, str]:
        """Fast deterministic keyword scoring fallback."""
        lower = text.lower()
        scores: dict[str, float] = {cat: 0.0 for cat in categories}

        # Code syntax heuristics
        if "```" in text or re.search(r"[{};]\s*$", text, flags=re.MULTILINE):
            if "code" in scores:
                scores["code"] += 2.0
        if re.search(r"\b(def|class|function|const|import|SELECT)\b", text):
            if "code" in scores:
                scores["code"] += 2.5

        # Finance currency / number heuristics
        if re.search(r"([$₹€£]\s?\d|\b\d+[.,]\d{2}\b)", text):
            if "finance" in scores:
                scores["finance"] += 2.5

        # Task checklist heuristics
        if re.search(r"^\s*[-*]\s*\[\s*[xX ]?\s*\]", text, flags=re.MULTILINE):
            if "tasks" in scores:
                scores["tasks"] += 3.0

        for category in categories:
            for keyword in _KEYWORD_RULES.get(category, ()):
                kw = keyword.lower()
                if kw in lower:
                    scores[category] += 1.5 if len(kw.strip()) >= 5 else 1.0

        best_cat = max(categories, key=lambda c: (scores[c], c == "notes"))
        if scores[best_cat] <= 0:
            return ("notes" if "notes" in categories else categories[0]), "defaulted to notes"
        return best_cat, f"keyword match (score={scores[best_cat]:.1f})"

    def auto_route_detailed(
        self,
        text: str,
        categories: tuple[str, ...] = DEFAULT_CATEGORIES,
    ) -> dict[str, Any]:
        """Classify text into the best vault and return routing metadata."""
        start = time.perf_counter()
        cleaned = text.strip()
        if not cleaned:
            default_cat = "notes" if "notes" in categories else categories[0]
            return {
                "vault": default_cat,
                "engine": "fallback",
                "model": self.model,
                "reason": "empty input",
                "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            }

        cat_list = ", ".join(categories)
        prompt = (
            "You are an offline vault classifier. Classify the text below into EXACTLY ONE "
            f"category from this list: [{cat_list}].\n"
            "Rules:\n"
            "- code: programming snippets, commands, SQL, APIs, errors, configs\n"
            "- finance: money, invoices, receipts, taxes, budgets, salaries, bills\n"
            "- tasks: work/coding/repository action items, TODOs, deadlines, checklists\n"
            "- personal: personal reminders, family, study, health, travel, birthdays, journals, recipes\n"
            "Disambiguation: personal reminders/family/study belong to personal; work/coding/repo "
            "action items belong to tasks.\n"
            "- notes: general ideas, meeting notes, summaries, research, outlines\n"
            "Reply with ONLY the single lowercase category word and nothing else.\n\n"
            f"Text:\n{cleaned[:1200]}\n\nCategory:"
        )

        st = self.status()
        if st["online"] and st["model_available"]:
            raw = self._call_ollama(prompt, num_predict=10)
            if raw:
                token = re.sub(r"[^a-z0-9_-]", "", raw.strip().lower().split()[0])
                if token in categories:
                    return {
                        "vault": token,
                        "engine": "ollama",
                        "model": self.model,
                        "reason": f"classified by {self.model}",
                        "latency_ms": round((time.perf_counter() - start) * 1000, 2),
                    }
                # Secondary check in case model responded with a short phrase
                for cat in categories:
                    if re.search(rf"\b{re.escape(cat)}\b", raw.lower()):
                        return {
                            "vault": cat,
                            "engine": "ollama",
                            "model": self.model,
                            "reason": f"classified by {self.model}",
                            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
                        }

        cat, reason = self._keyword_route(cleaned, categories)
        return {
            "vault": cat,
            "engine": "fallback",
            "model": self.model,
            "reason": reason,
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
        }

    def auto_route(
        self,
        text: str,
        categories: tuple[str, ...] = DEFAULT_CATEGORIES,
    ) -> str:
        """Classify text into the best vault category name."""
        return self.auto_route_detailed(text, categories)["vault"]

    def _fallback_summarize(self, texts: list[str], max_bullets: int = 6) -> str:
        """Extractive bullet-point summary used when Ollama is offline."""
        bullets: list[str] = []
        bullets.append(f"- Vault contains {len(texts)} item(s).")

        word_counts: Counter[str] = Counter()
        for t in texts:
            for w in re.findall(r"[a-zA-Z]{4,}", t.lower()):
                if w not in _STOPWORDS:
                    word_counts[w] += 1
        top_terms = [word for word, _ in word_counts.most_common(5)]
        if top_terms:
            bullets.append(f"- Key themes: {', '.join(top_terms)}.")

        remaining = max(1, max_bullets - len(bullets))
        for t in texts[:remaining]:
            snippet = " ".join(t.split())
            if len(snippet) > 120:
                snippet = snippet[:117].rstrip() + "..."
            bullets.append(f"- {snippet}")

        if len(texts) > remaining:
            bullets.append(f"- ...and {len(texts) - remaining} more entry/entries.")

        return "\n".join(bullets)

    def summarize_vault_detailed(self, items: list[Any]) -> dict[str, Any]:
        """Generate concise offline bullet-point summary with metadata."""
        start = time.perf_counter()
        texts: list[str] = []
        for item in items:
            if isinstance(item, dict):
                val = str(item.get("content", "")).strip()
            else:
                val = str(item).strip()
            if val:
                texts.append(val)

        if not texts:
            return {
                "summary": "- This vault is currently empty.",
                "engine": "fallback",
                "model": self.model,
                "item_count": 0,
                "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            }

        st = self.status()
        if st["online"] and st["model_available"]:
            combined_parts: list[str] = []
            total_chars = 0
            for idx, entry in enumerate(texts, start=1):
                line = f"{idx}. {entry[:400]}"
                if total_chars + len(line) > 3500:
                    combined_parts.append(f"... ({len(texts) - idx + 1} more items omitted)")
                    break
                combined_parts.append(line)
                total_chars += len(line)

            prompt = (
                "Summarize the following private vault entries into 3 to 6 concise "
                "bullet points (each starting with '- '). Be factual, brief, and clear.\n\n"
                + "\n".join(combined_parts)
                + "\n\nSummary:\n-"
            )
            raw = self._call_ollama(prompt, num_predict=220)
            if raw:
                summary = raw if raw.lstrip().startswith("-") else f"- {raw}"
                return {
                    "summary": summary.strip(),
                    "engine": "ollama",
                    "model": self.model,
                    "item_count": len(texts),
                    "latency_ms": round((time.perf_counter() - start) * 1000, 2),
                }

        return {
            "summary": self._fallback_summarize(texts),
            "engine": "fallback",
            "model": self.model,
            "item_count": len(texts),
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
        }

    def summarize_vault(self, items: list[Any]) -> str:
        """Generate a concise offline bullet-point summary of vault items."""
        return self.summarize_vault_detailed(items)["summary"]

    def ask_vault_detailed(
        self,
        question: str,
        snippets: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Answer a question using only the supplied local vault snippets."""
        start = time.perf_counter()
        cleaned_question = question.strip()
        cleaned_snippets = [
            str(snippet.get("content", "")).strip()
            for snippet in snippets
            if str(snippet.get("content", "")).strip()
        ]
        if not cleaned_question:
            return {
                "answer": "Please enter a question.",
                "engine": "fallback",
                "model": self.model,
                "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            }
        if not cleaned_snippets:
            return {
                "answer": "No relevant entries were found in this vault.",
                "engine": "fallback",
                "model": self.model,
                "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            }

        context = "\n\n".join(
            f"[Source {idx}] {snippet[:1400]}"
            for idx, snippet in enumerate(cleaned_snippets, start=1)
        )
        prompt = (
            "Answer the user's question using ONLY the private vault snippets below. "
            "Be concise and factual. If the snippets do not contain the answer, say so.\n\n"
            f"Question: {cleaned_question}\n\n"
            f"Vault snippets:\n{context}\n\n"
            "Answer:"
        )
        raw = self._call_ollama(prompt, num_predict=220)
        if raw:
            return {
                "answer": raw,
                "engine": "ollama",
                "model": self.model,
                "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            }

        fallback = " ".join(cleaned_snippets)
        if len(fallback) > 800:
            fallback = fallback[:797].rstrip() + "..."
        return {
            "answer": f"Local Ollama unavailable. Relevant snippets: {fallback}",
            "engine": "fallback",
            "model": self.model,
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
        }
