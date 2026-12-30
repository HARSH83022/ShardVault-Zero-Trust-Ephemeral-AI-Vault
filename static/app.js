(() => {
  "use strict";

  const state = {
    token: null,
    activeVault: null,
    defaultVaults: ["code", "notes", "finance", "tasks", "personal"],
    vaults: [],
    currentQuery: "",
    metricsTimer: null,
    toastTimer: null,
    cartridgeMode: "export",
  };

  const el = (id) => document.getElementById(id);

  function fmtBytes(bytes) {
    if (!bytes || bytes <= 0) return "0 B";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function showToast(message, isError = false) {
    const toast = el("toast");
    toast.textContent = message;
    toast.classList.toggle("error", isError);
    toast.classList.remove("hidden");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => toast.classList.add("hidden"), 3600);
  }

  async function api(path, options = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
    if (state.token) headers["X-ShardVault-Token"] = state.token;
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    if (resp.status === 401 && path !== "/api/unlock") {
      enterLockedState();
      throw new Error("Session locked. Unlock again.");
    }
    if (!resp.ok) {
      let detail = `Request failed (${resp.status})`;
      try {
        const body = await resp.json();
        if (body && body.detail) detail = body.detail;
      } catch (_err) {}
      throw new Error(detail);
    }
    return resp;
  }

  function updateAIBadge(ollama) {
    const online = Boolean(ollama && ollama.online && ollama.model_available);
    const label = online ? "AI Engine: Ollama" : "AI Engine: Fallback";
    const badge = el("ollama-badge");
    badge.textContent = label;
    badge.className = `status-pill ${online ? "online" : "fallback"}`;
    const unlock = el("unlock-ai-pill");
    if (unlock) {
      unlock.textContent = label;
      unlock.className = `status-pill ${online ? "online" : "fallback"}`;
    }
  }

  function renderVaultSelect() {
    const select = el("target-vault-select");
    const existing = state.vaults.map((v) => v.vault);
    const names = Array.from(new Set([...state.defaultVaults, ...existing])).sort();
    const previous = select.value || state.activeVault || "notes";
    select.innerHTML = "";
    for (const name of names) {
      const option = document.createElement("option");
      option.value = name;
      option.textContent = name;
      select.appendChild(option);
    }
    if (names.includes(previous)) select.value = previous;
  }

  function renderSidebar() {
    const list = el("vault-list");
    list.innerHTML = "";
    if (!state.vaults.length) {
      const li = document.createElement("li");
      li.className = "empty-state";
      li.textContent = "No encrypted shards yet.";
      list.appendChild(li);
      return;
    }
    for (const vault of state.vaults) {
      const li = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = `vault-item${state.activeVault === vault.vault ? " active" : ""}`;
      const name = document.createElement("span");
      name.className = "vault-name";
      const lock = document.createElement("span");
      lock.className = "lock-icon";
      lock.textContent = "●";
      const nameText = document.createElement("span");
      nameText.textContent = vault.vault;
      name.append(lock, nameText);
      const meta = document.createElement("span");
      meta.className = "vault-meta";
      meta.textContent = `${vault.item_count} · ${fmtBytes(vault.encrypted_bytes)}`;
      button.append(name, meta);
      button.addEventListener("click", () => selectVault(vault.vault));
      li.appendChild(button);
      list.appendChild(li);
    }
  }

  function formatCountdown(expiresAt) {
    if (!expiresAt) return "";
    const ms = new Date(expiresAt).getTime() - Date.now();
    if (ms <= 0) return "expired";
    const minutes = Math.floor(ms / 60000);
    if (minutes < 60) return `${minutes}m`;
    const hours = Math.floor(minutes / 60);
    if (hours < 24) return `${hours}h`;
    return `${Math.floor(hours / 24)}d`;
  }

  function renderItems(items) {
    const container = el("items-container");
    container.innerHTML = "";
    el("feed-count").textContent =
      `${items.length} entry${items.length === 1 ? "" : "s"}`;
    if (!items.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = state.currentQuery
        ? `No entries match "${state.currentQuery}".`
        : "This shard is empty.";
      container.appendChild(empty);
      return;
    }
    for (const item of items) {
      const card = document.createElement("article");
      card.className = "item-card";
      const content = document.createElement("pre");
      content.className = "item-content";
      content.textContent = item.content;
      const footer = document.createElement("div");
      footer.className = "item-footer";
      const badges = document.createElement("div");
      badges.className = "item-badges";
      const hash = document.createElement("span");
      hash.className = "item-badge hash";
      hash.textContent = `#${item.id}`;
      const source = document.createElement("span");
      source.className = "item-badge";
      source.textContent = item.source || "manual";
      badges.append(hash, source);
      if (item.expires_at) {
        const ttl = document.createElement("span");
        ttl.className = "item-badge ttl";
        ttl.textContent = `TTL ${formatCountdown(item.expires_at)}`;
        badges.appendChild(ttl);
      }
      if (item.burn_after_read) {
        const burn = document.createElement("span");
        burn.className = "item-badge burn";
        burn.textContent = "🔥 burn after reading";
        badges.appendChild(burn);
      }
      const del = document.createElement("button");
      del.type = "button";
      del.className = "btn ghost small";
      del.textContent = "Delete";
      del.addEventListener("click", () => deleteItem(item.id));
      footer.append(badges, del);
      card.append(content, footer);
      container.appendChild(card);
    }
  }

  function setVaultControlsEnabled(enabled) {
    for (const id of [
      "summarize-btn", "purge-btn", "export-btn", "forget-btn",
      "export-cartridge-btn", "search-input", "search-btn", "ask-input", "ask-btn",
    ]) {
      el(id).disabled = !enabled;
    }
  }

  async function refreshOverview(refreshAI = false) {
    try {
      const resp = await api(`/api/stats${refreshAI ? "?refresh_ai=true" : ""}`);
      const data = await resp.json();
      state.vaults = data.vaults || [];
      if (data.default_vaults) state.defaultVaults = data.default_vaults;
      el("metric-vaults").textContent = data.total_vaults || 0;
      el("metric-items").textContent = data.total_items || 0;
      el("metric-saved").textContent = `${data.space_saved_pct ?? 0}%`;
      el("metric-bytes").textContent =
        `${fmtBytes(data.total_raw_bytes)} → ${fmtBytes(data.total_encrypted_bytes)}`;
      el("metric-ephemeral").textContent = data.ephemeral_active || 0;
      if (data.system) {
        el("metric-ram").textContent = `${data.system.ram_mb} MB`;
        el("metric-cpu").textContent = `CPU ${data.system.cpu_pct}% · Free ${data.system.disk_free_gb} GB`;
      }
      updateAIBadge(data.ollama);
      renderSidebar();
      renderVaultSelect();
      if (state.activeVault && !state.vaults.some((v) => v.vault === state.activeVault)) {
        state.activeVault = state.vaults[0]?.vault || null;
      }
      if (!state.activeVault && state.vaults.length) state.activeVault = state.vaults[0].vault;
      if (state.activeVault) {
        await loadVault(state.activeVault, state.currentQuery, false);
      } else {
        el("active-vault-title").textContent = "Select a vault";
        el("active-vault-stats").textContent = "No shard selected";
        setVaultControlsEnabled(false);
        renderItems([]);
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function loadVault(name, query = "", hideSummary = true) {
    state.activeVault = name;
    state.currentQuery = query;
    renderSidebar();
    el("target-vault-select").value = name;
    if (hideSummary) el("summary-panel").classList.add("hidden");
    try {
      const q = query ? `?q=${encodeURIComponent(query)}` : "";
      const resp = await api(`/api/vaults/${encodeURIComponent(name)}${q}`);
      const data = await resp.json();
      const st = data.stats;
      el("active-vault-title").textContent = `${st.vault}.svault`;
      el("active-vault-stats").textContent =
        `${st.item_count} items · raw ${fmtBytes(st.raw_bytes)} · sealed ${fmtBytes(st.encrypted_bytes)}`;
      el("ratio-badge").textContent =
        `ratio ${st.compression_ratio}x · ${st.space_saved_pct}% saved`;
      setVaultControlsEnabled(true);
      el("clear-search-btn").classList.toggle("hidden", !query);
      renderItems(data.items);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function selectVault(name) {
    el("search-input").value = "";
    await loadVault(name, "", true);
  }

  async function deleteItem(itemId) {
    if (!state.activeVault) return;
    try {
      await api(`/api/vaults/${encodeURIComponent(state.activeVault)}/items/${encodeURIComponent(itemId)}`, {
        method: "DELETE",
      });
      showToast(`Deleted item #${itemId}`);
      await refreshOverview(false);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function captureOptions() {
    return {
      ttl: el("ttl-select").value,
      burn_after_read: el("burn-toggle").checked,
    };
  }

  async function saveToVault(vaultName, content) {
    const resp = await api(`/api/vaults/${encodeURIComponent(vaultName)}/items`, {
      method: "POST",
      body: JSON.stringify({ content, source: "dashboard", ...captureOptions() }),
    });
    const res = await resp.json();
    el("route-feedback").textContent =
      res.added ? `Saved -> ${res.vault} · #${res.item.id}` : `Duplicate -> ${res.vault}`;
    showToast(res.added ? `Saved -> ${res.vault}` : `Duplicate in ${res.vault}`);
    state.activeVault = res.vault;
    await refreshOverview(false);
  }

  async function autoRouteAndSave() {
    const content = el("quick-add-text").value.trim();
    if (!content) {
      showToast("Enter text first.", true);
      return;
    }
    const btn = el("auto-route-btn");
    btn.disabled = true;
    btn.textContent = "Routing...";
    try {
      const resp = await api("/api/auto-route", {
        method: "POST",
        body: JSON.stringify({ content, save: true, ...captureOptions() }),
      });
      const res = await resp.json();
      const route = res.routing;
      const text =
        `${res.added ? "Saved" : "Duplicate"} -> ${route.vault} via ${route.engine} · ${route.latency_ms} ms`;
      el("route-feedback").textContent = text;
      showToast(text);
      el("quick-add-text").value = "";
      state.activeVault = route.vault;
      await refreshOverview(false);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = "Auto-Route & Save";
    }
  }

  async function summarizeActiveVault() {
    if (!state.activeVault) return;
    try {
      const resp = await api(`/api/vaults/${encodeURIComponent(state.activeVault)}/summarize`, {
        method: "POST",
      });
      const data = await resp.json();
      el("summary-output").textContent = data.summary;
      el("summary-meta").textContent = `${data.engine} · ${data.latency_ms} ms`;
      el("summary-panel").classList.remove("hidden");
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function askActiveVault() {
    if (!state.activeVault) return;
    const question = el("ask-input").value.trim();
    if (!question) return;
    try {
      const resp = await api(`/api/vaults/${encodeURIComponent(state.activeVault)}/ask`, {
        method: "POST",
        body: JSON.stringify({ question }),
      });
      const data = await resp.json();
      el("ask-answer").textContent = data.answer;
      el("ask-meta").textContent =
        `${data.search_engine} · ${data.engine} · ${data.latency_ms} ms`;
      const sources = el("ask-sources");
      sources.innerHTML = "";
      for (const source of data.sources || []) {
        const snippet = document.createElement("div");
        snippet.className = "source-snippet";
        snippet.textContent =
          `#${source.item_id} · ${source.source || "manual"}\n${source.content}`;
        sources.appendChild(snippet);
      }
      const audit = data.firewall_audit || {};
      el("firewall-audit").innerHTML =
        `<span><strong>Allowed Shard:</strong> ${audit.allowed_shard || state.activeVault}</span>` +
        `<span><strong>Locked Shards:</strong> ${(audit.locked_shards || []).join(", ") || "None"}</span>` +
        `<span><strong>Cross-Shard Leak:</strong> ${audit.cross_shard_leak ? "Detected" : "None"}</span>` +
        `<span><strong>Latency:</strong> ${data.latency_ms} ms</span>`;
      el("ask-panel").classList.remove("hidden");
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function purgeActiveVault() {
    if (!state.activeVault) return;
    try {
      const resp = await api(`/api/vaults/${encodeURIComponent(state.activeVault)}/purge`, {
        method: "POST",
      });
      const data = await resp.json();
      showToast(`Purged ${data.purged} expired item(s).`);
      await refreshOverview(false);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function exportActiveVault() {
    if (!state.activeVault) return;
    try {
      const resp = await api(`/api/vaults/${encodeURIComponent(state.activeVault)}/export`);
      const blob = await resp.blob();
      downloadBlob(blob, `${state.activeVault}.export.json`);
      showToast(`Exported ${state.activeVault}.export.json`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function openForgetModal() {
    el("forget-receipt").classList.add("hidden");
    el("forget-confirm-btn").classList.remove("hidden");
    el("forget-cancel-btn").textContent = "Cancel";
    el("forget-modal").classList.remove("hidden");
  }

  async function forgetActiveVault() {
    if (!state.activeVault) return;
    const name = state.activeVault;
    try {
      const resp = await api(`/api/vaults/${encodeURIComponent(name)}/forget`, {
        method: "DELETE",
      });
      const receipt = await resp.json();
      el("forget-receipt").textContent = JSON.stringify(receipt, null, 2);
      el("forget-receipt").classList.remove("hidden");
      el("forget-confirm-btn").classList.add("hidden");
      el("forget-cancel-btn").textContent = "Close";
      state.activeVault = null;
      await refreshOverview(false);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function openCartridgeModal(mode) {
    state.cartridgeMode = mode;
    el("cartridge-passphrase").value = "";
    el("cartridge-file").value = "";
    el("cartridge-file").classList.toggle("hidden", mode !== "import");
    el("cartridge-copy").textContent =
      mode === "export"
        ? "Export the selected shard and pre-built vector index."
        : "Import a passphrase-encrypted cartridge without re-embedding.";
    el("cartridge-confirm-btn").textContent =
      mode === "export" ? "Export Cartridge" : "Import Cartridge";
    el("cartridge-modal").classList.remove("hidden");
  }

  async function confirmCartridge() {
    const passphrase = el("cartridge-passphrase").value;
    if (!passphrase) {
      showToast("Enter a cartridge passphrase.", true);
      return;
    }
    try {
      if (state.cartridgeMode === "export") {
        if (!state.activeVault) return;
        const resp = await api(
          `/api/vaults/${encodeURIComponent(state.activeVault)}/export-cartridge?passphrase=${encodeURIComponent(passphrase)}`,
          { method: "POST" }
        );
        downloadBlob(await resp.blob(), `${state.activeVault}.cartridge`);
        showToast(`Exported ${state.activeVault}.cartridge`);
      } else {
        const file = el("cartridge-file").files[0];
        if (!file) {
          showToast("Choose a .cartridge file.", true);
          return;
        }
        const bytes = await file.arrayBuffer();
        let binary = "";
        const chunk = new Uint8Array(bytes);
        for (let i = 0; i < chunk.length; i += 8192) {
          binary += String.fromCharCode(...chunk.slice(i, i + 8192));
        }
        const cartridge_b64 = btoa(binary);
        const resp = await api("/api/cartridges/import", {
          method: "POST",
          body: JSON.stringify({ cartridge_b64, passphrase }),
        });
        const data = await resp.json();
        showToast(`Imported ${data.vault}.svault`);
        await refreshOverview(false);
      }
      el("cartridge-modal").classList.add("hidden");
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function refreshWatcherStatus() {
    try {
      const resp = await api("/api/watcher");
      const data = await resp.json();
      const badge = el("watcher-toggle");
      badge.textContent = data.running ? "Inbox: Active" : "Inbox: Paused";
      badge.dataset.running = data.running ? "true" : "false";
      badge.className = `status-pill ${data.running ? "online" : "fallback"}`;
      badge.title = data.last_error || `${data.processed_count} processed`;
    } catch (_err) {
      el("watcher-toggle").textContent = "Inbox: Locked";
    }
  }

  async function toggleWatcher() {
    const enabled = el("watcher-toggle").dataset.running !== "true";
    try {
      await api("/api/watcher", {
        method: "POST",
        body: JSON.stringify({ enabled }),
      });
      await refreshWatcherStatus();
      showToast(enabled ? "Inbox watcher active." : "Inbox watcher paused.");
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function enterUnlockedState() {
    el("unlock-screen").classList.add("hidden");
    el("dashboard").classList.remove("hidden");
    el("master-key-input").value = "";
    refreshOverview(true);
    refreshWatcherStatus();
    clearInterval(state.metricsTimer);
    state.metricsTimer = setInterval(() => {
      if (document.visibilityState === "visible") {
        api("/api/health")
          .then((r) => r.json())
          .then((data) => {
            if (data.system) {
              el("metric-ram").textContent = `${data.system.ram_mb} MB`;
              el("metric-cpu").textContent =
                `CPU ${data.system.cpu_pct}% · Free ${data.system.disk_free_gb} GB`;
            }
            updateAIBadge(data.ollama);
          })
          .catch(() => {});
      }
    }, 8000);
  }

  function enterLockedState() {
    state.token = null;
    state.activeVault = null;
    state.vaults = [];
    clearInterval(state.metricsTimer);
    el("dashboard").classList.add("hidden");
    el("unlock-screen").classList.remove("hidden");
    el("master-key-input").focus();
  }

  function bindEvents() {
    el("unlock-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      el("unlock-btn").disabled = true;
      try {
        const resp = await api("/api/unlock", {
          method: "POST",
          body: JSON.stringify({ password: el("master-key-input").value }),
        });
        const data = await resp.json();
        state.token = data.token;
        updateAIBadge(data.ollama);
        enterUnlockedState();
      } catch (err) {
        el("unlock-error").textContent = err.message;
        el("unlock-error").classList.remove("hidden");
      } finally {
        el("unlock-btn").disabled = false;
      }
    });

    el("lock-btn").addEventListener("click", async () => {
      try {
        await api("/api/lock", { method: "POST" });
      } catch (_err) {}
      enterLockedState();
      showToast("Session locked.");
    });
    el("refresh-btn").addEventListener("click", () => refreshOverview(true));
    el("watcher-toggle").addEventListener("click", toggleWatcher);
    el("new-vault-toggle").addEventListener("click", () => {
      el("new-vault-form").classList.toggle("hidden");
      el("new-vault-input").focus();
    });
    el("new-vault-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = el("new-vault-input").value.trim().toLowerCase();
      if (!name) return;
      try {
        await api("/api/vaults", {
          method: "POST",
          body: JSON.stringify({ name }),
        });
        el("new-vault-input").value = "";
        el("new-vault-form").classList.add("hidden");
        state.activeVault = name;
        showToast(`Created ${name}.svault`);
        await refreshOverview(false);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el("save-selected-btn").addEventListener("click", async () => {
      const content = el("quick-add-text").value.trim();
      const target = el("target-vault-select").value;
      if (!content) return;
      try {
        await saveToVault(target, content);
        el("quick-add-text").value = "";
      } catch (err) {
        showToast(err.message, true);
      }
    });
    el("auto-route-btn").addEventListener("click", autoRouteAndSave);
    el("quick-add-text").addEventListener("keydown", (e) => {
      if (e.ctrlKey && e.key === "Enter") autoRouteAndSave();
    });
    el("ask-btn").addEventListener("click", askActiveVault);
    el("ask-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") askActiveVault();
    });
    el("summarize-btn").addEventListener("click", summarizeActiveVault);
    el("purge-btn").addEventListener("click", purgeActiveVault);
    el("export-btn").addEventListener("click", exportActiveVault);
    el("forget-btn").addEventListener("click", openForgetModal);
    el("forget-cancel-btn").addEventListener("click", () =>
      el("forget-modal").classList.add("hidden")
    );
    el("forget-confirm-btn").addEventListener("click", forgetActiveVault);
    el("export-cartridge-btn").addEventListener("click", () =>
      openCartridgeModal("export")
    );
    el("import-cartridge-btn").addEventListener("click", () =>
      openCartridgeModal("import")
    );
    el("cartridge-cancel-btn").addEventListener("click", () =>
      el("cartridge-modal").classList.add("hidden")
    );
    el("cartridge-confirm-btn").addEventListener("click", confirmCartridge);
    el("search-btn").addEventListener("click", () =>
      loadVault(state.activeVault, el("search-input").value.trim(), false)
    );
    el("search-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") loadVault(state.activeVault, e.target.value.trim(), false);
    });
    el("clear-search-btn").addEventListener("click", () => {
      el("search-input").value = "";
      loadVault(state.activeVault, "", false);
    });
  }

  async function init() {
    bindEvents();
    try {
      const resp = await fetch("/api/session");
      const data = await resp.json();
      updateAIBadge(data.ollama);
      if (data.unlocked) enterUnlockedState();
      else enterLockedState();
    } catch (_err) {
      enterLockedState();
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
