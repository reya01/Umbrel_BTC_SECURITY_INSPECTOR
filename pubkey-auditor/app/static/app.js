(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  let activeScanId = null;
  let pollTimer = null;
  let currentResult = null;
  let scanGeneration = 0;

  const elements = {
    form: $("audit-form"),
    descriptor: $("descriptor"),
    scanButton: $("scan-button"),
    formError: $("form-error"),
    setupCard: $("setup-card"),
    progressCard: $("progress-card"),
    progressTitle: $("progress-title"),
    progressDetail: $("progress-detail"),
    checkedCount: $("checked-count"),
    usedCount: $("used-count"),
    results: $("results"),
    resultBanner: $("result-banner"),
    warnings: $("warnings"),
    actionList: $("action-list"),
    historySection: $("history-section"),
    historyList: $("history-list"),
    findingTemplate: $("finding-template"),
  };

  function formatBtc(sats) {
    const value = Number(sats || 0) / 100000000;
    if (value === 0) return "0";
    return value.toFixed(8).replace(/\.?0+$/, "");
  }

  function formatSats(sats) {
    return new Intl.NumberFormat().format(Number(sats || 0));
  }

  function showError(message) {
    elements.formError.textContent = message;
    elements.formError.hidden = false;
  }

  function clearError() {
    elements.formError.hidden = true;
    elements.formError.textContent = "";
  }

  async function checkConnection() {
    const pill = $("connection-pill");
    const text = $("connection-text");
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);
      let response;
      try {
        response = await fetch("/api/connection", { cache: "no-store", signal: controller.signal });
      } finally {
        clearTimeout(timeout);
      }
      const data = await response.json();
      if (!response.ok || !data.connected) throw new Error(data.error || "Unavailable");
      pill.className = "connection-pill connected";
      text.textContent = `Local mempool · block ${formatSats(data.tip_height)}`;
    } catch (error) {
      pill.className = "connection-pill disconnected";
      text.textContent = "Local mempool unavailable";
      pill.title = error.message;
    }
  }

  function setScanning(scanning) {
    elements.scanButton.disabled = scanning;
    elements.scanButton.querySelector("span").textContent = scanning ? "Checking…" : "Check my addresses";
  }

  async function startScan(event) {
    event.preventDefault();
    clearError();
    const generation = ++scanGeneration;
    clearTimeout(pollTimer);
    if (activeScanId) {
      fetch(`/api/scan/${activeScanId}`, { method: "DELETE", keepalive: true }).catch(() => {});
    }
    activeScanId = null;
    const descriptor = elements.descriptor.value.trim();
    if (!descriptor) {
      showError("Paste an xpub or watch-only descriptor first.");
      return;
    }
    if (/\b(xprv|yprv|zprv|tprv|uprv|vprv)/i.test(descriptor)) {
      showError("That looks like a private key. Never paste private keys or seed phrases. Use an xpub or watch-only descriptor.");
      return;
    }

    setScanning(true);
    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          descriptor,
          bare_type: $("bare-type").value,
          gap_limit: Number($("gap-limit").value),
          max_index: Number($("max-index").value),
          include_change: $("include-change").checked,
          strict_key_hiding: $("strict-key-hiding").checked,
        }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "The scan could not be started.");
      if (generation !== scanGeneration) return;
      activeScanId = data.id;
      elements.setupCard.hidden = true;
      elements.results.hidden = true;
      elements.progressCard.hidden = false;
      elements.progressTitle.textContent = "Deriving addresses…";
      elements.progressDetail.textContent = "Your xpub is being used only inside this app.";
      elements.checkedCount.textContent = "0";
      elements.usedCount.textContent = "0";
      window.scrollTo({ top: 0, behavior: "smooth" });
      pollScan(generation);
    } catch (error) {
      if (generation !== scanGeneration) return;
      showError(error.message);
      setScanning(false);
    }
  }

  async function pollScan(generation = scanGeneration) {
    const scanId = activeScanId;
    if (!scanId || generation !== scanGeneration) return;
    clearTimeout(pollTimer);
    try {
      const response = await fetch(`/api/scan/${scanId}`, { cache: "no-store" });
      const data = await response.json();
      if (generation !== scanGeneration || activeScanId !== scanId) return;
      if (!response.ok) throw new Error(data.error || "The scan status could not be read.");
      elements.checkedCount.textContent = formatSats(data.checked);
      elements.usedCount.textContent = formatSats(data.used);
      if (data.phase) elements.progressTitle.textContent = data.phase;
      if (data.current_set) {
        elements.progressDetail.textContent = `${data.current_set} · All blockchain lookups go to your local mempool.`;
      }
      if (data.status === "complete") {
        currentResult = data.result;
        renderResults(data.result);
        setScanning(false);
        return;
      }
      if (data.status === "error") {
        throw new Error(data.error || "The scan failed.");
      }
      pollTimer = setTimeout(() => pollScan(generation), 900);
    } catch (error) {
      if (generation !== scanGeneration || activeScanId !== scanId) return;
      elements.progressCard.hidden = true;
      elements.setupCard.hidden = false;
      showError(error.message);
      setScanning(false);
    }
  }

  function renderResults(result) {
    elements.progressCard.hidden = true;
    elements.results.hidden = false;
    currentResult = result;

    const banner = elements.resultBanner;
    banner.className = "result-banner";
    banner.replaceChildren();
    const title = document.createElement("h2");
    const copy = document.createElement("p");
    if (result.exposed_balance > 0) {
      banner.classList.add("critical");
      title.textContent = `${formatBtc(result.exposed_balance)} BTC is on addresses with revealed public keys`;
      copy.textContent = "Move the funds marked below to fresh addresses. Start with the first item and work down.";
    } else if (result.action_count > 0) {
      banner.classList.add("warning");
      title.textContent = `${result.action_count} reused address${result.action_count === 1 ? "" : "es"} still hold funds`;
      copy.textContent = "No revealed-key balance was found. Moving these coins improves privacy and avoids future key exposure.";
    } else if (result.exposed_count > 0 || result.reused_count > 0) {
      banner.classList.add("warning");
      title.textContent = "No exposed funds, but some old addresses need to stay retired";
      copy.textContent = "Nothing needs moving right now. Never send coins to the historical addresses listed below.";
    } else if (result.taproot_output_key_count > 0) {
      banner.classList.add("good");
      title.textContent = "No accidental public-key exposure found";
      copy.textContent = "Taproot output keys are visible by design. See the informational notes below; no move is required unless you enabled strict key-hiding mode.";
    } else {
      banner.classList.add("good");
      title.textContent = "No address reuse or revealed public keys found";
      copy.textContent = `Checked ${formatSats(result.scanned_addresses)} addresses through block ${formatSats(result.tip_height)}. Keep using a fresh address for every payment.`;
    }
    banner.append(title, copy);

    $("summary-scanned").textContent = formatSats(result.scanned_addresses);
    $("summary-reused").textContent = formatSats(result.reused_count);
    $("summary-exposed").textContent = formatSats(result.exposed_count);
    $("summary-balance").textContent = formatBtc(result.action_balance);

    elements.warnings.replaceChildren();
    (result.warnings || []).forEach((warning) => {
      const item = document.createElement("div");
      item.className = "warning-item";
      item.textContent = warning;
      elements.warnings.append(item);
    });

    renderFindingList(elements.actionList, result.actionable, true);
    if (result.historical && result.historical.length) {
      elements.historySection.hidden = false;
      renderFindingList(elements.historyList, result.historical, false);
    } else {
      elements.historySection.hidden = true;
      elements.historyList.replaceChildren();
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function renderFindingList(container, findings, actionable) {
    container.replaceChildren();
    if (!findings || !findings.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = actionable
        ? "No funded addresses need action. Nice work."
        : "No historical findings.";
      container.append(empty);
      return;
    }
    findings.forEach((finding) => container.append(buildFinding(finding, actionable)));
  }

  function buildFinding(finding, actionable) {
    const node = elements.findingTemplate.content.cloneNode(true);
    const article = node.querySelector("article");
    const primaryFinding = (finding.findings && finding.findings[0]) || {
      severity: finding.key_exposed ? "critical" : "warning",
      title: finding.reused ? "Address reused" : "Address finding",
      detail: "",
    };
    article.classList.add(primaryFinding.severity || "info");

    const badges = node.querySelector(".finding-badges");
    const badgeValues = [
      { text: primaryFinding.severity === "critical" ? "Action needed" : primaryFinding.severity, className: primaryFinding.severity },
      { text: finding.script_label, className: "" },
      { text: finding.role === "change" ? "Change" : finding.role === "receive" ? "Receive" : "Address", className: "" },
    ];
    badgeValues.forEach((value) => {
      const badge = document.createElement("span");
      badge.className = `badge ${value.className || ""}`.trim();
      badge.textContent = value.text;
      badges.append(badge);
    });

    const balance = node.querySelector(".finding-balance");
    balance.textContent = `${formatBtc(finding.balance)} BTC`;
    node.querySelector(".finding-title").textContent = primaryFinding.title;
    node.querySelector(".finding-detail").textContent = primaryFinding.detail;
    node.querySelector(".address-box code").textContent = finding.address;
    const copyButton = node.querySelector(".copy-button");
    copyButton.addEventListener("click", () => copyText(finding.address, copyButton));

    const meta = node.querySelector(".finding-meta");
    addMeta(meta, "Derivation path", finding.path || "—");
    addMeta(meta, "Times received", String(finding.funded_count));
    addMeta(meta, "Confirmed balance", `${formatBtc(finding.confirmed_balance)} BTC`);
    if (finding.mempool_balance) {
      addMeta(meta, "Unconfirmed", `${formatBtc(finding.mempool_balance)} BTC`);
    }

    const details = node.querySelector(".technical-content");
    if (actionable && finding.action) {
      const heading = document.createElement("strong");
      heading.textContent = "What to do";
      details.append(heading);
      const list = document.createElement("ol");
      list.className = "instructions";
      splitInstructions(finding.action).forEach((instruction) => {
        const item = document.createElement("li");
        item.textContent = instruction;
        list.append(item);
      });
      details.append(list);
    }

    (finding.findings || []).slice(1).forEach((extra) => {
      const paragraph = document.createElement("p");
      const strong = document.createElement("strong");
      strong.textContent = `${extra.title}: `;
      paragraph.append(strong, document.createTextNode(extra.detail));
      details.append(paragraph);
    });

    if (finding.exposed_pubkeys && finding.exposed_pubkeys.length) {
      addTechnical(details, "Revealed public key", finding.exposed_pubkeys.join("\n"));
    }
    if (finding.taproot_output_key) {
      addTechnical(details, "Taproot output key (visible by design)", finding.taproot_output_key);
    }
    if (finding.exposure_txids && finding.exposure_txids.length) {
      const label = document.createElement("p");
      const strong = document.createElement("strong");
      strong.textContent = "Revealing transaction";
      label.append(strong);
      details.append(label);
      finding.exposure_txids.forEach((txid) => {
        const row = document.createElement("p");
        const base = currentResult && currentResult.mempool_web_url;
        if (base && /^https?:\/\//.test(base)) {
          const link = document.createElement("a");
          link.href = `${base}/tx/${encodeURIComponent(txid)}`;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          link.textContent = txid;
          row.append(link);
        } else {
          const code = document.createElement("code");
          code.textContent = txid;
          row.append(code);
        }
        details.append(row);
      });
    }
    if (finding.utxos && finding.utxos.length) {
      const utxoText = finding.utxos
        .map((utxo) => `${utxo.txid}:${utxo.vout} · ${formatBtc(utxo.value)} BTC`)
        .join("\n");
      addTechnical(details, "Unspent outputs", utxoText);
    }
    addTechnical(details, "Script type", `${finding.script_label} (${finding.script_type})`);
    return node;
  }

  function addMeta(container, label, value) {
    const wrapper = document.createElement("div");
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = label;
    description.textContent = value;
    wrapper.append(term, description);
    container.append(wrapper);
  }

  function addTechnical(container, label, value) {
    const paragraph = document.createElement("p");
    const strong = document.createElement("strong");
    strong.textContent = `${label}: `;
    const code = document.createElement("code");
    code.className = "wrap-code";
    code.textContent = value;
    paragraph.append(strong, code);
    container.append(paragraph);
  }

  function splitInstructions(action) {
    return action
      .split(/\s+(?=\d+\.\s)/)
      .map((step) => step.replace(/^\d+\.\s*/, "").trim())
      .filter(Boolean);
  }

  async function copyText(text, button) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        fallbackCopy(text);
      }
      const original = button.textContent;
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = original; }, 1400);
    } catch (error) {
      const code = button.parentElement.querySelector("code");
      if (code) {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
      }
      button.textContent = "Selected — press Ctrl/Cmd+C";
    }
  }

  function fallbackCopy(text) {
    const helper = document.createElement("textarea");
    helper.className = "copy-helper";
    helper.setAttribute("readonly", "");
    helper.value = text;
    document.body.append(helper);
    helper.select();
    let copied = false;
    try {
      copied = document.execCommand("copy");
    } finally {
      helper.remove();
    }
    if (!copied) throw new Error("Copy command unavailable");
  }

  async function resetScan() {
    scanGeneration += 1;
    clearTimeout(pollTimer);
    if (activeScanId) {
      fetch(`/api/scan/${activeScanId}`, { method: "DELETE" }).catch(() => {});
    }
    activeScanId = null;
    currentResult = null;
    elements.descriptor.value = "";
    elements.results.hidden = true;
    elements.progressCard.hidden = true;
    elements.setupCard.hidden = false;
    clearError();
    setScanning(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
    elements.descriptor.focus();
  }

  elements.form.addEventListener("submit", startScan);
  $("new-scan").addEventListener("click", resetScan);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && activeScanId && !currentResult) pollScan(scanGeneration);
  });
  window.addEventListener("pagehide", () => {
    elements.descriptor.value = "";
    if (activeScanId) {
      fetch(`/api/scan/${activeScanId}`, { method: "DELETE", keepalive: true }).catch(() => {});
    }
  });

  checkConnection();
  setInterval(checkConnection, 60000);
})();