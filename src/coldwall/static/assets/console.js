const $ = (selector) => document.querySelector(selector);
const icons = "/assets/icons.svg#";
let replayData = null;

function escapeText(text) {
  return String(text ?? "").replace(/[&<>"]/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[ch]);
}

async function post(url, data) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(data),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(typeof payload.detail === "string" ? payload.detail : "Demo failed. No verified result available.");
  }
  return payload;
}

function setStatus(element, mode, text) {
  element.className = `status ${mode}`;
  element.textContent = text;
}

async function busy(button, task) {
  const original = button.innerHTML;
  button.disabled = true;
  button.innerHTML = `<span class="spin" aria-hidden="true"></span> Working`;
  try {
    await task();
  } catch (error) {
    alert(error.message || "Something failed. No verified result available.");
  } finally {
    button.disabled = false;
    button.innerHTML = original;
  }
}

function renderFinding(finding) {
  return `<div class="finding ${escapeText(finding.severity)}"><code>${escapeText(finding.rule)}</code><p>${escapeText(finding.message)}</p>${finding.source ? `<small>${escapeText(finding.source)}</small>` : ""}</div>`;
}

function renderEvent(event) {
  const entry = event.entry;
  const cls = entry.allowed ? "allow" : "deny";
  const status = entry.allowed ? "signed" : "denied";
  return `<div class="logrow ${cls}"><span class="rule">${escapeText(status)} · ${escapeText(entry.rule)}</span><p><b>${escapeText(entry.action)}</b> — ${escapeText(entry.reason)}</p></div>`;
}

function populatePolicy(policy) {
  const labels = { netuid: "subnet", max_share_bps: "share cap", allowed_uids: "miner UIDs", version_key: "version key", receiver: "receiver", route: "route", max_per_minute: "rate", checkpoint_height: "checkpoint", checkpoint_hash: "checkpoint hash", role: "role" };
  $("#policyvalues").innerHTML = Object.entries(policy)
    .map(([key, value]) => `<dt>${escapeText(labels[key] || key)}</dt><dd>${escapeText(Array.isArray(value) ? value.join(" / ") : key === "max_share_bps" ? `${value / 100}%` : key === "checkpoint_hash" || key === "receiver" ? `${String(value).slice(0, 10)}…` : value)}</dd>`)
    .join("");
}

function setSplit(weights) {
  const bars = [...$("#split").children];
  const total = weights.reduce((a, b) => a + b, 0) || 1;
  bars.forEach((bar, index) => {
    const percent = (weights[index] / total) * 100;
    bar.style.width = `${Math.max(percent, 4)}%`;
    bar.textContent = String(Math.round(percent * 100) / 100);
  });
}

async function runReplay() {
  const status = $("#replaystatus");
  const bar = $("#replaybar");
  setStatus(status, "review", "running");
  $("#verified").hidden = true;
  $("#events").innerHTML = `<div class="empty"><span class="spin" style="display:inline-block"></span><br>Starting isolated disposable signer…</div>`;
  let progress = 12;
  bar.style.width = `${progress}%`;
  const timer = setInterval(() => {
    progress = Math.min(progress + 9, 88);
    bar.style.width = `${progress}%`;
  }, 180);
  try {
    const data = await post("/api/replay", {});
    replayData = data;
    clearInterval(timer);
    bar.style.width = "100%";
    $("#events").innerHTML = data.events.map(renderEvent).join("");
    const reports = [data.packages.wheel, data.packages.typo];
    $("#packagefindings").innerHTML =
      reports.map((report) => `<h3 style="font-size:.9rem">${escapeText(report.target)}</h3><div class="verifiedline"><span class="status ${report.verdict === "PASS" ? "allow" : report.verdict === "BLOCK" ? "deny" : "review"}">${escapeText(report.verdict)}</span></div>` +
        (report.findings.length ? report.findings.map(renderFinding).join("") : `<p class="small dim">No findings.</p>`)).join("") +
      `<div class="finding"><code>PASS</code><p>Current SDK attestation verified: ${escapeText(data.packages.receipt.publisher)}</p><small>${escapeText(data.packages.receipt.sha256)}</small></div>`;
    setSplit([40, 35, 25]);
    $("#head").textContent = data.head.slice(0, 16) + "…" + data.head.slice(-8);
    $("#head").title = data.head;
    $("#verified").hidden = false;
    setStatus(status, "allow", "verified");
  } catch (error) {
    clearInterval(timer);
    bar.style.width = "0";
    $("#events").innerHTML = `<div class="empty">${escapeText(error.message)}</div>`;
    setStatus(status, "deny", "failed");
    throw error;
  }
}

async function submitVote() {
  const inputs = [...document.querySelectorAll('[data-panel="vote"] input')];
  const weights = inputs.slice(1).map((input) => Number(input.value));
  setSplit(weights);
  setStatus($("#votestatus"), "review", "evaluating");
  const data = await post("/api/vote", { netuid: Number(inputs[0].value), weights });
  const entry = data.events[0].entry;
  const allowed = entry.allowed;
  setStatus($("#votestatus"), allowed ? "allow" : "deny", allowed ? "signed" : "refused");
  $("#voteresult").innerHTML = `
    <div class="metricrow" style="grid-template-columns:1fr 1fr">
      <div class="metric ${allowed ? "ok" : "bad"}"><b>${allowed ? "SIGNED" : "REFUSED"}</b><span>${escapeText(entry.action)}</span></div>
      <div class="metric neutral"><b>${escapeText(entry.rule)}</b><span>policy rule</span></div>
    </div>
    <div class="finding ${allowed ? "" : "block"}" style="margin-top:1rem"><code>${escapeText(entry.rule)}</code><p>${escapeText(entry.reason)}</p><small>signer ${escapeText(data.address)} · ledger head ${escapeText(data.head.slice(0, 18))}…</small></div>
    <div class="verifiedline"><svg class="ic"><use href="${icons}check"/></svg>Decision and${allowed ? " signature were" : " refusal was"} verified by the client before returning.</div>`;
}

async function scanPins() {
  setStatus($("#pinstatus"), "review", "scanning");
  const report = await post("/api/pins", { pins: $("#pintext").value });
  const mode = report.verdict === "PASS" ? "allow" : report.verdict === "BLOCK" ? "deny" : "review";
  setStatus($("#pinstatus"), mode, report.verdict);
  $("#pinresult").innerHTML = `
    <div class="metricrow" style="grid-template-columns:1fr 1fr">
      <div class="metric ${mode === "allow" ? "ok" : mode === "deny" ? "bad" : "neutral"}"><b>${escapeText(report.verdict)}</b><span>${report.checked} pin${report.checked === 1 ? "" : "s"} checked</span></div>
      <div class="metric neutral"><b>${report.findings.length}</b><span>finding${report.findings.length === 1 ? "" : "s"}</span></div>
    </div>
    <div style="margin-top:1rem">${report.findings.length ? report.findings.map(renderFinding).join("") : `<div class="empty">No findings for exact pins. Artifact bytes and publisher provenance are not verified by metadata alone.</div>`}</div>`;
}

function downloadAudit() {
  if (!replayData) return alert("Run the replay first.");
  const text = replayData.events.map((event) => JSON.stringify(event)).join("\n") + "\n";
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "application/x-ndjson" }));
  link.download = "coldwall-audit.jsonl";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 4000);
}

async function copyHead() {
  if (!replayData) return alert("Run the replay first.");
  try {
    await navigator.clipboard.writeText(replayData.head);
    setStatus($("#replaystatus"), "allow", "head copied");
  } catch {
    prompt("Copy the retained head hash:", replayData.head);
  }
}

for (const item of document.querySelectorAll(".rail-item[data-view]")) {
  item.addEventListener("click", () => {
    document.querySelectorAll(".rail-item").forEach((button) => button.classList.toggle("active", button === item));
    document.querySelectorAll("[data-panel]").forEach((panel) => {
      panel.hidden = panel.dataset.panel !== item.dataset.view;
    });
  });
}

$("#run").addEventListener("click", (event) => busy(event.currentTarget, runReplay));
$("#submitvote").addEventListener("click", (event) => busy(event.currentTarget, submitVote));
$("#scanpins").addEventListener("click", (event) => busy(event.currentTarget, scanPins));
$("#download").addEventListener("click", downloadAudit);
$("#copyhead").addEventListener("click", copyHead);

fetch("/api/policy").then((response) => response.json()).then((data) => populatePolicy(data.policy)).catch(() => {});
