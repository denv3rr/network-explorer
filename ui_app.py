"""Local case console. It binds to loopback and never accepts a remote connection."""

import json
import logging
import os
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from cases import diff_findings, list_cases, load_findings, preferred_host, previous_result
from console import Palette, banner, field
from netutil import __version__

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NEX Console</title>
<style>
  :root {
    --bg: #07080c;
    --bg-2: #0c1016;
    --panel: #10151c;
    --panel-2: #161c26;
    --line: rgba(120, 196, 214, 0.16);
    --steel: #5ec8e0;
    --amber: #e7a44a;
    --amber-2: #ffd59a;
    --ink: #140e06;
    --text: #ebe6dc;
    --muted: #8b93a7;
    --high: #ff4d3a;
    --med: #e7a44a;
    --info: #8b93a7;
    --ok: #3dcc8e;
    --added: #3dcc8e;
    --changed: #f0c14b;
    --resolved: #7d8699;
    --shadow: 0 18px 50px rgba(0, 0, 0, 0.38);
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; min-height: 100%; background: var(--bg); color: var(--text); }
  body {
    font-family: Bahnschrift, "Segoe UI Variable Display", "Avenir Next", "Segoe UI", sans-serif;
    background:
      linear-gradient(rgba(94, 200, 224, 0.035) 1px, transparent 1px),
      linear-gradient(90deg, rgba(94, 200, 224, 0.035) 1px, transparent 1px),
      radial-gradient(880px 420px at 0% -8%, rgba(231, 164, 74, 0.16), transparent 58%),
      radial-gradient(720px 380px at 100% 0%, rgba(94, 200, 224, 0.1), transparent 52%),
      var(--bg);
    background-size: 32px 32px, 32px 32px, auto, auto, auto;
  }
  button, input { font: inherit; color: inherit; }
  button { cursor: pointer; }
  .shell { min-height: 100vh; display: flex; flex-direction: column; }
  .mast {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px 16px;
    padding: 14px 22px;
    border-bottom: 1px solid var(--line);
    background: rgba(7, 8, 12, 0.82);
    position: sticky;
    top: 0;
    z-index: 2;
  }
  .mark { display: flex; gap: 12px; align-items: stretch; }
  .bar { width: 4px; background: linear-gradient(var(--amber-2), var(--amber) 42%, var(--steel)); }
  .mark b { display: block; font-size: 20px; letter-spacing: 0.22em; font-weight: 700; line-height: 1; }
  .mark span { color: var(--steel); font-size: 11px; letter-spacing: 0.18em; text-transform: uppercase; }
  .mast-meta { display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
  .chip {
    border: 1px solid var(--line);
    color: var(--muted);
    letter-spacing: 0.14em;
    text-transform: uppercase;
    font-size: 10px;
    padding: 5px 8px;
    border-radius: 2px;
  }
  .chip.steel { color: var(--steel); border-color: rgba(94, 200, 224, 0.4); }
  .chip.amber { color: var(--amber-2); border-color: rgba(231, 164, 74, 0.45); }
  .app { display: grid; grid-template-columns: 300px 1fr; flex: 1; }
  .rail {
    border-right: 1px solid var(--line);
    background: rgba(8, 10, 14, 0.78);
    padding: 18px 16px 32px;
    overflow: auto;
  }
  .kicker {
    margin: 0 0 10px;
    color: var(--steel);
    font-size: 11px;
    letter-spacing: 0.18em;
    font-weight: 650;
    text-transform: uppercase;
  }
  .host { margin: 4px 0 8px; color: var(--amber-2); font-size: 13px; letter-spacing: 0.12em; text-transform: uppercase; }
  .timeline { margin: 0 0 18px 8px; padding-left: 14px; border-left: 1px solid rgba(94, 200, 224, 0.28); }
  .case {
    width: 100%;
    text-align: left;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 2px;
    padding: 9px 10px;
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 2px 8px;
    margin-bottom: 4px;
    position: relative;
  }
  .case::before {
    content: "";
    position: absolute;
    left: -18px;
    top: 15px;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #10161c;
    border: 1px solid var(--steel);
  }
  .case:hover { background: var(--panel); }
  .case.on { background: var(--panel-2); border-color: rgba(231, 164, 74, 0.45); }
  .case.on::before { background: var(--amber); border-color: var(--amber); box-shadow: 0 0 0 3px rgba(231, 164, 74, 0.18); }
  .case .when { font-family: "Cascadia Code", "Cascadia Mono", Consolas, monospace; font-size: 12px; }
  .case .meta { color: var(--muted); font-size: 12px; }
  .pip { color: var(--high); font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; }
  main { padding: 26px 32px 48px; overflow: auto; }
  .top { display: flex; justify-content: space-between; gap: 18px; align-items: flex-end; }
  .top h1 { margin: 2px 0 0; font-size: 36px; font-weight: 640; letter-spacing: -0.04em; line-height: 0.95; }
  .top p { margin: 8px 0 0; color: var(--muted); font-family: "Cascadia Code", Consolas, monospace; font-size: 12px; }
  .actions { display: flex; gap: 12px; align-items: center; }
  .run {
    background: var(--amber);
    color: var(--ink);
    border: 0;
    border-radius: 2px;
    padding: 11px 16px;
    font-weight: 750;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    font-size: 12px;
    box-shadow: 0 0 0 1px rgba(255, 213, 154, 0.25), 0 10px 28px rgba(231, 164, 74, 0.18);
  }
  .run:hover { background: var(--amber-2); }
  .run:disabled { opacity: 0.55; cursor: progress; }
  .status { color: var(--amber-2); font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; min-height: 1.2em; font-family: "Cascadia Code", Consolas, monospace; }
  .status.live { animation: pulse 1.1s ease-in-out infinite; }
  @keyframes pulse { 50% { opacity: 0.35; } }
  .tabs { display: flex; gap: 8px; margin: 26px 0 16px; }
  .tabs button {
    background: transparent;
    border: 1px solid var(--line);
    border-radius: 2px;
    padding: 7px 12px;
    color: var(--muted);
    letter-spacing: 0.16em;
    font-size: 11px;
    text-transform: uppercase;
  }
  .tabs button.on { color: var(--ink); background: var(--amber); border-color: var(--amber); font-weight: 700; }
  .counts { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-bottom: 8px; }
  .count {
    background: rgba(16, 21, 28, 0.92);
    border: 1px solid var(--line);
    border-top: 2px solid var(--muted);
    border-radius: 2px;
    padding: 12px 14px 14px;
    box-shadow: var(--shadow);
  }
  .count b { display: block; font-size: 40px; font-weight: 640; letter-spacing: -0.04em; font-variant-numeric: tabular-nums; line-height: 1; }
  .count span { color: var(--muted); font-size: 11px; letter-spacing: 0.16em; text-transform: uppercase; }
  .count.added { border-top-color: var(--added); }
  .count.added b { color: var(--added); }
  .count.changed { border-top-color: var(--changed); }
  .count.changed b { color: var(--changed); }
  .count.resolved { border-top-color: var(--resolved); }
  .count.resolved b { color: var(--resolved); }
  .count.same b { color: var(--text); }
  .against { color: var(--muted); font-size: 12px; letter-spacing: 0.04em; margin: 8px 0 14px; font-family: "Cascadia Code", Consolas, monospace; }
  .sockets { color: var(--steel); font-size: 12px; letter-spacing: 0.06em; margin: 0 0 14px; }
  .board { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
  .col { background: rgba(12, 16, 22, 0.9); border: 1px solid var(--line); border-radius: 2px; min-height: 240px; padding: 12px; }
  .col h3 { margin: 2px 4px 12px; font-size: 11px; letter-spacing: 0.18em; }
  .added h3 { color: var(--added); }
  .changed h3 { color: var(--changed); }
  .resolved h3 { color: var(--resolved); }
  .card {
    border-left: 3px solid var(--steel);
    background: var(--bg-2);
    margin: 0 0 8px;
    padding: 8px 10px 9px;
    border-radius: 0 2px 2px 0;
  }
  .card.high { border-color: var(--high); background: rgba(255, 77, 58, 0.06); }
  .card.medium, .card.low { border-color: var(--med); }
  .card.info { border-color: var(--steel); }
  .card-top { display: flex; justify-content: space-between; gap: 8px; align-items: baseline; }
  .card .id { font-family: "Cascadia Code", Consolas, monospace; font-size: 11px; color: var(--steel); }
  .sev { font-size: 10px; letter-spacing: 0.16em; color: var(--muted); }
  .card.high .sev { color: var(--high); }
  .card.medium .sev, .card.low .sev { color: var(--med); }
  .card .title { margin-top: 4px; line-height: 1.35; }
  .detail { margin-top: 4px; color: var(--muted); font-size: 13px; font-family: Bahnschrift, "Segoe UI", sans-serif; }
  .base-line {
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 12px;
    color: var(--muted);
    padding: 3px 0 3px 10px;
    border-left: 2px solid rgba(94, 200, 224, 0.4);
    margin: 0 0 4px;
  }
  .panel-empty {
    border: 1px dashed rgba(94, 200, 224, 0.28);
    padding: 28px 18px;
    color: var(--muted);
    letter-spacing: 0.04em;
  }
  .empty { color: var(--muted); padding: 8px; }
  .sheet { border: 1px solid var(--line); background: rgba(12, 16, 22, 0.88); }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th { text-align: left; color: var(--steel); font-size: 10px; letter-spacing: 0.16em; font-weight: 650; padding: 10px 8px; border-bottom: 1px solid var(--line); }
  td { padding: 8px; border-bottom: 1px solid rgba(94, 200, 224, 0.08); vertical-align: top; font-family: "Cascadia Code", Consolas, monospace; font-size: 12px; }
  tr:hover td { background: rgba(94, 200, 224, 0.04); }
  .tag { display: inline-block; padding: 2px 7px; border-radius: 2px; border: 1px solid var(--line); color: var(--muted); letter-spacing: 0.06em; text-transform: uppercase; font-size: 10px; }
  .tag.allowed { color: var(--high); border-color: rgba(255, 77, 58, 0.5); background: rgba(255, 77, 58, 0.08); }
  .tag.no-allow-rule, .tag.local { color: var(--ok); border-color: rgba(61, 204, 142, 0.45); }
  .tag.not-enforcing, .tag.mixed, .tag.unknown { color: var(--amber-2); border-color: rgba(231, 164, 74, 0.5); }
  .section { margin-top: 26px; }
  .section .kicker { margin-bottom: 10px; }
  .foot {
    margin-top: auto;
    display: flex;
    flex-wrap: wrap;
    gap: 8px 18px;
    padding: 10px 22px;
    border-top: 1px solid var(--line);
    background: rgba(7, 8, 12, 0.92);
    color: var(--muted);
    font-size: 10px;
    letter-spacing: 0.16em;
    text-transform: uppercase;
  }
  .foot span:last-child { margin-left: auto; letter-spacing: 0.04em; text-transform: none; }
  .error:empty { display: none; }
  .error { color: var(--high); margin-top: 12px; border: 1px solid rgba(255, 77, 58, 0.4); padding: 8px 10px; background: rgba(255, 77, 58, 0.06); }
  @media (max-width: 980px) {
    .app { grid-template-columns: 1fr; }
    .rail { border-right: 0; border-bottom: 1px solid var(--line); }
    .board, .counts { grid-template-columns: 1fr; }
    main { padding: 18px; }
    .top { flex-direction: column; align-items: flex-start; }
    .top h1 { font-size: 30px; }
    .mast { padding: 12px 14px; flex-direction: column; align-items: flex-start; }
    .mast-meta { width: 100%; justify-content: flex-start; }
    .case { grid-template-columns: 1fr; }
    .foot span:last-child { margin-left: 0; }
  }
</style>
</head>
<body>
<div class="shell">
  <header class="mast">
    <div class="mark"><div class="bar"></div><div><b>NEX</b><span>Network Explorer</span></div></div>
    <div class="mast-meta">
      <span class="chip amber">Safe profile</span>
      <span class="chip steel">127.0.0.1</span>
      <span class="chip" id="rev">{{VERSION}}</span>
    </div>
  </header>
  <div class="app">
    <aside class="rail">
      <div class="kicker">Cases</div>
      <div id="rail"></div>
    </aside>
    <main>
      <div class="top">
        <div>
          <div class="kicker" id="host-kicker">This computer</div>
          <h1 id="headline">Case match</h1>
          <p id="sub">Local assessment. Nothing on this page leaves the machine.</p>
        </div>
        <div class="actions">
          <div class="status" id="status"></div>
          <button class="run" id="run" type="button">Run audit</button>
        </div>
      </div>
      <div class="error" id="error"></div>
      <div class="tabs">
        <button type="button" id="tab-match" class="on">Match</button>
        <button type="button" id="tab-case">This case</button>
      </div>
      <div id="stage"></div>
    </main>
  </div>
  <footer class="foot">
    <span>Loopback</span>
    <span>Safe profile</span>
    <span>A listening socket is not a completed connection</span>
  </footer>
</div>
<script>
const state = { overview: null, path: "", payload: null, diff: null, tab: "match", error: "" };

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

function findingCard(item) {
  const card = el("div", "card " + (item.severity || "info"));
  const head = el("div", "card-top");
  const ident = (item.id || "FINDING") + (item.subject ? "  ·  " + item.subject : "");
  head.appendChild(el("div", "id", ident));
  head.appendChild(el("div", "sev", (item.severity || "info").toUpperCase()));
  card.appendChild(head);
  card.appendChild(el("div", "title", item.title || "Finding"));
  if (item.detail) card.appendChild(el("div", "detail", item.detail));
  return card;
}

function renderRail() {
  const rail = document.getElementById("rail");
  clear(rail);
  const hosts = (state.overview && state.overview.hosts) || [];
  if (!hosts.length) {
    rail.appendChild(el("div", "empty", "No cases yet. Run an audit to start a history."));
    return;
  }
  hosts.forEach(function (block) {
    const group = el("div", "host-block");
    group.appendChild(el("div", "host", block.host));
    const list = el("div", "timeline");
    block.cases.slice().reverse().forEach(function (row) {
      const button = el("button", "case" + (row.result === state.path ? " on" : ""));
      button.type = "button";
      button.appendChild(el("div", "when", row.generated.replace("T", " ").replace("Z", "")));
      button.appendChild(el("div", "meta", row.findings + " findings"));
      if (row.high) button.appendChild(el("div", "pip", row.high + " high"));
      button.addEventListener("click", function () { selectCase(row.result); });
      list.appendChild(button);
    });
    group.appendChild(list);
    rail.appendChild(group);
  });
}

function countBox(label, value, tone) {
  const box = el("div", "count " + tone);
  box.appendChild(el("b", "", String(value)));
  box.appendChild(el("span", "", label));
  return box;
}

function previousStamp() {
  let prev = "";
  ((state.overview && state.overview.hosts) || []).forEach(function (block) {
    (block.cases || []).forEach(function (row, index) {
      if (row.result === state.path && index > 0) prev = block.cases[index - 1].generated;
    });
  });
  return prev;
}

function socketLine() {
  const listeners = (moduleResult("listeners") || {}).listeners || [];
  if (!listeners.length) return "";
  let beyond = 0;
  let allowed = 0;
  listeners.forEach(function (row) {
    if ((row.exposure || "") !== "local") beyond += 1;
    const reach = (row.reachability || {}).state || "";
    if (reach === "allowed" || reach === "not-enforcing") allowed += 1;
  });
  return listeners.length + " sockets   ·   " + beyond + " beyond loopback   ·   " + allowed + " allowed by an inbound rule";
}

function column(className, title, items, mapItem) {
  const col = el("section", "col " + className);
  col.appendChild(el("h3", "", title));
  if (!items.length) col.appendChild(el("div", "empty", "None"));
  items.forEach(function (item) { col.appendChild(findingCard(mapItem(item))); });
  return col;
}

function renderMatch() {
  const stage = document.getElementById("stage");
  clear(stage);
  const diff = state.diff;
  if (!diff || diff.empty) {
    stage.appendChild(el("div", "panel-empty", "One case so far. The next audit matches against this one."));
    renderCaseBody(stage);
    return;
  }
  const counts = el("div", "counts");
  counts.appendChild(countBox("Added", diff.added.length, "added"));
  counts.appendChild(countBox("Changed", diff.changed.length, "changed"));
  counts.appendChild(countBox("Resolved", diff.resolved.length, "resolved"));
  counts.appendChild(countBox("Unchanged", diff.unchanged, "same"));
  stage.appendChild(counts);
  const prev = previousStamp();
  stage.appendChild(el("div", "against", prev ? "Against  " + prev.replace("T", "  ").replace("Z", " UTC") : "Against the previous case"));
  const sockets = socketLine();
  if (sockets) stage.appendChild(el("div", "sockets", sockets));
  const board = el("div", "board");
  board.appendChild(column("added", "Added", diff.added, function (item) { return item; }));
  board.appendChild(column("changed", "Changed", diff.changed, function (item) {
    const after = item.after || {};
    const before = item.before || {};
    return {
      severity: after.severity,
      id: after.id,
      title: (before.severity || "?") + " → " + (after.severity || "?") + "  " + (after.title || ""),
      detail: after.detail || ""
    };
  }));
  board.appendChild(column("resolved", "Resolved", diff.resolved, function (item) { return item; }));
  stage.appendChild(board);
}

function moduleResult(name) {
  const modules = (state.payload && state.payload.modules) || [];
  const found = modules.find(function (item) { return item.module === name; });
  return found ? found.result : null;
}

function renderCaseBody(stage) {
  const findings = (state.payload && state.payload.findings) || [];
  const wrap = el("div", "section");
  wrap.appendChild(el("div", "kicker", "Findings"));
  if (!findings.length) wrap.appendChild(el("div", "empty", "No findings in this case."));
  findings.forEach(function (item) { wrap.appendChild(findingCard(item)); });
  stage.appendChild(wrap);

  const listeners = (moduleResult("listeners") || {}).listeners || [];
  const tableWrap = el("div", "section");
  tableWrap.appendChild(el("div", "kicker", "Listening sockets"));
  if (!listeners.length) {
    tableWrap.appendChild(el("div", "empty", "No socket inventory in this case."));
  } else {
    const table = el("table");
    const head = el("tr");
    ["Socket", "Bind", "Process", "Exposure", "Firewall"].forEach(function (label) {
      head.appendChild(el("th", "", label));
    });
    const thead = el("thead");
    thead.appendChild(head);
    table.appendChild(thead);
    const body = el("tbody");
    listeners.forEach(function (row) {
      const tr = el("tr");
      tr.appendChild(el("td", "", (row.protocol || "tcp") + "/" + row.port));
      tr.appendChild(el("td", "", row.address || ""));
      tr.appendChild(el("td", "", row.process || (row.pid != null ? "pid " + row.pid : "")));
      tr.appendChild(el("td", "", row.exposure || ""));
      const reach = row.reachability || {};
      const tag = el("span", "tag " + (reach.state || ""), reach.state || "not recorded");
      const cell = el("td");
      cell.appendChild(tag);
      if (reach.detail) cell.appendChild(el("div", "detail", reach.detail));
      tr.appendChild(cell);
      body.appendChild(tr);
    });
    table.appendChild(body);
    const frame = el("div", "sheet");
    frame.appendChild(table);
    tableWrap.appendChild(frame);
  }
  stage.appendChild(tableWrap);

  const os = moduleResult("os");
  const lines = os && os.data && os.data.baseline && os.data.baseline.lines;
  if (lines && lines.length) {
    const base = el("div", "section");
    base.appendChild(el("div", "kicker", "Baseline"));
    lines.forEach(function (line) { base.appendChild(el("div", "base-line", line)); });
    stage.appendChild(base);
  }
}

function renderCase() {
  const stage = document.getElementById("stage");
  clear(stage);
  renderCaseBody(stage);
}

function render() {
  document.documentElement.dataset.ready = state.payload ? "1" : "0";
  const rev = document.getElementById("rev");
  if (state.overview && state.overview.version) rev.textContent = state.overview.version;
  document.getElementById("error").textContent = state.error || "";
  document.getElementById("tab-match").className = state.tab === "match" ? "on" : "";
  document.getElementById("tab-case").className = state.tab === "case" ? "on" : "";
  const payload = state.payload || {};
  let host = (state.overview && state.overview.hostname) || "this computer";
  ((state.overview && state.overview.hosts) || []).forEach(function (block) {
    block.cases.forEach(function (row) {
      if (row.result === state.path) host = block.host;
    });
  });
  document.getElementById("host-kicker").textContent = host;
  document.getElementById("headline").textContent = state.tab === "match" ? "Case match" : "This case";
  document.getElementById("sub").textContent = payload.generated
    ? payload.generated + "  ·  " + ((payload.findings || []).length) + " findings"
    : "Local assessment. Nothing on this page leaves the machine.";
  renderRail();
  if (state.tab === "case") renderCase();
  else renderMatch();
}

async function selectCase(path) {
  state.path = path;
  state.error = "";
  const caseResp = await fetch("/api/case?path=" + encodeURIComponent(path));
  const diffResp = await fetch("/api/diff?path=" + encodeURIComponent(path));
  if (!caseResp.ok) {
    state.error = "Could not read that case.";
    render();
    return;
  }
  state.payload = await caseResp.json();
  state.diff = diffResp.ok ? await diffResp.json() : { empty: true, added: [], changed: [], resolved: [], unchanged: 0 };
  render();
}

async function refresh() {
  const response = await fetch("/api/overview");
  state.overview = await response.json();
  const hosts = state.overview.hosts || [];
  let pick = state.path;
  if (!pick && hosts.length) {
    const preferred = hosts.find(function (block) { return block.host === state.overview.preferred; }) || hosts[0];
    const latest = preferred.cases[preferred.cases.length - 1];
    pick = latest && latest.result;
  }
  if (pick) await selectCase(pick);
  else render();
}

async function poll() {
  const job = await fetch("/api/job").then(function (response) { return response.json(); });
  const status = document.getElementById("status");
  const button = document.getElementById("run");
  if (job.running) {
    status.textContent = job.message || "Audit running";
    status.className = "status live";
    button.disabled = true;
    setTimeout(poll, 800);
    return;
  }
  status.className = "status";
  button.disabled = false;
  status.textContent = job.exit_code === 0 || job.exit_code == null ? "" : "Audit exited " + job.exit_code;
  if (job.error) state.error = job.error;
  await refresh();
}

document.getElementById("tab-match").addEventListener("click", function () {
  state.tab = "match";
  history.replaceState(null, "", "#match");
  render();
});
document.getElementById("tab-case").addEventListener("click", function () {
  state.tab = "case";
  history.replaceState(null, "", "#case");
  render();
});
if (location.hash === "#case") state.tab = "case";
document.getElementById("run").addEventListener("click", async function () {
  if (!window.confirm("Run a local audit of this computer and write a case?")) return;
  const button = document.getElementById("run");
  button.disabled = true;
  const response = await fetch("/api/audit", { method: "POST" });
  if (response.status === 409) {
    document.getElementById("status").textContent = "An audit is already running";
    poll();
    return;
  }
  if (!response.ok) {
    state.error = "Could not start the audit.";
    button.disabled = false;
    render();
    return;
  }
  poll();
});
refresh();
</script>
</body>
</html>
"""


_JOB = {"running": False, "error": "", "message": "", "exit_code": None}
_LOCK = threading.Lock()


def resolve_case_file(root: str, raw: str) -> Path:
    if not raw or raw.strip() != raw or "\x00" in raw:
        raise ValueError("missing case path")
    root_path = Path(root).resolve()
    path = Path(raw)
    if not path.is_absolute():
        path = root_path / path
    path = path.resolve()
    if path != root_path and root_path not in path.parents:
        raise ValueError("path is outside the case directory")
    if path.name != "result.json" or not path.is_file():
        raise ValueError("expected a result.json case file")
    return path


def public_diff(older: str, newer: str) -> dict:
    changes = diff_findings(load_findings(older), load_findings(newer))
    return {
        "empty": False,
        "older": older,
        "newer": newer,
        "added": changes["added"],
        "changed": changes["changed"],
        "resolved": changes["resolved"],
        "unchanged": len(changes["unchanged"]),
    }


def empty_diff() -> dict:
    return {"empty": True, "added": [], "changed": [], "resolved": [], "unchanged": 0}


def build_overview(root: str) -> dict:
    rows = list_cases(root)
    grouped = {}
    for row in rows:
        grouped.setdefault(row["host"], []).append(row)
    hosts = []
    for host, items in grouped.items():
        items = sorted(items, key=lambda item: (item["generated"], item["stamp"]))
        match = public_diff(items[-2]["result"], items[-1]["result"]) if len(items) >= 2 else empty_diff()
        hosts.append({"host": host, "cases": items, "match": match})
    hosts.sort(key=lambda item: item["cases"][-1]["generated"] if item["cases"] else "", reverse=True)
    preferred = preferred_host(root) if rows else ""
    return {"version": __version__, "hostname": preferred or "", "preferred": preferred, "hosts": hosts}


def _json(handler, status: int, payload) -> None:
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _audit_worker(case_dir: str) -> None:
    from network_explorer import _dispatch, build_parser, setup_logging

    try:
        logfile = setup_logging(silent=True)
        args = build_parser().parse_args(["--audit", "--yes", "--silent", "--case-dir", case_dir])
        code = _dispatch(args, logfile)
        with _LOCK:
            _JOB["running"] = False
            _JOB["exit_code"] = code
            _JOB["message"] = ""
            _JOB["error"] = "" if code in {0, 1} else f"Audit exited {code}"
    except Exception as exc:
        logging.exception("console audit failed")
        with _LOCK:
            _JOB["running"] = False
            _JOB["exit_code"] = 1
            _JOB["error"] = str(exc)
            _JOB["message"] = ""


def start_audit(case_dir: str) -> bool:
    with _LOCK:
        if _JOB["running"]:
            return False
        _JOB["running"] = True
        _JOB["error"] = ""
        _JOB["message"] = "Reading this computer"
        _JOB["exit_code"] = None
    threading.Thread(target=_audit_worker, args=(case_dir,), daemon=True).start()
    return True


def make_handler(case_dir: str):
    root = str(Path(case_dir).resolve())

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            logging.info("console %s", fmt % args)

        def _query(self):
            return parse_qs(urlparse(self.path).query)

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/":
                body = PAGE.replace("{{VERSION}}", __version__).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/api/overview":
                _json(self, 200, build_overview(root))
                return
            if path == "/api/job":
                with _LOCK:
                    payload = dict(_JOB)
                _json(self, 200, payload)
                return
            if path == "/api/case":
                try:
                    file_path = resolve_case_file(root, (self._query().get("path") or [""])[0])
                    payload = json.loads(file_path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    _json(self, 404, {"error": str(exc)})
                    return
                _json(self, 200, payload)
                return
            if path == "/api/diff":
                try:
                    newer = resolve_case_file(root, (self._query().get("path") or [""])[0])
                except (OSError, ValueError) as exc:
                    _json(self, 404, {"error": str(exc)})
                    return
                older = previous_result(root, str(newer))
                _json(self, 200, public_diff(older, str(newer)) if older else empty_diff())
                return
            _json(self, 404, {"error": "not found"})

        def do_POST(self):
            if urlparse(self.path).path != "/api/audit":
                _json(self, 404, {"error": "not found"})
                return
            if not start_audit(root):
                _json(self, 409, {"error": "audit already running"})
                return
            _json(self, 202, {"ok": True})

    return Handler


def serve_ui(case_dir: str, port: int = 8765, *, open_browser: bool = True, show_banner: bool = True) -> int:
    """Serve the console on 127.0.0.1. Other interfaces are refused."""
    Path(case_dir).mkdir(parents=True, exist_ok=True)
    handler = make_handler(case_dir)
    bound = None
    server = None
    for candidate in range(int(port), int(port) + 20):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", candidate), handler)
            bound = candidate
            break
        except OSError:
            continue
    if server is None or bound is None:
        print("Could not bind a loopback port for the console.")
        return 1
    url = f"http://127.0.0.1:{bound}/"
    colored = sys.stdout.isatty() or os.environ.get("NEX_COLOR") == "1"
    palette = Palette(enabled=colored)
    if show_banner:
        print(banner(__version__, palette))
    print(field("CONSOLE", url, palette, palette.HIGHLIGHT))
    print(field("CASES", str(Path(case_dir).resolve()), palette))
    print(field("BIND", "127.0.0.1 only", palette, palette.WARN))
    print(f"  {palette.MUTED}Other machines cannot open this page. Ctrl+C closes it.{palette.RESET}\n")
    if open_browser:
        threading.Timer(0.2, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nConsole closed.")
    finally:
        server.server_close()
    return 0
