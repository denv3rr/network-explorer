"""Local case console. It binds to loopback and never accepts a remote connection."""

import json
import logging
import os
import sys
import threading
import time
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
  .action { margin-top: 8px; color: var(--amber-2); font-size: 13px; line-height: 1.4; }
  .plain { color: var(--muted); font-size: 13px; margin: 0 0 12px; max-width: 68ch; }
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
          <p id="sub">Saved checks for this computer. Nothing on this page leaves the machine.</p>
        </div>
        <div class="actions">
          <div class="status" id="status"></div>
          <button class="run" id="run" type="button">Check this computer</button>
        </div>
      </div>
      <div class="error" id="error"></div>
      <div class="tabs">
        <button type="button" id="tab-match" class="on">What changed</button>
        <button type="button" id="tab-case">This check</button>
      </div>
      <div id="stage"></div>
    </main>
  </div>
  <footer class="foot">
    <span>This computer only</span>
    <span>Looks, does not change settings</span>
    <span>A program waiting is not someone connecting</span>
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
  if (item.suppressed) {
    card.appendChild(el("div", "detail", item.suppression_reason ? "Set aside: " + item.suppression_reason : "Set aside for now."));
  } else if (item.action) {
    card.appendChild(el("div", "action", "Do this: " + item.action));
  }
  return card;
}

function renderRail() {
  const rail = document.getElementById("rail");
  clear(rail);
  const hosts = (state.overview && state.overview.hosts) || [];
  if (!hosts.length) {
    rail.appendChild(el("div", "empty", "No saved checks yet. Use Check this computer to start."));
    return;
  }
  hosts.forEach(function (block) {
    const group = el("div", "host-block");
    group.appendChild(el("div", "host", block.host));
    const list = el("div", "timeline");
    block.cases.slice().reverse().forEach(function (row) {
      const button = el("button", "case" + (row.result === state.path ? " on" : ""));
      button.type = "button";
      button.appendChild(el("div", "when", row.generated.replace("T", " ").replace("Z", " UTC")));
      var look = row.attention != null ? row.attention : (row.high || 0);
      button.appendChild(el("div", "meta", look ? look + " to look at" : row.findings + " notes"));
      if (row.high) button.appendChild(el("div", "pip", row.high + " to fix soon"));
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
  let text = listeners.length + (listeners.length === 1 ? " program waiting" : " programs waiting");
  if (beyond) text += "  ·  " + beyond + " open to the network";
  if (allowed) text += "  ·  firewall lets " + allowed + " in";
  return text;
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
    stage.appendChild(el("div", "panel-empty", "One check so far. Check again later to see what changed."));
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
  stage.appendChild(el("div", "plain", "High and medium are the ones to change. Info is written down so the next check can show what moved."));
  const board = el("div", "board");
  board.appendChild(column("added", "Added", diff.added, function (item) { return item; }));
  board.appendChild(column("changed", "Changed", diff.changed, function (item) {
    const after = item.after || {};
    const before = item.before || {};
    var title = after.title || "";
    if ((before.severity || "") !== (after.severity || "")) {
      title = "Was " + (before.severity || "unknown") + ", now " + (after.severity || "unknown") + ". " + title;
    }
    return {
      severity: after.severity,
      id: after.id,
      subject: after.subject,
      title: title,
      detail: after.detail || "",
      action: after.action || "",
      suppressed: after.suppressed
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
  wrap.appendChild(el("div", "kicker", "What this check found"));
  wrap.appendChild(el("div", "plain", "High means fix this soon. Medium is worth changing. Low can wait. Info is a note for the next comparison."));
  if (!findings.length) wrap.appendChild(el("div", "empty", "Nothing was recorded in this check."));
  const attention = findings.filter(function (item) {
    return (item.severity === "high" || item.severity === "medium") && !item.suppressed;
  });
  const record = findings.filter(function (item) { return attention.indexOf(item) === -1; });
  if (attention.length) {
    wrap.appendChild(el("div", "kicker", "Look at these"));
    attention.forEach(function (item) { wrap.appendChild(findingCard(item)); });
  }
  if (record.length) {
    wrap.appendChild(el("div", "kicker", attention.length ? "For the record" : "Notes"));
    record.forEach(function (item) { wrap.appendChild(findingCard(item)); });
  }
  stage.appendChild(wrap);

  const listeners = (moduleResult("listeners") || {}).listeners || [];
  const tableWrap = el("div", "section");
  tableWrap.appendChild(el("div", "kicker", "Programs waiting for connections"));
  if (!listeners.length) {
    tableWrap.appendChild(el("div", "empty", "No programs are waiting for a connection in this check."));
  } else {
    const table = el("table");
    const head = el("tr");
    ["Socket", "Address", "Program", "Who can connect", "Firewall"].forEach(function (label) {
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
      const exposureWords = { local: "this computer only", all: "any address", lan: "this network" };
      tr.appendChild(el("td", "", exposureWords[row.exposure] || row.exposure || ""));
      const reach = row.reachability || {};
      const reachWords = {
        allowed: "firewall allows it",
        "no-allow-rule": "no allow rule",
        local: "only this computer",
        "not-enforcing": "firewall is off",
        mixed: "allow and block both match",
        unknown: "could not tell"
      };
      const tag = el("span", "tag " + (reach.state || ""), reachWords[reach.state] || "not recorded");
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
  document.getElementById("headline").textContent = state.tab === "match" ? "Case match" : "This check";
  var look = (payload.findings || []).filter(function (item) {
    return item && (item.severity === "high" || item.severity === "medium") && !item.suppressed;
  }).length;
  document.getElementById("sub").textContent = payload.generated
    ? payload.generated.replace("T", " ").replace("Z", " UTC") + "  ·  " + (look ? look + " to look at" : "Nothing to change")
    : "Saved checks for this computer. Nothing on this page leaves the machine.";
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
    status.textContent = job.message || "Checking this computer";
    status.className = "status live";
    button.disabled = true;
    setTimeout(poll, 800);
    return;
  }
  status.className = "status";
  button.disabled = false;
  status.textContent = job.exit_code === 0 || job.exit_code == null ? "" : "The check stopped (" + job.exit_code + ")";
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
function pageId() {
  try {
    var id = sessionStorage.getItem("nexPage");
    if (!id) {
      id = "p" + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
      sessionStorage.setItem("nexPage", id);
    }
    return id;
  } catch (err) {
    return "page";
  }
}
function pingConsole() {
  var body = JSON.stringify({ id: pageId() });
  fetch("/api/ping", {
    method: "POST",
    keepalive: true,
    headers: { "Content-Type": "application/json" },
    body: body
  }).catch(function () {});
}
pingConsole();
setInterval(pingConsole, 2000);
window.addEventListener("pageshow", pingConsole);
window.addEventListener("pagehide", function () {
  var body = JSON.stringify({ id: pageId() });
  if (navigator.sendBeacon) navigator.sendBeacon("/api/bye", new Blob([body], { type: "application/json" }));
  else fetch("/api/bye", { method: "POST", keepalive: true, headers: { "Content-Type": "application/json" }, body: body }).catch(function () {});
});
document.getElementById("run").addEventListener("click", async function () {
  if (!window.confirm("Check this computer and save the result? This only looks. It does not change any settings.")) return;
  const button = document.getElementById("run");
  button.disabled = true;
  const response = await fetch("/api/audit", { method: "POST" });
  if (response.status === 409) {
    document.getElementById("status").textContent = "A check is already running";
    poll();
    return;
  }
  if (!response.ok) {
    state.error = "Could not start the check.";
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
_PRESENCE_LOCK = threading.Lock()
_PRESENCE = {"seen": False, "pages": {}}

# A refresh sends bye, then the same tab pings again. The grace covers that gap.
# Silence is only a fallback for a crashed browser. It stays longer than a
# background tab's timer throttle, so looking away does not stop the program.
BYE_GRACE = 2.5
QUIET_AFTER = 180.0


def page_id_from_body(raw: bytes) -> str:
    """Accept ``{"id": "..."}`` or a bare token. Anything else is one shared page."""
    if not raw:
        return "page"
    token = ""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError):
        data = None
    if isinstance(data, dict):
        token = str(data.get("id") or "")
    elif isinstance(data, str):
        token = data
    else:
        token = raw.decode("utf-8", "replace")
    cleaned = "".join(ch for ch in token if ch.isalnum() or ch in "-_")[:64]
    return cleaned or "page"


def page_left(now: float, seen: bool, pages: dict, *, bye_grace: float = None, quiet: float = None) -> bool:
    """True when a browser connected and every page has since gone away.

    Each tab has its own id. Closing one tab sends bye for that id only.
    A refresh sends bye and then pings the same id, so the grace period
    keeps the process up across the reload. Another open tab keeps it up.
    A page that was never opened does not count.
    """
    if bye_grace is None:
        bye_grace = BYE_GRACE
    if quiet is None:
        quiet = QUIET_AFTER
    if not seen or not pages:
        return False
    for row in pages.values():
        if not isinstance(row, dict):
            return False
        last = float(row.get("last") or 0)
        bye = float(row.get("bye") or 0)
        # A fresh bye is the reload window. Silence must not win during it,
        # or a refresh of a quiet tab shuts the program down before the new page pings.
        in_grace = bool(bye) and (now - bye) < bye_grace
        departed = bool(bye) and not in_grace and (now - last) >= bye_grace
        silent = last > 0 and (now - last) >= quiet and not in_grace
        if not departed and not silent:
            return False
    return True


def _remember(page_id: str, *, bye: bool) -> None:
    now = time.monotonic()
    token = page_id or "page"
    with _PRESENCE_LOCK:
        _PRESENCE["seen"] = True
        pages = _PRESENCE["pages"]
        row = pages.get(token)
        if not isinstance(row, dict):
            row = {"last": 0.0, "bye": 0.0}
            pages[token] = row
        if bye:
            row["bye"] = now
        else:
            row["last"] = now
            row["bye"] = 0.0
        if len(pages) > 64:
            oldest = min(pages, key=lambda key: (pages[key].get("last") or 0, pages[key].get("bye") or 0))
            if oldest != token:
                pages.pop(oldest, None)


def note_ping(page_id: str = "page") -> None:
    _remember(page_id, bye=False)


def note_bye(page_id: str = "page") -> None:
    _remember(page_id, bye=True)


def presence_snapshot() -> tuple:
    with _PRESENCE_LOCK:
        pages = {
            key: {"last": float(row.get("last") or 0), "bye": float(row.get("bye") or 0)}
            for key, row in _PRESENCE["pages"].items()
            if isinstance(row, dict)
        }
        return bool(_PRESENCE["seen"]), pages


def reset_presence() -> None:
    with _PRESENCE_LOCK:
        _PRESENCE["seen"] = False
        _PRESENCE["pages"] = {}


def watch_until_page_leaves(server, stop: threading.Event, *, interval: float = 0.4, palette: Palette = None) -> bool:
    """Shut the loopback server down once every open page has left."""
    while not stop.wait(interval):
        seen, pages = presence_snapshot()
        if page_left(time.monotonic(), seen, pages):
            muted = palette.MUTED if palette is not None else ""
            reset = palette.RESET if palette is not None else ""
            print(f"\n  {muted}Page closed. Back at the prompt.{reset}")
            server.shutdown()
            return True
    return False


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
            _JOB["error"] = "" if code in {0, 1} else f"The check stopped ({code})."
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
        _JOB["message"] = "Checking this computer"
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

        def _read_body(self) -> bytes:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0:
                return b""
            if length > 4096:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 8192))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                return b""
            return self.rfile.read(length)

        def _empty(self, status: int) -> None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def do_POST(self):
            path = urlparse(self.path).path
            raw = self._read_body()
            if path == "/api/ping":
                note_ping(page_id_from_body(raw))
                self._empty(204)
                return
            if path == "/api/bye":
                note_bye(page_id_from_body(raw))
                self._empty(204)
                return
            if path != "/api/audit":
                _json(self, 404, {"error": "not found"})
                return
            if not start_audit(root):
                _json(self, 409, {"error": "audit already running"})
                return
            _json(self, 202, {"ok": True})

    return Handler


def bind_loopback(handler, port: int):
    """Bind 127.0.0.1, trying the next ports when one is taken.

    Port 0 asks the OS for a free port. A number past 65535 is refused
    instead of raising.
    """
    try:
        start = int(port)
    except (TypeError, ValueError):
        return None
    for candidate in range(start, start + 20):
        try:
            return ThreadingHTTPServer(("127.0.0.1", candidate), handler)
        except (OSError, OverflowError):
            continue
    return None


def serve_ui(case_dir: str, port: int = 8765, *, open_browser: bool = True, show_banner: bool = True) -> int:
    """Serve the console on 127.0.0.1. Other interfaces are refused."""
    Path(case_dir).mkdir(parents=True, exist_ok=True)
    handler = make_handler(case_dir)
    server = bind_loopback(handler, port)
    if server is None:
        print("Could not bind a loopback port for the console.")
        return 1
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    colored = sys.stdout.isatty() or os.environ.get("NEX_COLOR") == "1"
    palette = Palette(enabled=colored)
    if show_banner:
        print(banner(__version__, palette))
    print(field("CONSOLE", url, palette, palette.HIGHLIGHT))
    print(field("CASES", str(Path(case_dir).resolve()), palette))
    print(field("BIND", "127.0.0.1 only", palette, palette.WARN))
    print(f"  {palette.MUTED}Closing the browser page stops this program. Ctrl+C does the same.{palette.RESET}\n")
    reset_presence()
    if open_browser:
        threading.Timer(0.2, lambda: webbrowser.open(url)).start()
    stop = threading.Event()
    threading.Thread(
        target=watch_until_page_leaves,
        args=(server, stop),
        kwargs={"palette": palette},
        name="nex-ui-page",
        daemon=True,
    ).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\n  {palette.MUTED}Back at the prompt.{palette.RESET}")
    finally:
        stop.set()
        server.server_close()
    return 0
