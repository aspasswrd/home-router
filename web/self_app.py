#!/usr/bin/env python3
import hashlib
import hmac
import html
import http.cookies
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from router_data import device_modes, dhcp_leases, load_env, load_json
from router_paths import ROUTER_ENV
from router_profiles import active_transport, transport_state

BIND = load_env(ROUTER_ENV)["LAN_IP"]
PORT = 80
STATE_FILE = "/etc/router/device-vpn-modes.json"
LEASES_FILE = "/var/lib/misc/dnsmasq.leases"
ADMIN_PASSWORD_FILE = "/etc/router/admin-password.json"
SESSION_COOKIE = "router_admin"
SESSION_TTL = 12 * 3600

STATUS_CMD = ["/usr/local/sbin/router-status-json"]
SET_MODE_CMD = ["/usr/bin/sudo", "-n", "/usr/local/sbin/router-set-device-mode"]
RESTART_XRAY_CMD = ["/usr/bin/sudo", "-n", "/usr/local/sbin/router-restart-xray"]
SIMPLE_NAT_CMD = ["/usr/bin/sudo", "-n", "/usr/local/sbin/router-rollback-simple-nat"]
SELECTIVE_VPN_CMD = ["/usr/bin/sudo", "-n", "/usr/local/sbin/router-restore-selective-vpn"]
BACKUP_CMD = ["/usr/bin/sudo", "-n", "/usr/local/sbin/router-backup-configs"]
SUBSCRIPTION_CMD = ["/usr/bin/sudo", "-n", "/usr/local/sbin/router-vpn-subscription"]

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
MODES = [
    ("direct", "Напрямую", "VPN не используется"),
    ("selective", "Выборочно", "Заблокированное в РФ — через VPN"),
    ("foreign", "Всё кроме РФ", "Всё зарубежное — через VPN"),
    ("force", "Всё через VPN", "Даже российские сайты — через VPN"),
]


def load_state():
    return device_modes()


def vpn_transport():
    return active_transport()


def vpn_transport_state():
    return transport_state()


def subscription_command(command, payload=None):
    try:
        result = subprocess.run(
            SUBSCRIPTION_CMD + [command],
            input=json.dumps(payload or {}),
            capture_output=True,
            text=True,
            timeout=45,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "subscription operation timed out"}
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        data = {"ok": False, "error": "subscription helper failed"}
    if result.returncode != 0:
        data["ok"] = False
        data.setdefault("error", result.stderr.strip() or "subscription helper failed")
    return data


def parse_leases():
    return dhcp_leases()


def verify_admin_password(password):
    if not os.path.exists(ADMIN_PASSWORD_FILE):
        return False
    with open(ADMIN_PASSWORD_FILE) as f:
        data = json.load(f)
    salt = bytes.fromhex(data["salt"])
    computed = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, data.get("iterations", 200_000)
    ).hex()
    return hmac.compare_digest(computed, data["hash"])


SESSIONS = {}


def create_session():
    token = secrets.token_hex(32)
    SESSIONS[token] = time.time() + SESSION_TTL
    return token


def drop_session(token):
    SESSIONS.pop(token, None)


def is_valid_session(token):
    if not token:
        return False
    expiry = SESSIONS.get(token)
    if expiry is None:
        return False
    if expiry < time.time():
        del SESSIONS[token]
        return False
    return True


def session_token_from_headers(headers):
    raw = headers.get("Cookie")
    if not raw:
        return None
    cookies = http.cookies.SimpleCookie()
    cookies.load(raw)
    morsel = cookies.get(SESSION_COOKIE)
    return morsel.value if morsel else None


def neighbor_lookup(ip):
    out = subprocess.run(
        ["ip", "-j", "neighbor", "show", ip], capture_output=True, text=True
    ).stdout
    try:
        entries = json.loads(out or "[]")
    except json.JSONDecodeError:
        entries = []
    for entry in entries:
        lladdr = entry.get("lladdr")
        state = entry.get("state") or []
        if lladdr and "FAILED" not in state:
            return lladdr.lower()
    return None


def kick_arp(ip):
    # Sending any packet toward `ip` makes the kernel resolve/refresh its
    # neighbor-table entry as a side effect of routing it - no capabilities
    # needed, unlike shelling out to `ping` (which wants CAP_NET_RAW).
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((ip, 9))
            s.send(b"")
    except OSError:
        pass


def resolve_mac(ip):
    mac = neighbor_lookup(ip)
    if mac:
        return mac
    kick_arp(ip)
    return neighbor_lookup(ip)


def apply_set_mode(mac, mode, name=None):
    cmd = list(SET_MODE_CMD) + [mac, mode]
    if name:
        cmd.append(str(name)[:40])
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(
            "set-mode failed: cmd=%r rc=%s stdout=%r stderr=%r"
            % (cmd, result.returncode, result.stdout, result.stderr),
            file=sys.stderr,
        )
        return False, result.stderr.strip()
    return True, None


def build_admin_devices():
    state = load_state()
    leases = parse_leases()
    devices = []
    for mac, entry in state.items():
        lease = leases.get(mac)
        devices.append({
            "mac": mac,
            "name": entry.get("name"),
            "mode": entry.get("mode"),
            "ip": lease["ip"] if lease else None,
            "online": lease is not None,
        })
    new_devices = [
        {"mac": mac, "ip": lease["ip"]}
        for mac, lease in leases.items() if mac not in state
    ]
    devices.sort(key=lambda item: (not item["online"], (item.get("name") or "").lower(), item["mac"]))
    new_devices.sort(key=lambda item: item["ip"])
    return {"devices": devices, "newDevices": new_devices}


def mode_cards_html(selected_mode):
    # Plain buttons, not <label>+<input type="radio">: clicking a label that
    # wraps a form control makes the browser dispatch a second, synthetic
    # click on the control itself, which bubbles back up through the label -
    # so a listener on the label fires twice per tap. A button sidesteps that
    # native-forwarding behavior entirely.
    parts = []
    for mode_id, label, desc in MODES:
        selected = mode_id == selected_mode
        parts.append(
            '<button type="button" class="mode-card{sel}" data-mode="{id}" '
            'role="radio" aria-checked="{checked}">'
            '<span class="mc-head"><span class="mode-dot {id}"></span><b>{label}</b></span>'
            "<p>{desc}</p>"
            '<span class="check"><svg viewBox="0 0 12 12" fill="none" stroke-width="2" '
            'stroke-linecap="round" stroke-linejoin="round">'
            '<path d="M2.5 6.2 5 8.7l4.5-5"/></svg></span>'
            "</button>".format(
                sel=" selected" if selected else "",
                id=mode_id,
                checked="true" if selected else "false",
                label=html.escape(label),
                desc=html.escape(desc),
            )
        )
    return "".join(parts)


KNOWN_PANEL = """
<div class="panel" id="known-panel">
  <div class="panel-head"><h2>Твоё устройство</h2><p>Определено автоматически по адресу в сети</p></div>
  <div class="panel-body">
    <div class="device-id">
      <div class="avatar"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
        stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2.5" width="12" height="19" rx="2.5"/>
        <path d="M10.5 18.2h3"/></svg></div>
      <div style="flex:1; min-width:0;">
        <input class="device-name" id="device-name-input" value="{name}" />
        <div class="device-meta">{meta}</div>
      </div>
    </div>
    <div class="mode-grid" id="mode-grid" role="radiogroup" aria-label="Режим VPN">{cards}</div>
  </div>
</div>
"""

ONBOARD_PANEL = """
<div class="panel" id="new-panel">
  <div class="panel-head"><h2>Мы тебя не узнали</h2><p>Похоже, это устройство впервые в сети — дай ему имя</p></div>
  <div class="onboard-body">
    <div class="field"><label for="onboard-name">Имя устройства</label>
      <input id="onboard-name" type="text" placeholder="Например, «Ноутбук Пети»" /></div>
    <div class="device-meta" style="margin-bottom:16px;">{meta}</div>
    <div class="mode-grid" id="onboard-mode-grid" role="radiogroup" aria-label="Режим VPN"
         style="margin-bottom:16px;">{cards}</div>
    <button class="btn btn-primary" id="onboard-btn">Продолжить</button>
  </div>
</div>
"""

UNRESOLVED_PANEL = """
<div class="panel"><div class="panel-head"><h2>Не удалось определить устройство</h2>
<p>Обнови страницу через несколько секунд</p></div></div>
"""


def render_page(mac, ip, entry):
    if not mac:
        body = UNRESOLVED_PANEL
    elif entry is not None:
        body = KNOWN_PANEL.format(
            name=html.escape(entry["name"]),
            meta=html.escape("%s · %s" % (ip, mac)),
            cards=mode_cards_html(entry["mode"]),
        )
    else:
        body = ONBOARD_PANEL.format(
            meta=html.escape("%s · %s" % (ip, mac)),
            cards=mode_cards_html("selective"),
        )
    return PAGE_TEMPLATE.replace("__BODY__", body).replace("__CLIENT_IP__", html.escape(ip))


STYLE_CSS = """
:root {
  --ground: #eef1f4; --panel: #ffffff; --panel-2: #f5f7f9; --ink: #1a222c;
  --muted: #5c6b7a; --faint: #8996a3; --border: rgba(26,34,44,.12); --border-strong: rgba(26,34,44,.2);
  --accent: #b3702f; --accent-ink: #fffaf3; --accent-soft: rgba(179,112,47,.12);
  --good: #2f8f57; --good-soft: rgba(47,143,87,.12);
  --bad: #c14343; --bad-soft: rgba(193,67,67,.12);
  --offline: #8996a3; --offline-soft: rgba(137,150,163,.14);
  --shadow: 0 1px 2px rgba(20,26,32,.05), 0 10px 28px -16px rgba(20,26,32,.22);
  --radius-s: 6px; --radius: 12px; --radius-l: 16px;
  --font-ui: -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, "SF Mono", "Cascadia Mono", "Roboto Mono", Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root { --ground: #0e1318; --panel: #161d24; --panel-2: #1c242c; --ink: #e9edf1;
    --muted: #93a1ae; --faint: #62707d; --border: rgba(255,255,255,.08); --border-strong: rgba(255,255,255,.16);
    --accent: #dd9c56; --accent-ink: #21160a; --accent-soft: rgba(221,156,86,.14);
    --good: #4fbb79; --good-soft: rgba(79,187,121,.14);
    --bad: #e1696c; --bad-soft: rgba(225,105,108,.14);
    --offline: #6b7784; --offline-soft: rgba(107,119,132,.18);
    --shadow: 0 1px 2px rgba(0,0,0,.4), 0 14px 32px -16px rgba(0,0,0,.6); }
}
:root[data-theme="dark"] { --ground: #0e1318; --panel: #161d24; --panel-2: #1c242c; --ink: #e9edf1;
  --muted: #93a1ae; --faint: #62707d; --border: rgba(255,255,255,.08); --border-strong: rgba(255,255,255,.16);
  --accent: #dd9c56; --accent-ink: #21160a; --accent-soft: rgba(221,156,86,.14);
  --good: #4fbb79; --good-soft: rgba(79,187,121,.14);
  --bad: #e1696c; --bad-soft: rgba(225,105,108,.14);
  --offline: #6b7784; --offline-soft: rgba(107,119,132,.18);
  --shadow: 0 1px 2px rgba(0,0,0,.4), 0 14px 32px -16px rgba(0,0,0,.6); }
:root[data-theme="light"] { --ground: #eef1f4; --panel: #ffffff; --panel-2: #f5f7f9; --ink: #1a222c;
  --muted: #5c6b7a; --faint: #8996a3; --border: rgba(26,34,44,.12); --border-strong: rgba(26,34,44,.2);
  --accent: #b3702f; --accent-ink: #fffaf3; --accent-soft: rgba(179,112,47,.12);
  --good: #2f8f57; --good-soft: rgba(47,143,87,.12);
  --bad: #c14343; --bad-soft: rgba(193,67,67,.12);
  --offline: #8996a3; --offline-soft: rgba(137,150,163,.14);
  --shadow: 0 1px 2px rgba(20,26,32,.05), 0 10px 28px -16px rgba(20,26,32,.22); }
* { box-sizing: border-box; }
html, body { height: 100%; }
body { margin: 0; background: var(--ground); color: var(--ink); font-family: var(--font-ui);
  font-size: 15px; line-height: 1.5; -webkit-font-smoothing: antialiased; }
h1, h2, h3 { text-wrap: balance; margin: 0; }
button, select { font-family: inherit; }
@media (prefers-reduced-motion: reduce) { *, *::before, *::after {
  animation-duration: .001ms !important; transition-duration: .001ms !important; } }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: var(--radius-s); }
.hidden { display: none !important; }
.page-shell { max-width: 460px; margin: 0 auto; padding: 22px 18px 40px; display: flex; flex-direction: column; gap: 16px; }
.brand { display: flex; align-items: center; gap: 10px; padding: 6px 2px 4px; }
.brand .mark { width: 32px; height: 32px; border-radius: 9px; background: var(--ink); color: var(--ground);
  display: flex; align-items: center; justify-content: center; flex: none; }
.brand .mark svg { width: 17px; height: 17px; }
.brand .lockup b { display: block; font-size: 14.5px; }
.brand .lockup span { display: block; font-family: var(--font-mono); font-size: 11px; color: var(--muted); }
.panel { background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius-l); box-shadow: var(--shadow); }
.panel-head { padding: 18px 18px 4px; }
.panel-head h2 { font-size: 15px; font-weight: 700; }
.panel-head p { margin: 3px 0 0; font-size: 12.5px; color: var(--muted); }
.panel-body { padding: 14px 18px 18px; }
.device-id { display: flex; align-items: center; gap: 12px; }
.device-id .avatar { width: 42px; height: 42px; border-radius: 12px; background: var(--accent-soft); color: var(--accent);
  display: flex; align-items: center; justify-content: center; flex: none; }
.device-id .avatar svg { width: 21px; height: 21px; }
.device-name { background: transparent; border: 1px solid transparent; border-radius: var(--radius-s);
  padding: 3px 6px; margin-left: -7px; font-weight: 700; font-size: 16px; color: var(--ink); width: 100%; }
.device-name:hover { border-color: var(--border); }
.device-name:focus { border-color: var(--accent); background: var(--panel-2); }
.device-meta { font-family: var(--font-mono); font-size: 11.5px; color: var(--faint); margin-top: 1px; }
.mode-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 16px; }
.mode-card { position: relative; display: block; width: 100%; text-align: left; appearance: none;
  border: 1.5px solid var(--border-strong); border-radius: var(--radius); font: inherit; color: inherit;
  padding: 13px 13px 12px; cursor: pointer; background: var(--panel-2); transition: border-color .12s ease, background .12s ease; }
.mode-card:hover { border-color: var(--faint); }
.mode-card .mc-head { display: flex; align-items: center; gap: 7px; margin-bottom: 5px; }
.mode-dot { width: 8px; height: 8px; border-radius: 50%; flex: none; }
.mode-dot.direct { background: var(--offline); }
.mode-dot.selective { background: var(--good); }
.mode-dot.foreign { background: var(--accent); }
.mode-dot.force { background: var(--bad); }
.mode-card b { font-size: 13.5px; }
.mode-card p { margin: 0; font-size: 11.5px; color: var(--muted); line-height: 1.4; }
.mode-card.selected { border-color: var(--accent); background: var(--accent-soft); }
.mode-card.selected b { color: var(--accent); }
.mode-card .check { position: absolute; top: 10px; right: 10px; width: 16px; height: 16px; border-radius: 50%;
  border: 1.5px solid var(--border-strong); background: var(--panel); display: flex; align-items: center; justify-content: center; }
.mode-card.selected .check { border-color: var(--accent); background: var(--accent); }
.mode-card .check svg { display: none; width: 10px; height: 10px; stroke: var(--accent-ink); }
.mode-card.selected .check svg { display: block; }
.status-hero { display: flex; align-items: center; gap: 13px; padding: 2px 0 16px; }
.status-hero .led-big { width: 13px; height: 13px; border-radius: 50%; flex: none; background: var(--offline); }
.status-hero .led-big.good { background: var(--good); box-shadow: 0 0 0 5px var(--good-soft); }
.status-hero .led-big.bad { background: var(--bad); box-shadow: 0 0 0 5px var(--bad-soft); }
.status-hero b { display: block; font-size: 15px; }
.status-hero span { display: block; font-size: 12.5px; color: var(--muted); margin-top: 1px; }
.status-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.stat-tile { background: var(--panel-2); border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 13px; }
.stat-tile b.label { display: block; font-size: 10.5px; text-transform: uppercase; letter-spacing: .06em; color: var(--faint); font-weight: 700; margin-bottom: 7px; }
.stat-tile .val { font-size: 15px; font-weight: 700; font-variant-numeric: tabular-nums; }
.stat-tile .sub { font-size: 11.5px; color: var(--muted); margin-top: 2px; font-family: var(--font-mono); }
.field { margin-bottom: 14px; }
.field label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px; text-transform: uppercase; letter-spacing: .06em; font-weight: 600; }
.field input { width: 100%; background: var(--panel-2); border: 1px solid var(--border-strong); border-radius: var(--radius-s);
  padding: 10px 12px; color: var(--ink); font-size: 14px; }
.field input:focus { border-color: var(--accent); }
.btn { appearance: none; border: 1px solid transparent; border-radius: var(--radius-s); padding: 11px 16px;
  font-size: 13.5px; font-weight: 700; cursor: pointer; display: inline-flex; align-items: center; gap: 8px; transition: filter .12s ease; }
.btn:hover { filter: brightness(1.04); }
.btn-primary { background: var(--accent); color: var(--accent-ink); width: 100%; justify-content: center; }
#toast-root { position: fixed; left: 12px; right: 12px; bottom: 16px; display: flex; flex-direction: column; align-items: center; gap: 8px; z-index: 60; }
.toast { background: var(--ink); color: var(--ground); padding: 11px 16px; border-radius: var(--radius-s);
  font-size: 13px; box-shadow: var(--shadow); display: flex; align-items: center; gap: 9px; max-width: 380px; animation: toast-in .18s ease; }
@keyframes toast-in { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: none; } }
@media (max-width: 420px) { .mode-grid { grid-template-columns: 1fr; } .status-grid { grid-template-columns: 1fr; } }
"""

PAGE_SCRIPT = """
(function () {
  "use strict";
  function $(sel, root) { return (root || document).querySelector(sel); }
  function $all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  function toast(text) {
    var root = $("#toast-root");
    var el = document.createElement("div");
    el.className = "toast";
    el.innerHTML = "<span></span>";
    el.firstChild.textContent = text;
    root.appendChild(el);
    setTimeout(function () {
      el.style.transition = "opacity .2s ease";
      el.style.opacity = "0";
      setTimeout(function () { el.remove(); }, 220);
    }, 2400);
  }

  function postMode(mode, name) {
    var body = { mode: mode };
    if (name) body.name = name;
    return fetch("/api/mode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); });
  }

  function selectModeCard(grid, mode) {
    $all(".mode-card", grid).forEach(function (card) {
      var isSelected = card.getAttribute("data-mode") === mode;
      card.classList.toggle("selected", isSelected);
      card.setAttribute("aria-checked", isSelected ? "true" : "false");
    });
  }

  var knownPanel = $("#known-panel");
  if (knownPanel) {
    var grid = $("#mode-grid", knownPanel);
    $all(".mode-card", grid).forEach(function (card) {
      card.addEventListener("click", function () {
        var mode = card.getAttribute("data-mode");
        postMode(mode).then(function (res) {
          if (!res.ok) { toast("Не получилось: " + (res.body.error || "ошибка")); return; }
          selectModeCard(grid, mode);
          toast("Режим обновлён");
        });
      });
    });

    var nameInput = $("#device-name-input");
    nameInput.addEventListener("change", function () {
      var val = nameInput.value.trim() || "устройство";
      nameInput.value = val;
      var currentMode = $(".mode-card.selected", grid);
      var mode = currentMode ? currentMode.getAttribute("data-mode") : "selective";
      postMode(mode, val).then(function (res) {
        if (!res.ok) { toast("Не получилось переименовать"); return; }
        toast("Имя обновлено");
      });
    });
  }

  var onboardBtn = $("#onboard-btn");
  if (onboardBtn) {
    var onboardGrid = $("#onboard-mode-grid");
    onboardBtn.addEventListener("click", function () {
      var name = $("#onboard-name").value.trim() || "новое устройство";
      var selected = $(".mode-card.selected", onboardGrid);
      var mode = selected ? selected.getAttribute("data-mode") : "selective";
      postMode(mode, name).then(function (res) {
        if (!res.ok) { toast("Не получилось: " + (res.body.error || "ошибка")); return; }
        toast(name + ": добавлено");
        setTimeout(function () { location.reload(); }, 500);
      });
    });
    $all(".mode-card", onboardGrid).forEach(function (card) {
      card.addEventListener("click", function () {
        selectModeCard(onboardGrid, card.getAttribute("data-mode"));
      });
    });
  }

  function refreshStatus() {
    fetch("/api/status").then(function (r) { return r.json(); }).then(function (s) {
      var isDown = s.mode === "simple-nat";
      var healthy = !isDown && s.services && s.services["xray-router"] === "active" &&
        (s.transport !== "naive" || s.services["naive-router"] === "active");
      $("#status-led").className = "led-big " + (healthy ? "good" : "bad");
      $("#status-title").textContent = isDown ? "VPN временно отключён" : (healthy ? "VPN-профиль активен" : "VPN требует внимания");
      $("#status-sub").textContent = isDown
        ? "Роутер в аварийном режиме — весь интернет идёт напрямую"
        : (healthy ? (s.transport === "naive" ? "Активен профиль NaiveProxy" : "Активен профиль VLESS/XHTTP") : "Один из локальных VPN-сервисов не запущен");
      $("#lease-count").textContent = s.leaseCount != null ? s.leaseCount : "—";

      var netState = $("#network-state");
      if (netState) {
        if (s.lte && s.lte.operator) {
          netState.textContent = s.lte.operator + (s.lte.quality ? " · " + s.lte.quality : "");
        } else {
          netState.textContent = "home.lan";
        }
      }
    }).catch(function () {});
  }
  refreshStatus();
  setInterval(refreshStatus, 5000);

})();
"""

PAGE_TEMPLATE = (
    "<meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    "<title>Мой интернет — home.lan</title>\n"
    "<link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%233b82f6'/%3E%3C/svg%3E\">\n"
    "<style>" + STYLE_CSS + "</style>\n"
    "<div class=\"page-shell\">\n"
    "  <div class=\"brand\">\n"
    "    <div class=\"mark\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" "
    "stroke-width=\"1.8\" stroke-linecap=\"round\">\n"
    "      <path d=\"M12 3v4M8 9a4 4 0 0 1 8 0v2H8V9Z\"/><rect x=\"4\" y=\"11\" width=\"16\" height=\"9\" rx=\"2\"/>\n"
    "      <circle cx=\"9\" cy=\"15.5\" r=\".6\" fill=\"currentColor\" stroke=\"none\"/>\n"
    "      <circle cx=\"12\" cy=\"15.5\" r=\".6\" fill=\"currentColor\" stroke=\"none\"/></svg></div>\n"
    "    <div class=\"lockup\"><b>Мой интернет</b><span id=\"network-state\">home.lan</span></div>\n"
    "  </div>\n\n"
    "  __BODY__\n\n"
    "  <div class=\"panel\">\n"
    "    <div class=\"panel-head\"><h2>Статус сети</h2><p>Только просмотр</p></div>\n"
    "    <div class=\"panel-body\">\n"
    "      <div class=\"status-hero\">\n"
    "        <span class=\"led-big\" id=\"status-led\"></span>\n"
    "        <div><b id=\"status-title\">Загрузка…</b><span id=\"status-sub\"></span></div>\n"
    "      </div>\n"
    "      <div class=\"status-grid\">\n"
    "        <div class=\"stat-tile\"><b class=\"label\">Устройств в сети</b>\n"
    "          <div class=\"val\" id=\"lease-count\">—</div><div class=\"sub\">home.lan</div></div>\n"
    "        <div class=\"stat-tile\"><b class=\"label\">Твой адрес</b>\n"
    "          <div class=\"val\" style=\"font-size:13px;\" id=\"my-ip\">__CLIENT_IP__</div><div class=\"sub\">DHCP</div></div>\n"
    "      </div>\n"
    "    </div>\n"
    "  </div>\n\n"
    "  <p style=\"text-align:center; font-size:12px; color:var(--faint); margin:0;\">"
    "<a href=\"/admin\" style=\"color:var(--muted);\">Админка</a></p>\n"
    "</div>\n\n"
    "<div id=\"toast-root\"></div>\n\n"
    "<script>" + PAGE_SCRIPT + "</script>\n"
)

ADMIN_EXTRA_CSS = """
.panel-head-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.status-row { display: flex; align-items: center; gap: 12px; padding: 12px 0; border-bottom: 1px solid var(--border); }
.status-row:last-child { border-bottom: none; }
.led { width: 9px; height: 9px; border-radius: 50%; flex: none; }
.led.good { background: var(--good); box-shadow: 0 0 0 3px var(--good-soft); }
.led.bad { background: var(--bad); box-shadow: 0 0 0 3px var(--bad-soft); }
.status-row .name { font-weight: 600; font-size: 13.5px; }
.status-row .state { font-size: 12.5px; color: var(--muted); margin-left: auto; }
.status-row .state.is-good { color: var(--good); }
.status-row .state.is-bad { color: var(--bad); }
.node-actions { display:grid; grid-template-columns:46px 76px 88px; gap:8px; margin-left:auto; flex:none; align-items:center; }
.node-actions .btn { width:100%; justify-content:center; }
.profile-ping-result { text-align:right; color:var(--muted); font:12px var(--font-mono); }
.ping-busy { pointer-events:none; }
.ping-busy::before { content:""; width:10px; height:10px; border:2px solid currentColor; border-right-color:transparent; border-radius:50%; animation:spin .7s linear infinite; }
@keyframes spin { to { transform:rotate(360deg); } }
.btn-ghost { background: transparent; border: 1px solid var(--border-strong); color: var(--ink); width: auto; }
.btn-ghost:hover { background: var(--panel-2); }
.btn-danger { background: var(--bad-soft); color: var(--bad); width: auto; }
.btn-danger:hover { background: var(--bad); color: #fff; }
.btn-sm { padding: 6px 10px; font-size: 12.5px; }
.emergency-body { display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
.mode-pill { display: inline-flex; align-items: center; gap: 8px; font-family: var(--font-mono); font-size: 12.5px;
  padding: 6px 12px; border-radius: 999px; background: var(--good-soft); color: var(--good); }
.mode-pill.alt { background: var(--bad-soft); color: var(--bad); }
.table-wrap { overflow-x: auto; }
table.devices { width: 100%; border-collapse: collapse; font-size: 13.5px; }
table.devices th { text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--faint);
  font-weight: 600; padding: 10px; border-bottom: 1px solid var(--border); white-space: nowrap; }
table.devices td { padding: 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
table.devices tr:last-child td { border-bottom: none; }
table.devices tr.offline { opacity: .55; }
.mac, .ip { font-family: var(--font-mono); font-size: 12.5px; color: var(--muted); white-space: nowrap; }
select.mode-select { width: 100%; min-width: 140px; background: var(--panel-2); border: 1px solid var(--border-strong);
  color: var(--ink); border-radius: var(--radius-s); padding: 7px 9px; font-size: 12.5px; font-weight: 600; }
.dev-name-input { background: transparent; border: 1px solid transparent; border-radius: var(--radius-s); padding: 3px 6px;
  font-weight: 600; font-size: 13.5px; color: var(--ink); width: 120px; }
.dev-name-input:hover { border-color: var(--border); }
.dev-name-input:focus { border-color: var(--accent); background: var(--panel-2); }
.login-shell { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
.admin-error { color: var(--bad); font-size: 12.5px; margin: 10px 0 0; min-height: 15px; }
.subscription-summary { display:flex; align-items:center; gap:12px; padding:13px 14px; margin-bottom:14px; border:1px solid var(--border); border-radius:var(--radius); background:var(--panel-2); }
.subscription-summary.active { border-color:rgba(47,143,87,.35); background:var(--good-soft); }
.subscription-summary .summary-copy { min-width:0; flex:1; }
.subscription-summary .summary-title { display:block; font-size:14px; font-weight:700; }
.subscription-summary .summary-meta { color:var(--muted); font:11.5px var(--font-mono); margin-top:2px; }
.subscription-switching { display:flex; align-items:center; gap:12px; margin:-2px 0 14px; padding:12px 14px; border-radius:var(--radius); background:var(--accent-soft); color:var(--accent); }
.subscription-switching b { display:block; font-size:13px; }
.subscription-switching span.copy { display:block; color:var(--muted); font-size:11.5px; margin-top:1px; }
.switch-spinner { width:18px; height:18px; flex:none; border:2px solid currentColor; border-right-color:transparent; border-radius:50%; animation:spin .7s linear infinite; }
.subscription-settings { margin:0 0 12px; border-bottom:1px solid var(--border); padding-bottom:12px; }
.subscription-settings summary { color:var(--muted); cursor:pointer; font-size:12.5px; font-weight:600; margin-bottom:12px; }
.subscription-settings .field { margin-bottom:8px; }
.subscription-note { font-size:12px; color:var(--muted); margin:0 0 8px; }
.subscription-node { display:flex; align-items:center; gap:12px; padding:13px 2px; border-top:1px solid var(--border); }
.subscription-node .node-meta { color:var(--muted); font:11.5px var(--font-mono); margin-top:2px; }
.subscription-node .node-name { font-weight:650; font-size:13.5px; }
.protocol-badge { display:inline-flex; margin-left:7px; padding:2px 6px; border-radius:999px; background:var(--panel-2); color:var(--muted); font:9.5px var(--font-mono); vertical-align:1px; }
.admin-details > summary { list-style:none; cursor:pointer; }
.admin-details > summary::-webkit-details-marker { display:none; }
.admin-details > summary::after { content:"⌄"; color:var(--faint); font-size:18px; margin-left:auto; transition:transform .15s ease; }
.admin-details[open] > summary::after { transform:rotate(180deg); }
.admin-details .details-actions { display:flex; justify-content:flex-end; padding-top:12px; }
.btn:disabled { cursor:default; filter:none; }
.admin-nav { position:sticky; top:8px; z-index:20; display:flex; gap:5px; padding:5px; border:1px solid var(--border); border-radius:10px; background:color-mix(in srgb, var(--panel) 92%, transparent); backdrop-filter:blur(10px); box-shadow:var(--shadow); }
.admin-nav a { flex:1; padding:6px 8px; border-radius:7px; color:var(--muted); text-decoration:none; text-align:center; font-size:11.5px; font-weight:650; }
.admin-nav a:hover { background:var(--panel-2); color:var(--ink); }
.active-profile-actions { margin-left:auto; flex:none; display:flex; align-items:center; gap:8px; }
.device-tools { display:flex; gap:10px; align-items:center; margin-bottom:14px; }
.device-search { flex:1; min-width:0; background:var(--panel-2); border:1px solid var(--border-strong); border-radius:var(--radius-s); padding:8px 10px; color:var(--ink); }
.filter-group { display:flex; gap:4px; padding:3px; border-radius:8px; background:var(--panel-2); }
.filter-btn { border:0; background:transparent; color:var(--muted); border-radius:6px; padding:6px 9px; font-size:11.5px; cursor:pointer; }
.filter-btn.active { background:var(--panel); color:var(--ink); box-shadow:0 1px 3px rgba(0,0,0,.12); }
.node-section-label { margin:12px 0 0; color:var(--faint); font-size:10.5px; font-weight:700; text-transform:uppercase; letter-spacing:.06em; }
@media (max-width: 640px) {
  .subscription-node { align-items:flex-start; flex-wrap:wrap; }
  .node-actions { width:100%; grid-template-columns:1fr 76px 88px; }
  .table-wrap { overflow: visible; }
  table.devices { display: block; }
  table.devices thead { display: none; }
  table.devices tbody, table.devices tr { display: block; width: 100%; }
  .admin-nav { top:4px; overflow-x:auto; }
  .admin-nav a { min-width:75px; }
  .device-tools { align-items:stretch; flex-direction:column; }
  table.devices tr { border: 1px solid var(--border); border-radius: var(--radius); margin-bottom: 8px;
    padding: 9px 11px; background: var(--panel-2); }
  table.devices td { display: flex; align-items: center; justify-content: space-between; padding: 4px 0;
    border: none; gap: 10px; }
  table.devices td.cell-mac { display:none; }
  table.devices td::before { content: attr(data-label); font-size: 11px; color: var(--faint);
    text-transform: uppercase; letter-spacing: .05em; flex: none; }
}
"""

ADMIN_LOGIN_BODY = """
<div class="login-shell">
  <div class="panel" style="width:100%;max-width:340px;">
    <div class="panel-head"><h2>Админка</h2><p>Вход для администратора роутера</p></div>
    <div class="panel-body">
      <div class="field"><label for="admin-password">Пароль</label>
        <input id="admin-password" type="password" autocomplete="current-password" /></div>
      <button class="btn btn-primary" id="admin-login-btn">Войти</button>
      <p class="admin-error" id="admin-login-error"></p>
    </div>
  </div>
</div>
"""

ADMIN_DASHBOARD_BODY = """
<div class="page-shell" style="max-width:720px;">
  <div class="brand">
    <div class="mark"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
      <path d="M12 3v4M8 9a4 4 0 0 1 8 0v2H8V9Z"/><rect x="4" y="11" width="16" height="9" rx="2"/>
      <circle cx="9" cy="15.5" r=".6" fill="currentColor" stroke="none"/>
      <circle cx="12" cy="15.5" r=".6" fill="currentColor" stroke="none"/></svg></div>
    <div class="lockup"><b>Админка</b><span>net.home.lan/admin</span></div>
    <button class="btn btn-ghost btn-sm" id="admin-logout-btn" style="margin-left:auto;">Выйти</button>
  </div>

  <nav class="admin-nav" aria-label="Разделы админки">
    <a href="#vpn">VPN</a><a href="#devices">Устройства</a><a href="#emergency">Режим</a><a href="#system">Система</a><a href="#backup">Бэкап</a>
  </nav>

  <div class="panel" id="system">
    <details class="admin-details">
      <summary class="panel-head panel-head-row"><div><h2>Системные сервисы</h2><p>Диагностика роутера</p></div></summary>
      <div class="panel-body"><div id="admin-services"></div>
        <div class="details-actions"><button class="btn btn-ghost btn-sm" id="admin-restart-xray-btn">Перезапустить xray-router</button></div>
      </div>
    </details>
  </div>

  <div class="panel" id="vpn">
    <div class="panel-head panel-head-row">
      <div><h2>VPN-профили</h2><p>Ноды из единой подписки</p></div>
      <button class="btn btn-ghost btn-sm" id="admin-subscription-refresh-btn">Обновить</button>
    </div>
    <div class="panel-body">
      <div class="subscription-summary" id="admin-vpn-summary">
        <span class="led" id="admin-vpn-summary-led"></span>
        <div class="summary-copy"><span class="summary-title" id="admin-vpn-summary-title">Загрузка…</span>
          <div class="summary-meta" id="admin-vpn-summary-meta"></div></div>
        <div class="active-profile-actions"><span class="profile-ping-result" id="admin-active-ping-result"></span><button class="btn btn-ghost btn-sm hidden" id="admin-active-ping-btn">Пинг</button></div>
      </div>
      <div class="subscription-switching hidden" id="admin-vpn-switching"><span class="switch-spinner"></span>
        <div><b id="admin-vpn-switching-title">Переключаем профиль…</b>
          <span class="copy">Применяем конфиг и ждём готовности локальных VPN-сервисов</span></div>
      </div>
      <details class="subscription-settings">
        <summary>Настройки подписки</summary>
        <div class="field"><label for="admin-subscription-url">HTTPS URL</label>
          <input id="admin-subscription-url" type="url" placeholder="https://example.com/assets/manifest.dat" /></div>
        <button class="btn btn-ghost btn-sm" id="admin-subscription-save-btn">Сохранить URL</button>
      </details>
      <p class="subscription-note" id="admin-subscription-note"></p>
      <p class="node-section-label" id="admin-other-profiles-label">Другие профили</p>
      <div id="admin-subscription-nodes"></div>
    </div>
  </div>

  <div class="panel" id="emergency">
    <div class="panel-head"><h2>Аварийный режим</h2><p>Полностью отключает Xray и TProxy</p></div>
    <div class="panel-body">
      <div class="emergency-body">
        <span class="mode-pill" id="admin-mode-pill"></span>
        <button class="btn btn-danger" id="admin-emergency-btn"></button>
      </div>
    </div>
  </div>

  <div class="panel" id="devices">
    <div class="panel-head"><h2>Устройства</h2><p>Режим VPN для каждого устройства</p></div>
    <div class="panel-body table-wrap">
      <div class="device-tools"><input class="device-search" id="admin-device-search" type="search" placeholder="Найти по имени, IP или MAC">
        <div class="filter-group"><button class="filter-btn" data-device-filter="all">Все</button><button class="filter-btn active" data-device-filter="online">В сети</button><button class="filter-btn" data-device-filter="offline">Не в сети</button></div></div>
      <table class="devices">
        <thead><tr><th>Имя</th><th>MAC</th><th>IP</th><th>Режим</th></tr></thead>
        <tbody id="admin-devices-tbody"></tbody>
      </table>
    </div>
  </div>

  <div class="panel hidden" id="admin-new-devices-panel">
    <div class="panel-head"><h2>Новые устройства</h2><p>Видны в сети, но ещё не названы</p></div>
    <div class="panel-body table-wrap">
      <table class="devices">
        <thead><tr><th>MAC</th><th>IP</th><th>Режим</th></tr></thead>
        <tbody id="admin-new-devices-tbody"></tbody>
      </table>
    </div>
  </div>

  <div class="panel" id="backup">
    <div class="panel-head"><h2>Резервная копия</h2><p>Конфиги xray, dnsmasq, nftables</p></div>
    <div class="panel-body">
      <button class="btn btn-primary" id="admin-backup-btn" style="width:auto;">Сделать бэкап сейчас</button>
      <p style="font-size:12.5px; color:var(--muted); margin:10px 0 0;" id="admin-backup-result"></p>
    </div>
  </div>
</div>
"""

ADMIN_SCRIPT = """
(function () {
  "use strict";
  function $(sel, root) { return (root || document).querySelector(sel); }
  function $all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  var MODE_LABEL = { direct: "Напрямую", selective: "Выборочно", foreign: "Всё кроме РФ", force: "Всё через VPN" };

  function toast(text) {
    var root = $("#toast-root");
    var el = document.createElement("div");
    el.className = "toast";
    el.innerHTML = "<span></span>";
    el.firstChild.textContent = text;
    root.appendChild(el);
    setTimeout(function () {
      el.style.transition = "opacity .2s ease";
      el.style.opacity = "0";
      setTimeout(function () { el.remove(); }, 220);
    }, 2600);
  }

  function escapeForAttr(s) {
    var d = document.createElement("div");
    d.textContent = s;
    return d.innerHTML;
  }

  var loginBtn = $("#admin-login-btn");
  if (loginBtn) {
    function submit() {
      fetch("/admin/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: $("#admin-password").value })
      }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
        .then(function (res) {
          if (!res.ok) { $("#admin-login-error").textContent = "Неверный пароль"; return; }
          location.reload();
        });
    }
    loginBtn.addEventListener("click", submit);
    $("#admin-password").addEventListener("keydown", function (e) { if (e.key === "Enter") submit(); });
  }

  var logoutBtn = $("#admin-logout-btn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", function () {
      fetch("/admin/logout", { method: "POST" }).then(function () { location.href = "/"; });
    });
  }

  function modeOptions(selected) {
    return Object.keys(MODE_LABEL).map(function (k) {
      return '<option value="' + k + '"' + (k === selected ? " selected" : "") + ">" + MODE_LABEL[k] + "</option>";
    }).join("");
  }

  function setDeviceMode(mac, mode, name) {
    var body = { mac: mac, mode: mode };
    if (name) body.name = name;
    return fetch("/admin/api/device-mode", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
    }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); });
  }

  function renderServices(services, mode, transport) {
    var host = $("#admin-services");
    if (!host) return;
    host.innerHTML = Object.keys(services).filter(function(name) { return name !== "naive-router" || transport === "naive"; }).map(function (name) {
      var active = services[name] === "active";
      return '<div class="status-row"><span class="led ' + (active ? "good" : "bad") + '"></span>' +
        "<span class=\\"name\\">" + name + "</span>" +
        '<span class="state ' + (active ? "is-good" : "is-bad") + '">' + services[name] + "</span></div>";
    }).join("");

    var pill = $("#admin-mode-pill");
    var btn = $("#admin-emergency-btn");
    var isNat = mode === "simple-nat";
    pill.className = "mode-pill" + (isNat ? " alt" : "");
    pill.textContent = isNat ? "Прямой режим" : "Выборочный VPN";
    btn.textContent = isNat ? "Вернуть VPN" : "Отключить VPN";
    btn.onclick = function () {
      var msg = isNat
        ? "Вернуть Selective VPN? Xray и policy-routing запустятся заново."
        : "Включить Simple NAT? Xray будет остановлен, VPN станет недоступен для всех устройств.";
      if (!window.confirm(msg)) return;
      fetch("/admin/api/emergency", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: isNat ? "selective" : "simple-nat" })
      }).then(function (r) { return r.json(); }).then(function (j) {
        toast(j.ok ? "Готово" : "Не получилось: " + (j.detail || ""));
        refreshStatus();
      });
    };
  }

  function subscriptionRequest(path, payload) {
    return fetch(path, { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify(payload || {}) })
      .then(function(r) { return r.json().then(function(j) { return {ok:r.ok && j.ok !== false, body:j}; }); });
  }

  function setSubscriptionBusy(busy, name) {
    var banner = $("#admin-vpn-switching");
    banner.classList.toggle("hidden", !busy);
    $("#admin-vpn-switching-title").textContent = busy ? "Переключаем на " + name + "…" : "Переключаем профиль…";
    $all("[data-sub-activate], [data-sub-probe], #admin-active-ping-btn, #admin-subscription-refresh-btn, #admin-subscription-save-btn").forEach(function(btn) {
      btn.disabled = busy || btn.textContent === "Активна";
    });
  }

  function bindNodeProbe(btn, id, resultTarget) {
    btn.onclick = function() {
      function show(value) { if (resultTarget) resultTarget.textContent = value; }
      btn.disabled=true; btn.classList.add("ping-busy"); btn.textContent="";
      subscriptionRequest("/admin/api/vpn-subscription/probe", {id:id}).then(function(res){
        var j=res.body, m=(j.detail||"").match(/=\\s*[\\d.]+\\/([\\d.]+)/);
        show(m ? Math.round(Number(m[1])) + " мс" : (res.ok ? "TCP доступен" : "✕"));
      }).catch(function(){ show("✕"); }).finally(function(){btn.disabled=false;btn.classList.remove("ping-busy");btn.textContent="Пинг";});
    };
  }

  function renderSubscription(data) {
    var input = $("#admin-subscription-url"), note = $("#admin-subscription-note"), host = $("#admin-subscription-nodes");
    if (!input || !note || !host) return;
    if (data.url && !input.value) input.value = data.url;
    if (!data.configured) $(".subscription-settings").open = true;
    var details = [];
    if (data.updatedAt) details.push("обновлено " + new Date(data.updatedAt * 1000).toLocaleString("ru-RU", {day:"2-digit", month:"2-digit", year:"numeric", hour:"2-digit", minute:"2-digit"}));
    if (data.rejected) details.push("отклонено: " + data.rejected);
    if (data.lastError) details.push("ошибка: " + data.lastError);
    note.textContent = details.join(" · ") || (data.configured ? "Подписка настроена" : "Укажите публичную HTTPS-ссылку из VPN-провайдера");
    var active = (data.nodes || []).filter(function(n){ return n.active; })[0];
    var summary = $("#admin-vpn-summary"), led = $("#admin-vpn-summary-led"), title = $("#admin-vpn-summary-title"), summaryMeta = $("#admin-vpn-summary-meta");
    summary.classList.toggle("active", !!active); led.className = "led " + (active ? "good" : "bad");
    title.textContent = active ? active.name : "Активная нода не выбрана";
    summaryMeta.textContent = active ? active.host + ":" + active.port + " · " + (active.type === "naive" ? "NaiveProxy" : "VLESS/XHTTP") : "Выберите профиль из подписки ниже";
    var activePing = $("#admin-active-ping-btn");
    activePing.classList.toggle("hidden", !active);
    if (active) bindNodeProbe(activePing, active.id, $("#admin-active-ping-result"));
    var otherNodes = (data.nodes || []).filter(function(n){ return !n.active; });
    $("#admin-other-profiles-label").classList.toggle("hidden", !otherNodes.length);
    host.innerHTML = otherNodes.map(function(n) {
      var name = escapeForAttr(n.name), protocol = n.type === "naive" ? "NAIVE" : "XHTTP", meta = escapeForAttr(n.host + ":" + n.port + (n.type === "naive" ? "" : " · " + n.mode));
      return '<div class="subscription-node"><div style="min-width:0;flex:1"><span class="node-name">' + name + '</span><span class="protocol-badge">' + protocol + '</span><div class="node-meta">' + meta + '</div></div><div class="node-actions"><span class="profile-ping-result" data-sub-ping-result="' + n.id + '"></span><button class="btn btn-ghost btn-sm" data-sub-probe="' + n.id + '">Пинг</button><button class="btn btn-ghost btn-sm" data-sub-activate="' + n.id + '">Выбрать</button></div></div>';
    }).join("");
    $all("[data-sub-probe]", host).forEach(function(btn) { var id=btn.getAttribute("data-sub-probe"); bindNodeProbe(btn, id, $("[data-sub-ping-result='"+id+"']")); });
    $all("[data-sub-activate]", host).forEach(function(btn) { btn.onclick = function() {
      if (btn.textContent === "Активна") return;
      if (!window.confirm("Применить эту VPN-ноду? Активные VPN-соединения прервутся.")) return;
      var name = $(".node-name", btn.closest(".subscription-node")).textContent;
      setSubscriptionBusy(true, name);
      subscriptionRequest("/admin/api/vpn-subscription/activate", {id:btn.getAttribute("data-sub-activate")}).then(function(res) {
        toast(res.ok ? "VPN-нода применена" : "Не получилось: " + (res.body.error || ""));
        if (res.ok) { renderSubscription(res.body); refreshStatus(); }
      }).catch(function() { toast("Связь с роутером прервалась"); }).finally(function(){ setSubscriptionBusy(false, name); });
    }; });
  }

  function refreshSubscription() {
    fetch("/admin/api/vpn-subscription").then(function(r){return r.json();}).then(renderSubscription).catch(function(){});
  }

  function refreshStatus() {
    fetch("/api/status").then(function (r) { return r.json(); }).then(function (s) {
      renderServices(s.services, s.mode, s.transport);
    }).catch(function () {});
  }

  function renderDevices() {
    fetch("/admin/api/devices").then(function (r) { return r.json(); }).then(function (data) {
      var tbody = $("#admin-devices-tbody");
      tbody.innerHTML = data.devices.map(function (d) {
        var searchable = ((d.name || "") + " " + d.mac + " " + (d.ip || "")).toLowerCase();
        return '<tr class="' + (d.online ? "" : "offline") + '" data-online="' + (d.online ? "online" : "offline") + '" data-search="' + encodeURIComponent(searchable) + '">' +
          '<td data-label="Имя"><input class="dev-name-input" data-rename="' + d.mac + '" value="' +
          escapeForAttr(d.name || "") + '" /></td>' +
          '<td class="cell-mac" data-label="MAC"><span class="mac">' + d.mac + "</span></td>" +
          '<td data-label="IP"><span class="ip">' + (d.ip || "Не в сети") + "</span></td>" +
          '<td class="cell-mode" data-label="Режим"><select class="mode-select" data-mac="' + d.mac + '">' +
          modeOptions(d.mode) + "</select></td></tr>";
      }).join("");

      var currentFilter = "online", search = $("#admin-device-search");
      function applyDeviceFilter() {
        var query = search.value.trim().toLowerCase();
        $all("tr[data-online]", tbody).forEach(function(row) {
          var matchesState = currentFilter === "all" || row.getAttribute("data-online") === currentFilter;
          row.classList.toggle("hidden", !matchesState || decodeURIComponent(row.getAttribute("data-search")).indexOf(query) < 0);
        });
      }
      search.oninput = applyDeviceFilter;
      $all("[data-device-filter]").forEach(function(button) { button.onclick = function() {
        currentFilter = button.getAttribute("data-device-filter");
        $all("[data-device-filter]").forEach(function(item){ item.classList.toggle("active", item === button); });
        applyDeviceFilter();
      }; });
      applyDeviceFilter();

      $all("[data-mac]", tbody).forEach(function (sel) {
        sel.addEventListener("change", function () {
          setDeviceMode(sel.getAttribute("data-mac"), sel.value).then(function (res) {
            toast(res.ok ? "Режим обновлён" : "Не получилось: " + (res.body.error || ""));
          });
        });
      });
      $all("[data-rename]", tbody).forEach(function (inp) {
        inp.addEventListener("change", function () {
          var mac = inp.getAttribute("data-rename");
          var row = inp.closest("tr");
          var mode = $("[data-mac]", row).value;
          setDeviceMode(mac, mode, inp.value.trim()).then(function (res) {
            toast(res.ok ? "Имя обновлено" : "Не получилось");
          });
        });
      });

      var newPanel = $("#admin-new-devices-panel");
      var newTbody = $("#admin-new-devices-tbody");
      if (!data.newDevices.length) {
        newPanel.classList.add("hidden");
        return;
      }
      newPanel.classList.remove("hidden");
      newTbody.innerHTML = data.newDevices.map(function (d) {
        return '<tr><td data-label="MAC"><span class="mac">' + d.mac + "</span></td>" +
          '<td data-label="IP"><span class="ip">' + d.ip + "</span></td>" +
          '<td data-label="Режим"><select class="mode-select" data-new-mac="' + d.mac + '">' +
          modeOptions("selective") + "</select></td></tr>";
      }).join("");
      $all("[data-new-mac]", newTbody).forEach(function (sel) {
        sel.addEventListener("change", function () {
          setDeviceMode(sel.getAttribute("data-new-mac"), sel.value).then(function (res) {
            if (res.ok) { toast("Добавлено"); renderDevices(); }
            else toast("Не получилось: " + (res.body.error || ""));
          });
        });
      });
    });
  }

  var restartBtn = $("#admin-restart-xray-btn");
  if (restartBtn) {
    restartBtn.addEventListener("click", function () {
      if (!window.confirm("Перезапустить xray-router? На несколько секунд прервутся все активные VPN-соединения.")) return;
      fetch("/admin/api/restart-xray", { method: "POST" }).then(function (r) { return r.json(); }).then(function (j) {
        toast(j.ok ? "xray-router перезапущен" : "Не получилось");
      });
    });
  }

  var backupBtn = $("#admin-backup-btn");
  if (backupBtn) {
    backupBtn.addEventListener("click", function () {
      fetch("/admin/api/backup", { method: "POST" }).then(function (r) { return r.json(); }).then(function (j) {
        if (j.ok) { $("#admin-backup-result").textContent = "Бэкап создан: " + j.path; toast("Бэкап создан"); }
        else { toast("Не получилось"); }
      });
    });
  }

  var subscriptionSave = $("#admin-subscription-save-btn");
  if (subscriptionSave) subscriptionSave.addEventListener("click", function() {
    subscriptionSave.disabled = true;
    subscriptionRequest("/admin/api/vpn-subscription/configure", {url: $("#admin-subscription-url").value.trim()}).then(function(res) {
      if (!res.ok) { toast("Не получилось: " + (res.body.error || "")); return; }
      toast("Подписка сохранена и обновлена");
      renderSubscription(res.body);
    }).finally(function(){subscriptionSave.disabled=false;});
  });
  var subscriptionRefresh = $("#admin-subscription-refresh-btn");
  if (subscriptionRefresh) subscriptionRefresh.addEventListener("click", function() {
    subscriptionRefresh.disabled = true;
    subscriptionRequest("/admin/api/vpn-subscription/refresh").then(function(res) {
      toast(res.ok ? "Подписка обновлена" : "Не получилось: " + (res.body.error || "")); if (res.ok) renderSubscription(res.body);
    }).finally(function(){subscriptionRefresh.disabled=false;});
  });

  if ($("#admin-services")) {
    refreshStatus();
    renderDevices();
    refreshSubscription();
    setInterval(refreshStatus, 5000);
  }
})();
"""


def render_admin_login():
    return (
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<title>Админка — lan.example</title>\n"
        "<link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%233b82f6'/%3E%3C/svg%3E\">\n"
        "<style>" + STYLE_CSS + ADMIN_EXTRA_CSS + "</style>\n"
        + ADMIN_LOGIN_BODY +
        "<div id=\"toast-root\"></div>\n"
        "<script>" + ADMIN_SCRIPT + "</script>\n"
    )


def render_admin_dashboard():
    return (
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<title>Админка — lan.example</title>\n"
        "<link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%233b82f6'/%3E%3C/svg%3E\">\n"
        "<style>" + STYLE_CSS + ADMIN_EXTRA_CSS + "</style>\n"
        + ADMIN_DASHBOARD_BODY +
        "<div id=\"toast-root\"></div>\n"
        "<script>" + ADMIN_SCRIPT + "</script>\n"
    )


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, obj, status=200, extra_headers=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra_headers or []):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, body_str, status=200, extra_headers=None):
        body = body_str.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra_headers or []):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw)

    def _is_admin(self):
        return is_valid_session(session_token_from_headers(self.headers))

    def _require_admin(self):
        if self._is_admin():
            return True
        self._send_json({"error": "unauthorized"}, 401)
        return False

    def do_GET(self):
        if self.path == "/api/status":
            try:
                out = subprocess.run(STATUS_CMD, capture_output=True, text=True, check=True).stdout
                status = json.loads(out)
                status["transport"] = vpn_transport()
                status["transportHealth"] = vpn_transport_state().get("health")
                self._send_json(status)
            except Exception:
                self._send_json({"error": "status unavailable"}, 500)
            return
        if self.path == "/":
            ip = self.client_address[0]
            mac = resolve_mac(ip)
            state = load_state()
            entry = state.get(mac) if mac else None
            self._send_html(render_page(mac, ip, entry))
            return
        if self.path == "/admin":
            if self._is_admin():
                self._send_html(render_admin_dashboard())
            else:
                self._send_html(render_admin_login())
            return
        if self.path == "/admin/api/devices":
            if not self._require_admin():
                return
            self._send_json(build_admin_devices())
            return
        if self.path == "/admin/api/vpn-subscription":
            if not self._require_admin():
                return
            data = subscription_command("status")
            self._send_json(data, 200 if data.get("ok") else 500)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.path == "/api/mode":
            self._handle_self_mode()
            return
        if self.path == "/admin/login":
            self._handle_admin_login()
            return
        if self.path == "/admin/logout":
            drop_session(session_token_from_headers(self.headers))
            self._send_html("", extra_headers=[("Set-Cookie", self._expired_cookie())])
            return
        if self.path == "/admin/api/restart-xray":
            if not self._require_admin():
                return
            result = subprocess.run(RESTART_XRAY_CMD, capture_output=True, text=True)
            ok = result.returncode == 0
            self._send_json({"ok": ok, "detail": (result.stdout or result.stderr).strip()}, 200 if ok else 500)
            return
        if self.path == "/admin/api/emergency":
            if not self._require_admin():
                return
            self._handle_emergency()
            return
        if self.path == "/admin/api/device-mode":
            if not self._require_admin():
                return
            self._handle_admin_device_mode()
            return
        if self.path == "/admin/api/backup":
            if not self._require_admin():
                return
            result = subprocess.run(BACKUP_CMD, capture_output=True, text=True)
            ok = result.returncode == 0
            self._send_json(
                {"ok": ok, "path": result.stdout.strip() if ok else None,
                 "detail": result.stderr.strip() if not ok else None},
                200 if ok else 500,
            )
            return
        if self.path in {
            "/admin/api/vpn-subscription/configure",
            "/admin/api/vpn-subscription/refresh",
            "/admin/api/vpn-subscription/activate",
            "/admin/api/vpn-subscription/probe",
        }:
            if not self._require_admin():
                return
            try:
                payload = self._read_json()
            except json.JSONDecodeError:
                self._send_json({"ok": False, "error": "bad request"}, 400)
                return
            command = self.path.rsplit("/", 1)[-1]
            data = subscription_command(command, payload)
            status = 200 if data.get("ok") else 500
            self._send_json(data, status)
            return
        self.send_response(404)
        self.end_headers()

    def _handle_self_mode(self):
        try:
            payload = self._read_json()
        except json.JSONDecodeError:
            self._send_json({"error": "bad request"}, 400)
            return

        ip = self.client_address[0]
        mac = resolve_mac(ip)
        if not mac or not MAC_RE.match(mac):
            self._send_json({"error": "could not identify device"}, 400)
            return

        mode = payload.get("mode")
        if mode not in {m[0] for m in MODES}:
            self._send_json({"error": "invalid mode"}, 400)
            return

        ok, err = apply_set_mode(mac, mode, payload.get("name"))
        if not ok:
            self._send_json({"error": "failed to apply", "detail": err}, 500)
            return
        self._send_json({"ok": True, "mac": mac, "mode": mode})

    def _handle_admin_device_mode(self):
        try:
            payload = self._read_json()
        except json.JSONDecodeError:
            self._send_json({"error": "bad request"}, 400)
            return

        mac = str(payload.get("mac", "")).lower()
        if not MAC_RE.match(mac):
            self._send_json({"error": "invalid mac"}, 400)
            return

        mode = payload.get("mode")
        if mode not in {m[0] for m in MODES}:
            self._send_json({"error": "invalid mode"}, 400)
            return

        ok, err = apply_set_mode(mac, mode, payload.get("name"))
        if not ok:
            self._send_json({"error": "failed to apply", "detail": err}, 500)
            return
        self._send_json({"ok": True, "mac": mac, "mode": mode})

    def _handle_emergency(self):
        try:
            payload = self._read_json()
        except json.JSONDecodeError:
            self._send_json({"error": "bad request"}, 400)
            return
        target = payload.get("mode")
        cmd = {"simple-nat": SIMPLE_NAT_CMD, "selective": SELECTIVE_VPN_CMD}.get(target)
        if cmd is None:
            self._send_json({"error": "invalid mode"}, 400)
            return
        result = subprocess.run(cmd, capture_output=True, text=True)
        ok = result.returncode == 0
        self._send_json({"ok": ok, "detail": (result.stdout or result.stderr).strip()}, 200 if ok else 500)

    def _handle_admin_login(self):
        try:
            payload = self._read_json()
        except json.JSONDecodeError:
            self._send_json({"error": "bad request"}, 400)
            return
        password = payload.get("password", "")
        if not verify_admin_password(password):
            self._send_json({"error": "invalid password"}, 401)
            return
        token = create_session()
        cookie = http.cookies.SimpleCookie()
        cookie[SESSION_COOKIE] = token
        cookie[SESSION_COOKIE]["path"] = "/admin"
        cookie[SESSION_COOKIE]["httponly"] = True
        cookie[SESSION_COOKIE]["samesite"] = "Strict"
        cookie[SESSION_COOKIE]["max-age"] = SESSION_TTL
        self._send_json({"ok": True}, extra_headers=[("Set-Cookie", cookie[SESSION_COOKIE].OutputString())])

    def _expired_cookie(self):
        cookie = http.cookies.SimpleCookie()
        cookie[SESSION_COOKIE] = ""
        cookie[SESSION_COOKIE]["path"] = "/admin"
        cookie[SESSION_COOKIE]["max-age"] = 0
        return cookie[SESSION_COOKIE].OutputString()


def main():
    httpd = ThreadingHTTPServer((BIND, PORT), Handler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
