#!/usr/bin/env python3
"""Import a VLESS/XHTTP subscription and safely apply a selected node.

This program is deliberately run as root through a single sudoers entry.  The
web process never reads subscription credentials or UUIDs from disk.
"""
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

ROUTER_DIR = "/etc/router"
SOURCE = ROUTER_DIR + "/vpn-subscription.json"
CACHE = ROUTER_DIR + "/vpn-subscription-cache.json"
ACTIVE = ROUTER_DIR + "/vpn-subscription-active.json"
LEGACY_ACTIVE = ROUTER_DIR + "/vpn-xray-active.json"
XRAY_CONFIG = "/usr/local/etc/xray/router.json"
NAIVE_CONFIG = "/usr/local/etc/sing-box/naive.json"
TRANSPORT = ROUTER_DIR + "/vpn-transport.json"
LOCK_FILE = "/run/lock/router-vpn.lock"
MAX_RESPONSE = 256 * 1024
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
ALLOWED_MODES = {"auto", "packet-up", "stream-up", "stream-one"}


def emit(value, code=0):
    print(json.dumps(value, ensure_ascii=False))
    raise SystemExit(code)


def read_json(path, default):
    try:
        with open(path) as source:
            return json.load(source)
    except (OSError, json.JSONDecodeError):
        return default


def active_state():
    return read_json(ACTIVE, read_json(LEGACY_ACTIVE, {}))


def write_active(value):
    write_json(ACTIVE, value)
    try:
        os.unlink(LEGACY_ACTIVE)
    except FileNotFoundError:
        pass


def write_json(path, value, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as target:
            json.dump(value, target, ensure_ascii=False, indent=2)
            target.write("\n")
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


class operation_lock:
    def __enter__(self):
        self.file = open(LOCK_FILE, "w")
        try:
            fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self.file.close()
            raise ValueError("другая операция с VPN уже выполняется") from exc
        return self

    def __exit__(self, *_):
        fcntl.flock(self.file, fcntl.LOCK_UN)
        self.file.close()


def wait_for_listener(port, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.25)
    raise ValueError(f"локальный listener 127.0.0.1:{port} не запустился")


def sync_endpoints(strict=False):
    active_id = active_state().get("id")
    node = None
    for candidate in read_json(CACHE, {}).get("nodes", []):
        if candidate.get("id") == active_id:
            node = candidate
            break
    if not node:
        return {"endpoints": []}
    addresses = []
    try:
        for entry in socket.getaddrinfo(node["host"], node["port"], socket.AF_INET, socket.SOCK_STREAM):
            address = entry[4][0]
            if ipaddress.ip_address(address).is_global and address not in addresses:
                addresses.append(address)
        subprocess.run(["nft", "flush", "set", "inet", "router_filter", "vpn_endpoints4"], check=True, capture_output=True, text=True)
        if addresses:
            script = "add element inet router_filter vpn_endpoints4 { " + ", ".join(addresses) + " }\n"
            subprocess.run(["nft", "-f", "-"], input=script, check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        if strict:
            raise ValueError("не удалось обновить nftables endpoint активной ноды") from exc
    return {"endpoints": addresses}


def public_url(value):
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.fragment:
        raise ValueError("разрешены только HTTPS URL без fragment")
    if parsed.username or parsed.password:
        raise ValueError("URL с логином и паролем пока не поддерживается")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("некорректный порт URL подписки") from exc
    if port not in (None, 443):
        raise ValueError("разрешён только HTTPS-порт 443")
    try:
        addresses = socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("не удалось разрешить домен подписки") from exc
    for entry in addresses:
        address = ipaddress.ip_address(entry[4][0])
        if not address.is_global:
            raise ValueError("домен подписки указывает на непубличный адрес")
    return parsed.geturl()


def masked_url(value):
    parsed = urllib.parse.urlsplit(value)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "…" if parsed.query else "", ""))


def read_request_json():
    raw = sys.stdin.read(MAX_RESPONSE)
    try:
        return json.loads(raw or "{}")
    except json.JSONDecodeError as exc:
        raise ValueError("некорректный JSON") from exc


def fetch(url):
    # Resolve and reject private destinations before the HTTP request.  The
    # subscription is expected to be a public Caddy endpoint; no LAN addresses
    # are useful here.
    public_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": "home-router-subscription/1"})
    opener = urllib.request.build_opener(_HttpsOnlyRedirect())
    try:
        with opener.open(request, timeout=20) as response:
            if response.geturl() != url:
                public_url(response.geturl())
            data = response.read(MAX_RESPONSE + 1)
    except Exception as exc:
        raise ValueError("не удалось скачать подписку") from exc
    if len(data) > MAX_RESPONSE:
        raise ValueError("подписка слишком большая")
    return data.decode("utf-8", "strict")


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def decoded_lines(body):
    raw = body.strip()
    if "vless://" in raw or "naive+https://" in raw:
        return raw.splitlines()
    compact = "".join(raw.split())
    try:
        decoded = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
        return decoded.decode("utf-8", "strict").splitlines()
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("ответ не является Base64-подпиской или списком URI") from exc


def parse_vless(uri):
    parsed = urllib.parse.urlsplit(uri)
    if parsed.scheme != "vless" or not parsed.hostname or not parsed.username:
        raise ValueError("неполный VLESS URI")
    uuid = urllib.parse.unquote(parsed.username)
    if not UUID_RE.match(uuid):
        raise ValueError("некорректный UUID")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ValueError("некорректный порт") from exc
    if not 1 <= port <= 65535:
        raise ValueError("некорректный порт")
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    one = lambda key, default="": query.get(key, [default])[-1]
    if one("encryption") != "none" or one("security") != "tls" or one("type") != "xhttp":
        raise ValueError("поддерживается только VLESS + TLS + XHTTP")
    path = one("path")
    if not path.startswith("/"):
        raise ValueError("некорректный XHTTP path")
    mode = one("mode", "stream-one")
    if mode not in ALLOWED_MODES:
        raise ValueError("неподдерживаемый XHTTP mode")
    alpn = [part for part in one("alpn", "h2").split(",") if part in {"h2", "http/1.1"}]
    if not alpn:
        alpn = ["h2"]
    extra = one("extra", "")
    if extra:
        try:
            extra = json.loads(extra)
        except json.JSONDecodeError as exc:
            raise ValueError("некорректный XHTTP extra") from exc
        if not isinstance(extra, dict):
            raise ValueError("некорректный XHTTP extra")
        allowed_extra = {"xPaddingBytes", "noSSEHeader", "noGRPCHeader", "xmux"}
        if set(extra) - allowed_extra:
            raise ValueError("неподдерживаемые поля XHTTP extra")
        if "xmux" in extra:
            allowed_xmux = {"maxConcurrency", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs", "hKeepAlivePeriod"}
            if not isinstance(extra["xmux"], dict) or set(extra["xmux"]) - allowed_xmux:
                raise ValueError("некорректный XHTTP xmux")
    else:
        extra = {}
    name = urllib.parse.unquote(parsed.fragment) or parsed.hostname
    fingerprint = hashlib.sha256(uri.encode()).hexdigest()[:16]
    return {
        "type": "xhttp",
        "id": fingerprint,
        "name": name[:80],
        "host": parsed.hostname,
        "port": port,
        "uuid": uuid,
        "sni": one("sni") or parsed.hostname,
        "fingerprint": one("fp", "chrome"),
        "alpn": alpn,
        "path": path,
        "mode": mode,
        "extra": extra,
    }


def parse_naive(uri):
    parsed = urllib.parse.urlsplit(uri)
    if parsed.scheme != "naive+https" or not parsed.hostname or not parsed.username or parsed.password is None:
        raise ValueError("неполный Naive URI")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ValueError("некорректный порт") from exc
    if not 1 <= port <= 65535:
        raise ValueError("некорректный порт")
    name = urllib.parse.unquote(parsed.fragment) or parsed.hostname
    return {
        "type": "naive", "id": hashlib.sha256(uri.encode()).hexdigest()[:16],
        "name": name[:80], "host": parsed.hostname, "port": port,
        "username": urllib.parse.unquote(parsed.username), "password": urllib.parse.unquote(parsed.password),
    }


def parse_subscription(body):
    nodes, rejected = [], []
    for line in decoded_lines(body):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("naive+https://"):
            parser = parse_naive
        elif line.startswith("vless://"):
            parser = parse_vless
        else:
            rejected.append("неизвестный формат")
            continue
        try:
            nodes.append(parser(line))
        except ValueError as exc:
            rejected.append(str(exc))
    if not nodes:
        raise ValueError("в подписке нет поддерживаемых VLESS/XHTTP или Naive нод")
    unique = {node["id"]: node for node in nodes}
    return {
        "updatedAt": int(time.time()), "contentHash": hashlib.sha256(body.encode()).hexdigest(),
        "nodes": list(unique.values()),
        "rejected": len(rejected), "lastError": None,
    }


def refresh():
    source = read_json(SOURCE, {})
    url = source.get("url")
    if not url:
        raise ValueError("сначала укажите URL подписки")
    cache = parse_subscription(fetch(url))
    write_json(CACHE, cache)
    return safe_status()


def safe_node(node):
    node_type = node.get("type", "xhttp")
    keys = ("id", "name", "host", "port")
    if node_type == "xhttp":
        keys += ("sni", "path", "mode")
    return {"type": node_type, **{key: node[key] for key in keys}}


def safe_status():
    source, cache, active = read_json(SOURCE, {}), read_json(CACHE, {}), active_state()
    transport_state = read_json(TRANSPORT, {})
    transport = transport_state.get("transport")
    active_id = active.get("id")
    configured_url = source.get("url")
    # A query string commonly carries an access token.  It is intentionally
    # never returned to the LAN web process; the UI asks for it again only when
    # the administrator wants to replace the source.
    display_url = masked_url(configured_url) if configured_url else None
    editable_url = configured_url if configured_url and not urllib.parse.urlsplit(configured_url).query else None
    nodes = [{**safe_node(node), "active": node["id"] == active_id and transport == ("naive" if node.get("type", "xhttp") == "naive" else "xray")} for node in cache.get("nodes", [])]
    return {
        "configured": bool(configured_url), "url": editable_url, "urlDisplay": display_url,
        "updatedAt": cache.get("updatedAt"), "lastError": cache.get("lastError"),
        "rejected": cache.get("rejected", 0), "health": transport_state.get("health"),
        "activeAppliedAt": active.get("appliedAt"), "nodes": nodes,
    }


def configure():
    value = read_request_json().get("url", "")
    if not isinstance(value, str):
        raise ValueError("некорректный URL")
    url = public_url(value.strip())
    cache = parse_subscription(fetch(url))
    write_json(SOURCE, {"url": url, "configuredAt": int(time.time())})
    write_json(CACHE, cache)
    return safe_status()


def node_by_id(value):
    if not re.fullmatch(r"[0-9a-f]{16}", value or ""):
        raise ValueError("некорректный идентификатор ноды")
    for node in read_json(CACHE, {}).get("nodes", []):
        if node.get("id") == value:
            return node
    raise ValueError("нода не найдена; обновите подписку")


def configure_outbound(config, node):
    outbound = next((item for item in config.get("outbounds", []) if item.get("tag") == "vpn-xray"), None)
    if not outbound:
        raise ValueError("в Xray-конфиге отсутствует vpn-xray")
    outbound["protocol"] = "vless"
    outbound["settings"] = {"vnext": [{"address": node["host"], "port": node["port"], "users": [{"id": node["uuid"], "encryption": "none", "security": "auto"}]}]}
    outbound["streamSettings"] = {
        "network": "xhttp", "security": "tls",
        "tlsSettings": {"serverName": node["sni"], "allowInsecure": False, "alpn": node["alpn"], "fingerprint": node["fingerprint"]},
        "xhttpSettings": {"path": node["path"], "mode": node["mode"], "extra": node["extra"]},
    }
    outbound["mux"] = {"enabled": False, "concurrency": -1}
    for rule in config.get("routing", {}).get("rules", []):
        if rule.get("outboundTag") == "vpn-naive":
            rule["outboundTag"] = "vpn-xray"


def test_and_write_xray(config):
    fd, path = tempfile.mkstemp(dir=os.path.dirname(XRAY_CONFIG), suffix=".json")
    try:
        with os.fdopen(fd, "w") as target:
            json.dump(config, target, indent=2)
            target.write("\n")
        os.chmod(path, 0o600)
        subprocess.run(["/usr/local/bin/xray", "run", "-test", "-c", path], check=True, capture_output=True, text=True)
        os.replace(path, XRAY_CONFIG)
    finally:
        if os.path.exists(path):
            os.unlink(path)


def test_and_write_naive(config):
    fd, path = tempfile.mkstemp(dir=os.path.dirname(NAIVE_CONFIG), suffix=".json")
    try:
        with os.fdopen(fd, "w") as target:
            json.dump(config, target, indent=2)
            target.write("\n")
        os.chmod(path, 0o600)
        subprocess.run(["/usr/local/bin/sing-box", "check", "-c", path], check=True, capture_output=True, text=True)
        os.replace(path, NAIVE_CONFIG)
    finally:
        if os.path.exists(path):
            os.unlink(path)


def activate_xray(node, restart=True):
    old_bytes = open(XRAY_CONFIG, "rb").read()
    config = json.loads(old_bytes)
    configure_outbound(config, node)
    test_and_write_xray(config)
    try:
        if restart:
            subprocess.run(["systemctl", "restart", "xray-router"], check=True)
            wait_for_listener(10808)
    except Exception as exc:
        fd, rollback = tempfile.mkstemp(dir=os.path.dirname(XRAY_CONFIG), suffix=".json")
        with os.fdopen(fd, "wb") as target:
            target.write(old_bytes)
        os.chmod(rollback, 0o600)
        os.replace(rollback, XRAY_CONFIG)
        if restart:
            subprocess.run(["systemctl", "restart", "xray-router"], check=False)
        raise ValueError("проверка новой ноды не прошла; прежняя конфигурация восстановлена") from exc
    write_active({"id": node["id"], "type": "xhttp", "appliedAt": int(time.time())})
    write_json(TRANSPORT, {"transport": "xray", "health": {"ok": True, "checkedAt": int(time.time()), "scope": "local-listener"}}, mode=0o644)
    if restart:
        subprocess.run(["systemctl", "stop", "naive-router"], check=False)
        sync_endpoints()


def configure_naive(config, node):
    outbound = next((item for item in config.get("outbounds", []) if item.get("tag") == "naive"), None)
    if not outbound:
        raise ValueError("в sing-box-конфиге отсутствует naive outbound")
    outbound.update({
        "type": "naive", "server": node["host"], "server_port": node["port"],
        "username": node["username"], "password": node["password"],
        "udp_over_tcp": True,
        "tls": {"enabled": True, "insecure": False},
    })


def activate_naive(node, restart=True):
    old_naive = open(NAIVE_CONFIG, "rb").read()
    old_xray = open(XRAY_CONFIG, "rb").read()
    old_transport = read_json(TRANSPORT, {"transport": "xray"})
    config = json.loads(old_naive)
    configure_naive(config, node)
    test_and_write_naive(config)
    try:
        if restart:
            # `systemctl start` in router-set-vpn-transport is intentionally
            # non-disruptive, so it does not reload an already running
            # sing-box.  Restart here to ensure the just-written profile is
            # the one that the end-to-end health check actually uses.
            subprocess.run(["systemctl", "restart", "naive-router"], check=True)
            subprocess.run(["systemctl", "is-active", "--quiet", "naive-router"], check=True)
            wait_for_listener(10809)
            # This existing transactional helper switches Xray routing to the
            # local Naive SOCKS listener and verifies real VPN traffic.
            subprocess.run(["/usr/local/sbin/router-set-vpn-transport", "naive"], check=True, capture_output=True, text=True)
    except Exception as exc:
        for path, content in ((NAIVE_CONFIG, old_naive), (XRAY_CONFIG, old_xray)):
            fd, rollback = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".json")
            with os.fdopen(fd, "wb") as target:
                target.write(content)
            os.chmod(rollback, 0o600)
            os.replace(rollback, path)
        write_json(TRANSPORT, old_transport, mode=0o644)
        if restart:
            subprocess.run(["systemctl", "restart", "xray-router"], check=False)
            if old_transport.get("transport") == "naive":
                subprocess.run(["systemctl", "restart", "naive-router"], check=False)
            else:
                subprocess.run(["systemctl", "stop", "naive-router"], check=False)
        raise ValueError("проверка новой Naive-ноды не прошла; прежняя конфигурация восстановлена") from exc
    write_active({"id": node["id"], "type": "naive", "appliedAt": int(time.time())})
    if restart:
        sync_endpoints()


def activate(value, restart=True):
    node = node_by_id(value)
    if node.get("type", "xhttp") == "naive":
        activate_naive(node, restart)
    else:
        activate_xray(node, restart)
    return safe_status()


def probe(value):
    node = node_by_id(value)
    result = subprocess.run(["ping", "-c", "3", "-W", "2", node["host"]], capture_output=True, text=True)
    summary = next((line for line in result.stdout.splitlines() if "min/avg/max" in line), "")
    if result.returncode == 0 and summary:
        return {"ok": True, "detail": summary}
    try:
        with socket.create_connection((node["host"], node["port"]), timeout=6):
            return {"ok": True, "detail": "ICMP не отвечает, но TCP-порт доступен"}
    except OSError:
        return {"ok": False, "detail": "ICMP не отвечает; TCP-порт недоступен"}


def main():
    if os.geteuid() != 0:
        emit({"error": "helper must run as root"}, 1)
    command = sys.argv[1] if len(sys.argv) == 2 else ""
    try:
        if command == "status": result = safe_status()
        elif command == "probe": result = probe(read_request_json().get("id"))
        elif command in {"configure", "refresh", "activate", "reapply", "sync-endpoints"}:
            with operation_lock():
                if command == "configure": result = configure()
                elif command == "refresh": result = refresh()
                elif command == "activate": result = activate(read_request_json().get("id"))
                elif command == "sync-endpoints": result = sync_endpoints()
                else:
                    active = active_state().get("id")
                    result = activate(active, restart=False) if active else safe_status()
        else: raise ValueError("usage: router-vpn-subscription <status|configure|refresh|activate|probe|reapply|sync-endpoints>")
        emit({"ok": True, **result})
    except Exception as exc:
        cache = read_json(CACHE, {})
        if command == "refresh":
            cache["lastError"] = str(exc)[:160]
            write_json(CACHE, cache)
        emit({"ok": False, "error": str(exc)[:200]}, 1)


if __name__ == "__main__":
    main()
