# -*- coding: utf-8 -*-
"""DantaTool Web — минимальный HTTP-сервер без внешних фреймворков.

Запуск: python server.py
Порт: переменная окружения PORT (по умолчанию 8000).
"""
import ipaddress
import gzip
import hashlib
import hmac
import json
import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from collections import defaultdict, deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urljoin, urlparse
from xml.sax.saxutils import escape as xml_escape

import requests as _real_requests

import contacts
import core

BASE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(BASE, "index.html")
STATIC = {
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
    "/icon-16.png": ("icon-16.png", "image/png"),
    "/icon-32.png": ("icon-32.png", "image/png"),
    "/icon-48.png": ("icon-48.png", "image/png"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json; charset=utf-8"),
    "/admin": ("admin.html", "text/html; charset=utf-8"),
    "/support": ("support.html", "text/html; charset=utf-8"),
    "/vendor/pdf-lib.min.js": ("vendor/pdf-lib.min.js", "application/javascript; charset=utf-8"),
    "/vendor/fontkit.umd.min.js": ("vendor/fontkit.umd.min.js", "application/javascript; charset=utf-8"),
    "/js/export.js": ("js/export.js", "application/javascript; charset=utf-8"),
    "/fonts/PTM55FT.ttf": ("fonts/PTM55FT.ttf", "font/ttf"),
}
MAX_BODY = 100000
CSP = ("default-src 'self'; "
       "script-src 'self' 'unsafe-inline'; "
       "style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; "
       "font-src 'self' data:; "
       "connect-src 'self' https://api.pwnedpasswords.com; "
       "frame-src https://cybermap.kaspersky.com https://livethreatmap.radware.com; "
       "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
RATE_LIMIT = 40
RATE_WINDOW = 60.0
RATE_IPS_MAX = 20000

HEAVY_PATHS = frozenset((
    "/api/dns", "/api/whois", "/api/http", "/api/tls", "/api/subdomains",
    "/api/mail", "/api/prop", "/api/tech", "/api/site-audit", "/api/site-files",
    "/api/owner", "/api/security", "/api/ports", "/api/ping", "/api/traceroute",
    "/api/email", "/api/contact-batch", "/api/local-config", "/api/local-ports",
))
HEAVY_SLOTS = 8
HEAVY_LIMIT = 25
HEAVY_WINDOW = 60.0

PAGES = {
    "/lookup": ("lookup.html", "text/html; charset=utf-8", "%2Flookup"),
    "/lookup.xml": ("lookup.xhtml", "application/xhtml+xml; charset=utf-8", "%2Flookup.xml"),
    "/lookup-max": ("lookup-max.xhtml", "application/xhtml+xml; charset=utf-8", "%2Flookup-max"),
    "/lookup.xsd": ("lookup.xsd", "application/xml; charset=utf-8", "%2Flookup.xsd"),
}

_COMPRESSIBLE = ("text/", "application/json", "application/javascript",
                 "application/manifest+json", "image/svg+xml")
_GZ_CACHE = {}
_GZ_LOCK = threading.Lock()


def _gzip_asset(name):
    full = os.path.join(BASE, name)
    try:
        st = os.stat(full)
    except OSError:
        return None
    key = (st.st_mtime, st.st_size)
    with _GZ_LOCK:
        hit = _GZ_CACHE.get(name)
    if hit and hit[0] == key:
        return hit[1], hit[2], hit[3]
    try:
        with open(full, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    packed = gzip.compress(raw, 6)
    etag = 'W/"%x-%x"' % (int(st.st_mtime), len(raw))
    with _GZ_LOCK:
        _GZ_CACHE[name] = (key, raw, packed, etag)
    return raw, packed, etag

LOGIN = os.path.join(BASE, "login.html")
ACCESS_FILE = os.path.join(BASE, "access_codes.txt")
def _load_session_secret():
    env = os.environ.get("SESSION_SECRET")
    if env:
        return env.encode("utf-8"), "env"
    path = os.path.join(tempfile.gettempdir(), "dantatool-session.key")
    try:
        with open(path, "rb") as f:
            saved = f.read().strip()
        if len(saved) >= 32:
            return saved, "file"
    except Exception:
        pass
    generated = secrets.token_hex(32).encode("ascii")
    try:
        with open(path, "wb") as f:
            f.write(generated)
        return generated, "file"
    except Exception:
        return generated, "temp"


SESSION_SECRET, SESSION_SECRET_SOURCE = _load_session_secret()
SESSION_COOKIE = "dt_session"
SESSION_TTL = 7 * 24 * 3600
LOGIN_LIMIT = 10
LOGIN_WINDOW = 600.0

ADMIN_COOKIE = "dt_admin"
ADMIN_TTL = 12 * 3600
LOG_DIR = os.path.join(tempfile.gettempdir(), "dantatool-logs")
LOG_PATH = os.path.join(LOG_DIR, "requests.jsonl")
HISTORY_STAMP = os.path.join(LOG_DIR, "history.json")
CHAT_PATH = os.path.join(LOG_DIR, "chats.jsonl")
CHAT_MAX_BYTES = 2 * 1024 * 1024
CHAT_MAX_LEN = 1000
CHAT_LIMIT = 10
CHAT_WINDOW = 600.0
CHAT_TAIL = deque(maxlen=500)
_CHAT_LOCK = threading.Lock()
_CHAT_RATE = defaultdict(deque)


def chat_ok(ip):
    now = time.time()
    with _CHAT_LOCK:
        if len(_CHAT_RATE) > RATE_IPS_MAX:
            _CHAT_RATE.clear()
        q = _CHAT_RATE[ip]
        while q and now - q[0] > CHAT_WINDOW:
            q.popleft()
        if len(q) >= CHAT_LIMIT:
            return False
        q.append(now)
        return True


def chat_add(ip, role, text):
    entry = {"ts": int(time.time()), "ip": ip, "role": role, "text": text[:CHAT_MAX_LEN]}
    with _CHAT_LOCK:
        CHAT_TAIL.append(entry)
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            with open(CHAT_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            if os.path.getsize(CHAT_PATH) > CHAT_MAX_BYTES:
                with open(CHAT_PATH, "r", encoding="utf-8") as f:
                    keep = f.readlines()[-5000:]
                with open(CHAT_PATH, "w", encoding="utf-8") as f:
                    f.writelines(keep)
        except Exception:
            pass
    return entry


def chat_load():
    with _CHAT_LOCK:
        if CHAT_TAIL:
            return list(CHAT_TAIL)
    rows = []
    try:
        with open(CHAT_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
    except Exception:
        return []
    return rows


def chat_for_ip(ip, limit=200):
    rows = [m for m in chat_load() if m.get("ip") == ip]
    return rows[-limit:]


def chat_threads():
    threads = {}
    for msg in chat_load():
        ip = msg.get("ip") or "—"
        item = threads.setdefault(ip, {"ip": ip, "count": 0, "last_ts": 0,
                                       "last_text": "", "last_role": "", "user_count": 0})
        item["count"] += 1
        if msg.get("role") == "user":
            item["user_count"] += 1
        if msg.get("ts", 0) >= item["last_ts"]:
            item["last_ts"] = int(msg.get("ts") or 0)
            item["last_text"] = str(msg.get("text") or "")[:90]
            item["last_role"] = msg.get("role") or ""
    return sorted(threads.values(), key=lambda x: -x["last_ts"])


def chat_clear():
    with _CHAT_LOCK:
        CHAT_TAIL.clear()
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            with open(CHAT_PATH, "w", encoding="utf-8") as f:
                f.write("")
        except Exception:
            pass
LOG_MAX_BYTES = 4 * 1024 * 1024
LOG_KEEP = 20000
LOG_TAIL = deque(maxlen=800)
_LOG_LOCK = threading.Lock()


def _load_admin_key():
    env = (os.environ.get("ADMIN_KEY") or "").strip()
    if env:
        return env
    try:
        with open(os.path.join(BASE, "admin_key.txt"), "r", encoding="utf-8") as f:
            return f.read().strip()
    except Exception:
        return ""


def _load_admin_hashes():
    hashes = set()
    try:
        with open(os.path.join(BASE, "admin_key_sha256.txt"), "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip().lower()
                if len(line) == 64 and all(ch in "0123456789abcdef" for ch in line):
                    hashes.add(line)
    except Exception:
        pass
    return hashes


ADMIN_KEY = _load_admin_key()
ADMIN_HASHES = _load_admin_hashes()


def _admin_ready():
    return bool(ADMIN_KEY or ADMIN_HASHES)


def _admin_key_ok(key):
    if not key:
        return False
    if ADMIN_KEY and hmac.compare_digest(key, ADMIN_KEY):
        return True
    if ADMIN_HASHES:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return any(hmac.compare_digest(digest, known) for known in ADMIN_HASHES)
    return False


def _issue_admin():
    expires = int(time.time()) + ADMIN_TTL
    signature = hmac.new(SESSION_SECRET, ("admin:%d" % expires).encode("ascii"),
                         hashlib.sha256).hexdigest()
    return "%d.%s" % (expires, signature)


def _admin_valid(token):
    if not token or "." not in token:
        return False
    raw, signature = token.split(".", 1)
    try:
        expires = int(raw)
    except ValueError:
        return False
    if expires < time.time():
        return False
    want = hmac.new(SESSION_SECRET, ("admin:%d" % expires).encode("ascii"),
                    hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, want)


def _log_rotate():
    try:
        if os.path.getsize(LOG_PATH) > LOG_MAX_BYTES:
            with open(LOG_PATH, "r", encoding="utf-8") as f:
                keep = f.readlines()[-LOG_KEEP:]
            with open(LOG_PATH, "w", encoding="utf-8") as f:
                f.writelines(keep)
    except Exception:
        pass


def log_event(entry):
    with _LOG_LOCK:
        LOG_TAIL.append(entry)
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            _log_rotate()
        except Exception:
            pass


def read_log(limit=200):
    limit = max(1, min(int(limit), 2000))
    with _LOG_LOCK:
        if LOG_TAIL:
            return list(LOG_TAIL)[-limit:][::-1]
    try:
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()[-limit:]
        return [json.loads(line) for line in lines][::-1]
    except Exception:
        return []


def get_history_purge():
    try:
        with open(HISTORY_STAMP, "r", encoding="utf-8") as f:
            return int(json.load(f).get("purge") or 0)
    except Exception:
        return 0


def set_history_purge():
    stamp = int(time.time())
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(HISTORY_STAMP, "w", encoding="utf-8") as f:
            json.dump({"purge": stamp}, f)
    except Exception:
        pass
    return stamp


def clear_log():
    with _LOG_LOCK:
        LOG_TAIL.clear()
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            with open(LOG_PATH, "w", encoding="utf-8") as f:
                f.write("")
        except Exception:
            pass


def _load_access_hashes():
    hashes = set()
    try:
        with open(ACCESS_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip().lower()
                if not line or line.startswith("#"):
                    continue
                if len(line) == 64 and all(ch in "0123456789abcdef" for ch in line):
                    hashes.add(line)
    except Exception:
        return set()
    return hashes


ACCESS_HASHES = _load_access_hashes()

_login_fails = defaultdict(deque)
_login_lock = threading.Lock()


def _normalize_code(raw):
    return "".join(ch for ch in str(raw).upper()
                   if ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def _login_allowed(ip):
    now = time.time()
    with _login_lock:
        if len(_login_fails) > RATE_IPS_MAX:
            _login_fails.clear()
        for key in [k for k, q in _login_fails.items() if not q or now - q[-1] > LOGIN_WINDOW]:
            _login_fails.pop(key, None)
        dq = _login_fails[ip]
        while dq and now - dq[0] > LOGIN_WINDOW:
            dq.popleft()
        return len(dq) < LOGIN_LIMIT


def _login_fail(ip):
    with _login_lock:
        _login_fails[ip].append(time.time())


def _login_clear(ip):
    with _login_lock:
        _login_fails.pop(ip, None)


def _issue_session():
    expires = int(time.time()) + SESSION_TTL
    payload = str(expires)
    signature = hmac.new(SESSION_SECRET, payload.encode("ascii"), hashlib.sha256).hexdigest()
    return payload + "." + signature


def _session_valid(token):
    if not token or "." not in token:
        return False
    payload, signature = token.split(".", 1)
    expected = hmac.new(SESSION_SECRET, payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return False
    try:
        return int(payload) > time.time()
    except Exception:
        return False



class SafeRequests:
    """Обёртка requests: запрещает локальные/приватные адреса и проверяет
    каждый шаг редиректа (базовая защита от SSRF)."""

    def __init__(self, real):
        self.real = real

    @staticmethod
    def _validate(url):
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            raise ValueError("Разрешены только http/https")
        host = p.hostname
        if not host:
            raise ValueError("Не указан хост")
        port = p.port or (443 if p.scheme == "https" else 80)
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
                raise ValueError("Внутренние адреса запрещены")

    def get(self, url, **kwargs):
        allow = kwargs.pop("allow_redirects", True)
        current = url
        history = []
        for _ in range(5):
            self._validate(current)
            r = self.real.get(current, allow_redirects=False, **kwargs)
            if allow and r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                history.append(r)
                current = urljoin(current, r.headers["Location"])
                continue
            r.history = history
            return r
        raise ValueError("Слишком много редиректов")

    def options(self, url, **kwargs):
        self._validate(url)
        return self.real.options(url, **kwargs)


core.requests = SafeRequests(_real_requests)

_RATE = defaultdict(deque)
_RATE_LOCK = threading.Lock()
_RATE_SWEEP = [0.0]
_HEAVY = defaultdict(deque)
_SLOTS = threading.BoundedSemaphore(HEAVY_SLOTS)
API_SLOTS = threading.BoundedSemaphore(40)
CONN_SLOTS = threading.BoundedSemaphore(200)
_INFLIGHT = {}
_INFLIGHT_LOCK = threading.Lock()
STUCK_SECONDS = int(os.environ.get("STUCK_SECONDS", "240"))
RSS_LIMIT_MB = int(os.environ.get("RSS_LIMIT_MB", "450"))


def _rss_mb():
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except Exception:
        pass
    return 0.0


def _watchdog():
    while True:
        time.sleep(20)
        now = time.time()
        with _INFLIGHT_LOCK:
            oldest = min(_INFLIGHT.values()) if _INFLIGHT else 0.0
            active = len(_INFLIGHT)
        if oldest and now - oldest > STUCK_SECONDS:
            print("WATCHDOG: request stuck %.0fs, %d active — restarting"
                  % (now - oldest, active), flush=True)
            os._exit(1)
        rss = _rss_mb()
        if rss and rss > RSS_LIMIT_MB:
            print("WATCHDOG: RSS %.0f MB > %d — restarting" % (rss, RSS_LIMIT_MB), flush=True)
            os._exit(1)


def _start_watchdog():
    threading.Thread(target=_watchdog, name="watchdog", daemon=True).start()


def _sweep(now):
    for store, window in ((_RATE, RATE_WINDOW), (_HEAVY, HEAVY_WINDOW)):
        if len(store) > RATE_IPS_MAX:
            store.clear()
            continue
        stale = [k for k, q in store.items() if not q or now - q[-1] > window]
        for k in stale:
            store.pop(k, None)


def rate_ok(ip):
    now = time.time()
    with _RATE_LOCK:
        if now - _RATE_SWEEP[0] > 60:
            _RATE_SWEEP[0] = now
            _sweep(now)
        q = _RATE[ip]
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return False
        q.append(now)
        return True


def heavy_ok(ip):
    now = time.time()
    with _RATE_LOCK:
        q = _HEAVY[ip]
        while q and now - q[0] > HEAVY_WINDOW:
            q.popleft()
        if len(q) >= HEAVY_LIMIT:
            return False
        q.append(now)
        return True


IP_NOTE = "недоступно — IP не привязан к номеру (IP выдаётся устройству при подключении)"
DEMO_IP = "203.0.113.7"  # RFC 5737: диапазон для документации, реальным адресам не принадлежит
NUMVERIFY_KEY = (os.environ.get("NUMVERIFY_KEY") or "").strip()


def _numverify(number, timeout=8.0):
    if not NUMVERIFY_KEY:
        return None
    try:
        r = requests.get("https://apilayer.net/api/validate", params={
            "access_key": NUMVERIFY_KEY,
            "number": number,
            "format": 1,
        }, timeout=timeout)
        if r.status_code != 200:
            return None
        j = r.json()
        if not isinstance(j, dict) or j.get("success") is False:
            return None
        return j
    except Exception:  # noqa: BLE001
        return None


def phone_lookup(raw):
    parsed = contacts.parse_phone(raw)
    if not parsed.get("ok"):
        return {
            "ok": True,
            "valid": False,
            "number": str(raw).strip()[:32],
            "country": None,
            "location": None,
            "carrier": None,
            "line_type": None,
            "ip": IP_NOTE,
            "error": parsed.get("error") or "некорректный номер",
            "source": "локальный разбор",
        }
    location = parsed.get("region")
    if not location:
        location = ("не определяется: мобильные коды в РФ федеральные"
                    if parsed.get("type") == "Мобильный" else "нет данных")
    out = {
        "ok": True,
        "valid": bool(parsed.get("valid")),
        "number": parsed.get("e164"),
        "country": parsed.get("country"),
        "location": location,
        "carrier": parsed.get("operator"),
        "line_type": parsed.get("type"),
        "ip": IP_NOTE,
        "source": "локальный разбор",
        "formatted": parsed.get("formatted"),
        "warnings": parsed.get("warnings") or [],
    }
    extra = _numverify(out["number"] or raw)
    if extra and extra.get("valid"):
        out["source"] = "numverify + локальный разбор"
        out["country"] = extra.get("country_name") or out["country"]
        out["location"] = extra.get("location") or out["location"]
        out["carrier"] = extra.get("carrier") or out["carrier"]
        out["line_type"] = extra.get("line_type") or out["line_type"]
    return out


def _xml_value(value):
    return "" if value is None else xml_escape(str(value))


def phone_lookup_xml(raw):
    d = phone_lookup(raw)
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    body = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        "<response>",
        "  <valid>%s</valid>" % ("true" if d.get("valid") else "false"),
        "  <number>%s</number>" % _xml_value(d.get("number")),
        "  <country>%s</country>" % _xml_value(d.get("country")),
        "  <location>%s</location>" % _xml_value(d.get("location")),
        "  <carrier>%s</carrier>" % _xml_value(d.get("carrier")),
        "  <line_type>%s</line_type>" % _xml_value(d.get("line_type")),
        "  <ip>%s</ip>" % _xml_value(d.get("ip")),
        "  <demo_ip>%s</demo_ip>" % DEMO_IP,
        "  <timestamp>%s</timestamp>" % stamp,
        "</response>",
        "",
    ]
    return "\n".join(body)


def _target_of(data):
    for key in ("q", "phone", "domain", "url", "host", "cidr", "target"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:120]
    lines = data.get("lines")
    if isinstance(lines, str) and lines.strip():
        return "%d строк" % len([x for x in lines.splitlines() if x.strip()])
    return ""


def phone_text(r):
    if not r.get("ok"):
        return r.get("error", "Ошибка")
    lines = [
        "Введено:   %s" % r["raw"],
        "Страна:    %s (%s)" % (r["country"], r["country_code"]),
        "Формат:    %s" % r["formatted"],
        "E.164:     %s" % r["e164"],
        "Тип:       %s" % (r.get("type") or "—"),
        "Оператор:  %s" % (r.get("operator") or "нет данных"),
        "Регион:    %s" % (r.get("region") or "не определяется"),
    ]
    if r.get("region_note"):
        lines.append("           %s" % r["region_note"])
    lines.append("Валиден:   %s" % ("да" if r.get("valid") else "НЕТ"))
    if r.get("warnings"):
        lines.append("")
        lines.append("Замечания:")
        lines.extend("  ! " + w for w in r["warnings"])
    lines += [
        "",
        "IP по номеру не определяется:",
        "  • IP принадлежит устройству и сессии, а не симке;",
        "  • при каждом подключении адрес меняется, за NAT оператора",
        "    один адрес делят тысячи абонентов;",
        "  • даже город по IP — это город выхода оператора, а не человека.",
        "  • публичных данных «номер → IP» не существует.",
        "Узнать можно страну, оператора, тип и для городского номера — город.",
        "Свой IP (не номера) показывает кнопка «Мой IP» в разделе «IP-адрес».",
    ]
    return "\n".join(lines)


def email_text(r):
    if not r.get("ok"):
        return "НЕКОРРЕКТНЫЙ E-MAIL\n\n%s" % r.get("error", "Ошибка")
    lines = [
        "Адрес:     %s" % r["normalized"],
        "Вердикт:   %s" % r.get("verdict", "—"),
        "Домен:     %s" % r["domain"],
        "Доставка:  %s" % ("MX найден" if r.get("deliverable") else
                           ("проблема с доменом" if r.get("deliverable") is False
                            else "не проверялась")),
    ]
    if r.get("provider"):
        lines.append("Провайдер: %s" % r["provider"])
    if r.get("mx"):
        lines.append("MX:        %s" % ", ".join(x[1] for x in r["mx"][:3]))
    lines.append("")
    lines.append("Проверки:")
    lines.extend("  + " + c for c in r.get("checks", []))
    if r.get("warnings"):
        lines.append("")
        lines.append("Замечания:")
        lines.extend("  ! " + w for w in r["warnings"])
    return "\n".join(lines)


def ip_text(r):
    if not r.get("ok"):
        return r.get("error", "Ошибка")
    lines = ["IP: %s" % r["ip"], ""]
    for key, value in r["sections"].items():
        lines.append("%s:" % key)
        for ln in str(value).splitlines():
            lines.append("   " + ln)
        lines.append("")
    return "\n".join(lines)


def _timeout(data, default=10.0):
    try:
        value = float(data.get("timeout", default))
    except (TypeError, ValueError):
        value = default
    return max(3.0, min(60.0, value))


def _lines(data, key="lines", limit=500):
    raw = data.get(key, "")
    if isinstance(raw, list):
        items = [str(x) for x in raw]
    else:
        items = str(raw).splitlines()
    seen = set()
    out = []
    for item in items:
        item = item.strip()
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= limit:
            break
    return out


def _decode_console(raw):
    if not raw:
        return ""
    for enc in ("utf-8", "cp866", "cp1251"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", "replace")


def _server_net_summary():
    lines = ["Утилиты ip/ifconfig в контейнере недоступны.",
             "Базовые данные без системных команд:", ""]
    try:
        lines.append("Имя хоста: %s" % socket.gethostname())
    except Exception:
        pass
    try:
        seen = set()
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addr = info[4][0]
            if addr not in seen:
                seen.add(addr)
                lines.append("IPv4: %s" % addr)
    except Exception:
        pass
    try:
        if os.path.isdir("/sys/class/net"):
            lines.append("")
            lines.append("Интерфейсы (/sys/class/net):")
            for iface in sorted(os.listdir("/sys/class/net")):
                mac_path = "/sys/class/net/%s/address" % iface
                state_path = "/sys/class/net/%s/operstate" % iface
                mac = state = "?"
                try:
                    with open(mac_path) as f:
                        mac = f.read().strip()
                except Exception:
                    pass
                try:
                    with open(state_path) as f:
                        state = f.read().strip()
                except Exception:
                    pass
                lines.append("  %-12s %-18s %s" % (iface, mac, state))
    except Exception:
        pass
    return "\n".join(lines)


def _server_config(timeout=15):
    try:
        if os.name == "nt":
            cmd = ["ipconfig", "/all"]
        else:
            cmd = ["sh", "-c", "ip addr 2>/dev/null || ifconfig -a 2>/dev/null"]
        res = subprocess.run(cmd, capture_output=True, timeout=timeout)
        text = (_decode_console(res.stdout) or "").strip()
        if text:
            return text[:12000]
        return _server_net_summary()
    except Exception as e:  # noqa: BLE001
        return "Ошибка чтения конфигурации: %s" % type(e).__name__


def _server_listening(timeout=15):
    try:
        if os.name == "nt":
            cmd = ["netstat", "-ano"]
        else:
            cmd = ["sh", "-c", "ss -lnt 2>/dev/null || netstat -lnt 2>/dev/null"]
        res = subprocess.run(cmd, capture_output=True, timeout=timeout)
        text = (_decode_console(res.stdout) or "").strip()
        if text:
            return text[:12000]
        err = _decode_console(res.stderr)
        if res.returncode == 127 or "not found" in err or "не найден" in err:
            return "Утилиты ss/netstat в контейнере недоступны.\nСписок слушающих портов сервера не раскрывается."
        return "Слушающие порты не найдены."
    except Exception as e:  # noqa: BLE001
        return "Ошибка чтения портов: %s" % type(e).__name__


def _port_spec(spec):
    spec = (spec or "").strip().lower()
    if spec in ("", "common", "частые"):
        return [p for p, _ in core.COMMON_PORTS]
    ports = []
    for part in spec.replace(";", ",").split(","):
        part = part.strip()
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                ports.extend(range(int(a), int(b) + 1))
            except Exception:
                pass
        elif part.isdigit():
            ports.append(int(part))
    return [p for p in ports if 1 <= p <= 65535][:200]


def _ports_text(host, ports):
    openp = core.port_scan(host, ports)
    if not openp:
        return "Открытых портов не найдено (%d проверено)." % len(ports)
    names = {p: n for p, n in core.COMMON_PORTS}
    out = ["Открытые порты %s:" % host, ""]
    for port, banner in openp:
        line = "  %5d/tcp  %-11s" % (port, names.get(port, "—"))
        if banner:
            line += "  " + banner
        out.append(line)
    return "\n".join(out)


def _tcp_ping(host, timeout=4.0):
    """Фолбэк, когда в контейнере нет системного ping: TCP-connect 443/80/53."""
    for port in (443, 80, 53):
        try:
            started = time.time()
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.close()
            ms = (time.time() - started) * 1000
            return ("ICMP недоступен на сервере, выполнена TCP-проверка.\n"
                    "Узел отвечает: порт %d открыт, %.0f мс." % (port, ms))
        except Exception:
            continue
    return ("ICMP недоступен на сервере, TCP-порты 443/80/53 не ответили.\n"
            "Это не значит, что узел выключен: он может блокировать TCP.")


def _phone_batch_text(rows, total, invalid):
    out = ["Обработано: %d · невалидных: %d" % (total, invalid), ""]
    for row in rows:
        out.append("%-24s %-9s %-16s %s" % (
            row[1] or row[0][:24], "ок" if row[2] == "да" else "ошибка",
            row[3] or "—", row[4] or row[5]))
    return "\n".join(out)


def _ip_batch_text(rows):
    errors = sum(1 for r in rows if r[4] == "неверный IP")
    out = ["Проверено: %d · ошибок: %d" % (len(rows), errors), ""]
    for ip, typ, ver, ptr, geo in rows:
        out.append("%-39s %-22s %-5s %s %s" % (ip, typ, ver, ptr, geo))
    return "\n".join(out)


def handle_api(path, data):
    timeout = _timeout(data)
    if path == "/api/phone":
        return phone_text(contacts.parse_phone(str(data.get("q", ""))[:40]))
    if path == "/api/phone-batch":
        lines = _lines(data, limit=500)
        rows, invalid = [], 0
        for line in lines:
            r = contacts.parse_phone(line)
            if r.get("ok"):
                if not r.get("valid"):
                    invalid += 1
                detail = r.get("operator") or r.get("type") or ""
                rows.append([line, r["formatted"], "да" if r.get("valid") else "нет",
                             r.get("country", ""), detail,
                             "; ".join(r.get("warnings", [])),
                             r.get("region") or ""])
            else:
                invalid += 1
                rows.append([line, "", "нет", "", "", r.get("error", "")])
        return {"text": _phone_batch_text(rows, len(lines), invalid), "rows": rows}
    if path == "/api/email":
        return email_text(contacts.validate_email(str(data.get("q", ""))[:254],
                                                  mx=bool(data.get("mx", True)),
                                                  timeout=timeout))
    if path == "/api/contact-batch":
        lines = _lines(data, limit=200)
        rows, cache = [], {}
        for item in lines:
            kind = contacts.detect_kind(item)
            if kind == "email":
                r = contacts.validate_email(item, mx=bool(data.get("mx", True)),
                                            timeout=timeout, mx_cache=cache)
                if not r.get("ok"):
                    rows.append([item, kind, "ОШИБКА", item, r.get("error", ""), ""])
                else:
                    verdict = {"OK": "OK", "Подозрительный": "ПОДОЗР"}.get(
                        r.get("verdict"), r.get("verdict", "—"))
                    detail = "; ".join(r.get("warnings", [])) or (
                        r.get("mx") and r["mx"][0][1]) or ""
                    rows.append([item, kind, verdict, r["normalized"], detail,
                                 r.get("verdict", "")])
            else:
                r = contacts.parse_phone(item)
                if not r.get("ok"):
                    rows.append([item, kind, "ОШИБКА", item, r.get("error", ""),
                                 "не распознан"])
                else:
                    rows.append([item, kind, "OK" if r.get("valid") else "ПРОВЕРЬ",
                                 r["e164"], "%s · %s" % (
                                     r.get("country"), r.get("operator") or r.get("type")),
                                 "валиден" if r.get("valid") else "невалиден"])
        ok_n = sum(1 for r in rows if r[2] == "OK")
        out = ["Проверено: %d · OK: %d · требуют внимания: %d" % (
            len(rows), ok_n, len(rows) - ok_n), ""]
        for item, kind, verdict, norm, detail, _v in rows:
            out.append("%-8s %-34s %s" % (verdict, norm[:34], detail))
        return {"text": "\n".join(out), "rows": rows}
    if path == "/api/ip":
        return ip_text(core.analyze_ip(str(data.get("q", ""))[:80],
                                       online=bool(data.get("online", True)),
                                       timeout=timeout))
    if path == "/api/myip":
        ip = str(data.get("_client_ip") or "").strip()
        if not ip:
            ip = core.public_ip(timeout=timeout) or ""
        return ip or "Не удалось определить IP."
    if path == "/api/ip-batch":
        lines = _lines(data, limit=100)
        rows = core.batch_ip(lines, timeout=min(timeout, 5.0))
        return {"text": _ip_batch_text(rows), "rows": rows}
    if path == "/api/dns":
        domain = str(data.get("domain", ""))[:253]
        mode = data.get("mode", "one")
        if mode == "all":
            return core.dns_lookup(domain, timeout=timeout)
        rtype = str(data.get("type", "A")).upper()[:12]
        return core.dns_query(domain, rtype, timeout=timeout)
    if path == "/api/whois":
        domain = str(data.get("domain", ""))[:253]
        raw = core.whois_query(domain, timeout=timeout, limit=2500)
        return core.whois_summary(raw) + "\n\n--- сырой ответ ---\n" + raw
    if path == "/api/http":
        return core.http_headers(str(data.get("url", ""))[:500], timeout=timeout)
    if path == "/api/tls":
        return core.tls_info(str(data.get("host", ""))[:253], timeout=timeout)
    if path == "/api/subdomains":
        return core.crtsh_subdomains(str(data.get("domain", ""))[:253],
                                     timeout=max(timeout, 15.0))
    if path == "/api/mail":
        return core.mail_policy(str(data.get("domain", ""))[:253], timeout=timeout)
    if path == "/api/prop":
        return core.dns_propagation(str(data.get("domain", ""))[:253],
                                    timeout=timeout)
    if path == "/api/tech":
        return core.site_tech(str(data.get("url", ""))[:500], timeout=timeout)
    if path == "/api/site-audit":
        host = str(data.get("host", ""))[:253]
        text = core.site_audit("https://" + host, timeout=timeout)
        days = core.cert_days_left(host, timeout=timeout)
        if days is not None:
            text += "\nСертификат: осталось %d дн.%s" % (
                days, "  ! скоро истекает" if days < 14 else "")
        return text
    if path == "/api/site-files":
        return core.site_files(str(data.get("host", ""))[:253], timeout=timeout)
    if path == "/api/owner":
        return core.site_owner(str(data.get("url", ""))[:500], timeout=timeout)
    if path == "/api/security":
        return core.security_audit(str(data.get("url", ""))[:500], timeout=timeout)
    if path == "/api/cidr":
        return core.subnet_info(str(data.get("cidr", ""))[:64])
    if path == "/api/ports":
        host = str(data.get("host", ""))[:253].strip()
        ports = _port_spec(str(data.get("ports", "common"))[:300])
        if not host:
            raise ValueError("Укажите хост")
        if not ports:
            raise ValueError("Укажите порты")
        return _ports_text(host, ports)
    if path == "/api/ping":
        host = str(data.get("host", ""))[:253].strip()
        if not host:
            raise ValueError("Укажите хост")
        text = core.ping_host(host)
        if text.startswith("Ошибка ping"):
            return _tcp_ping(host)
        return text
    if path == "/api/traceroute":
        host = str(data.get("host", ""))[:253].strip()
        if not host:
            raise ValueError("Укажите хост")
        return core.traceroute(host)
    if path == "/api/local":
        return core.local_info()
    if path == "/api/local-config":
        return _server_config(timeout=timeout)
    if path == "/api/local-ports":
        return _server_listening(timeout=timeout)
    raise KeyError(path)


class Handler(BaseHTTPRequestHandler):
    server_version = "DantaToolWeb/1.0"
    timeout = 30

    def handle(self):
        if not CONN_SLOTS.acquire(blocking=False):
            try:
                self.wfile.write(b"HTTP/1.1 503 Service Unavailable\r\n"
                                 b"Content-Length: 4\r\nRetry-After: 5\r\n"
                                 b"Connection: close\r\n\r\nbusy")
            except Exception:
                pass
            return
        tid = threading.get_ident()
        try:
            with _INFLIGHT_LOCK:
                _INFLIGHT[tid] = time.time()
            super().handle()
        finally:
            with _INFLIGHT_LOCK:
                _INFLIGHT.pop(tid, None)
            if getattr(self, "_slot_held", False):
                self._slot_held = False
                try:
                    API_SLOTS.release()
                except ValueError:
                    pass
            CONN_SLOTS.release()

    def _take_slot(self):
        if API_SLOTS.acquire(blocking=False):
            self._slot_held = True
            return True
        self._json(503, {"ok": False, "error": "Сервер занят, повторите через пару секунд."},
                   extra_headers=[("Retry-After", "5")])
        return False

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, content_type="application/json; charset=utf-8", extra_headers=None, gz=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        headers = list(extra_headers or [])
        if "gzip" in self.headers.get("Accept-Encoding", "").lower() and content_type.startswith(_COMPRESSIBLE):
            if gz is None and len(body) >= 1400:
                gz = gzip.compress(body, 6)
            if gz:
                body = gz
                headers.append(("Content-Encoding", "gzip"))
                headers.append(("Vary", "Accept-Encoding"))
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass
        self._log_request(status)

    def _log_request(self, status):
        if getattr(self, "_logged", False):
            return
        path = urlparse(self.path).path
        if path.startswith("/api/admin"):
            return
        if not (path.startswith("/api/") or path in
                ("/", "/login", "/lookup", "/lookup.xml", "/lookup-max")):
            return
        self._logged = True
        started = getattr(self, "_started", None) or time.time()
        log_event({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
            "ip": self._client_ip(),
            "method": self.command,
            "path": path,
            "target": (getattr(self, "_target", "") or "")[:120],
            "status": status,
            "ms": int((time.time() - started) * 1000),
            "ua": (self.headers.get("User-Agent") or "")[:100],
        })

    def _json(self, status, obj, extra_headers=None):
        self._send(status, json.dumps(obj, ensure_ascii=False), extra_headers=extra_headers)

    def _client_ip(self):
        forwarded = self.headers.get("X-Forwarded-For", "")
        return forwarded.split(",")[0].strip() if forwarded else self.client_address[0]

    def _chat_ip(self):
        for header in ("CF-Connecting-IP", "True-Client-IP", "X-Real-IP"):
            value = (self.headers.get(header) or "").strip()
            if value:
                try:
                    addr = ipaddress.ip_address(value)
                except ValueError:
                    continue
                if not (addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local):
                    return value
        forwarded = self.headers.get("X-Forwarded-For", "")
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        for item in parts:
            try:
                addr = ipaddress.ip_address(item)
            except ValueError:
                continue
            if not (addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local):
                return item
        return self.client_address[0]

    def _cookie(self, token):
        parts = ["%s=%s" % (SESSION_COOKIE, token), "Path=/", "HttpOnly",
                 "SameSite=Lax", "Max-Age=%d" % SESSION_TTL]
        if self.headers.get("X-Forwarded-Proto", "") == "https":
            parts.append("Secure")
        return "; ".join(parts)

    def _clear_cookie(self):
        parts = ["%s=" % SESSION_COOKIE, "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"]
        if self.headers.get("X-Forwarded-Proto", "") == "https":
            parts.append("Secure")
        return "; ".join(parts)

    def _session_token(self):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _authed(self):
        return _session_valid(self._session_token())

    def _admin_cookie(self, token):
        parts = ["%s=%s" % (ADMIN_COOKIE, token), "Path=/", "HttpOnly",
                 "SameSite=Strict", "Max-Age=%d" % ADMIN_TTL]
        if self.headers.get("X-Forwarded-Proto", "") == "https":
            parts.append("Secure")
        return "; ".join(parts)

    def _admin_clear_cookie(self):
        parts = ["%s=" % ADMIN_COOKIE, "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=0"]
        if self.headers.get("X-Forwarded-Proto", "") == "https":
            parts.append("Secure")
        return "; ".join(parts)

    def _admin_token(self):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None
        morsel = cookie.get(ADMIN_COOKIE)
        return morsel.value if morsel else None

    def _admin_authed(self):
        return _admin_valid(self._admin_token())

    def _handle_admin_login(self):
        ip = self._client_ip()
        if not _admin_ready():
            self._json(503, {"ok": False,
                             "error": "Админ-ключ не задан: добавьте ADMIN_KEY в переменные окружения."})
            return
        if not _login_allowed(ip):
            self._json(429, {"ok": False, "error": "Слишком много попыток. Подождите 10 минут."},
                       extra_headers=[("Retry-After", "600")])
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length <= 0 or length > 4096:
            self._json(400, {"ok": False, "error": "Некорректный запрос."})
            return
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            key = str((data or {}).get("key", "")).strip()
        except Exception:
            self._json(400, {"ok": False, "error": "Ожидается JSON."})
            return
        if _admin_key_ok(key):
            _login_clear(ip)
            self._json(200, {"ok": True}, extra_headers=[("Set-Cookie", self._admin_cookie(_issue_admin()))])
            return
        _login_fail(ip)
        time.sleep(0.15)
        self._json(401, {"ok": False, "error": "Неверный ключ."})

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _handle_login(self):
        ip = self._client_ip()
        if not _login_allowed(ip):
            self._json(429, {"ok": False,
                             "error": "Слишком много попыток. Подождите 10 минут."},
                       extra_headers=[("Retry-After", "600")])
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length <= 0 or length > 4096:
            self._json(400, {"ok": False, "error": "Некорректный запрос."})
            return
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            code = _normalize_code(data.get("code", ""))
        except Exception:
            self._json(400, {"ok": False, "error": "Некорректный запрос."})
            return
        if not ACCESS_HASHES:
            self._json(503, {"ok": False, "error": "Доступ не настроен."})
            return
        raw = code[2:] if code.startswith("DT") else code
        digest = hashlib.sha256(raw.encode("ascii")).hexdigest() if raw else ""
        if digest and digest in ACCESS_HASHES:
            _login_clear(ip)
            self._json(200, {"ok": True}, extra_headers=[("Set-Cookie", self._cookie(_issue_session()))])
            return
        _login_fail(ip)
        time.sleep(0.15)
        self._json(401, {"ok": False, "error": "Неверный код доступа."})

    def do_GET(self):
        self._started = time.time()
        self._target = ""
        path = urlparse(self.path).path
        if path.startswith("/api/") and not self._take_slot():
            return
        if path == "/api/admin/chats":
            if not self._admin_authed():
                self._json(401, {"ok": False, "error": "Нужен админ-ключ."})
                return
            threads = chat_threads()
            self._json(200, {"ok": True, "threads": threads, "count": len(threads)})
            return
        if path == "/api/admin/chat":
            if not self._admin_authed():
                self._json(401, {"ok": False, "error": "Нужен админ-ключ."})
                return
            qs = parse_qs(urlparse(self.path).query)
            ip = (qs.get("ip") or [""])[0].strip()
            if not ip:
                self._json(400, {"ok": False, "error": "Не указан IP."})
                return
            rows = chat_for_ip(ip)
            self._json(200, {"ok": True, "ip": ip, "rows": rows, "count": len(rows)})
            return
        if path == "/api/chat/my":
            ip = self._chat_ip()
            rows = chat_for_ip(ip)
            self._json(200, {"ok": True, "ip": ip,
                             "rows": [{"ts": m["ts"], "role": m.get("role", "user"),
                                       "text": m.get("text", "")} for m in rows]})
            return
        if path == "/api/admin/log":
            if not self._admin_authed():
                self._json(401, {"ok": False, "error": "Нужен админ-ключ."})
                return
            qs = parse_qs(urlparse(self.path).query)
            try:
                limit = int((qs.get("limit") or ["200"])[0])
            except ValueError:
                limit = 200
            rows = read_log(limit)
            self._json(200, {"ok": True, "rows": rows, "count": len(rows),
                             "ready": _admin_ready()})
            return
        if path == "/healthz":
            self._send(200, "ok", "text/plain; charset=utf-8",
                       extra_headers=[("Cache-Control", "no-store")])
            return
        if path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /\n", "text/plain; charset=utf-8")
            return
        page = PAGES.get(path)
        if page:
            if not self._authed():
                self._redirect("/login?next=" + page[2])
                return
            asset = _gzip_asset(page[0])
            if not asset:
                self._send(404, "%s not found" % page[0], "text/plain; charset=utf-8")
                return
            self._send(200, asset[0], page[1],
                       extra_headers=[("Cache-Control", "no-store")], gz=asset[1])
            return
        if path == "/login":
            if self._authed():
                self._redirect("/")
                return
            asset = _gzip_asset("login.html")
            if not asset:
                self._send(500, "login.html not found", "text/plain; charset=utf-8")
                return
            self._send(200, asset[0], "text/html; charset=utf-8",
                       extra_headers=[("Cache-Control", "no-store")], gz=asset[1])
            return
        if path in ("/", "/index.html"):
            if not self._authed():
                self._redirect("/login")
                return
            asset = _gzip_asset("index.html")
            if not asset:
                self._send(500, "index.html not found", "text/plain; charset=utf-8")
                return
            self._send(200, asset[0], "text/html; charset=utf-8",
                       extra_headers=[("Cache-Control", "no-store")], gz=asset[1])
            return
        if path == "/api/health":
            if not self._authed():
                self._json(401, {"ok": False, "error": "Требуется вход."})
                return
            self._json(200, {"ok": True, "service": "dantatool-web",
                            "session_secret": SESSION_SECRET_SOURCE,
                            "history_purge": get_history_purge()})
            return
        if path in ("/api/lookup", "/api/lookup.xml"):
            if not self._authed():
                self._json(401, {"ok": False, "error": "Требуется вход."})
                return
            if not rate_ok(self._client_ip()):
                self._json(429, {"ok": False, "error": "Слишком много запросов, подождите минуту."},
                           extra_headers=[("Retry-After", "60")])
                return
            qs = parse_qs(urlparse(self.path).query)
            want_xml = path.endswith(".xml") or (qs.get("format") or [""])[0].lower() == "xml"
            raw = (qs.get("phone") or [""])[0][:32].strip()
            self._target = raw
            if not raw:
                if want_xml:
                    self._send(400, '<?xml version="1.0" encoding="UTF-8"?>\n<error>номер не указан</error>\n',
                               "application/xml; charset=utf-8")
                else:
                    self._json(400, {"ok": False, "error": "номер не указан"})
                return
            if want_xml:
                self._send(200, phone_lookup_xml(raw), "application/xml; charset=utf-8")
            else:
                self._json(200, phone_lookup(raw))
            return
        asset = STATIC.get(path)
        if asset:
            self._static(asset[0], asset[1])
            return
        self._json(404, {"ok": False, "error": "not found"})

    def _static(self, name, content_type):
        asset = _gzip_asset(name)
        if not asset:
            self._json(404, {"ok": False, "error": "not found"})
            return
        raw, packed, etag = asset
        headers = [("Cache-Control", "public, max-age=3600"), ("ETag", etag)]
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._send(200, raw, content_type, extra_headers=headers, gz=packed)

    def do_POST(self):
        self._started = time.time()
        self._target = ""
        path = urlparse(self.path).path
        if not self._take_slot():
            return
        if path == "/api/admin/login":
            self._handle_admin_login()
            return
        if path == "/api/chat/send":
            ip = self._chat_ip()
            if not chat_ok(ip) or not rate_ok(ip):
                self._json(429, {"ok": False, "error": "Слишком много сообщений. Подождите 10 минут."},
                           extra_headers=[("Retry-After", "600")])
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except Exception:
                length = 0
            if length <= 0 or length > 4096:
                self._json(400, {"ok": False, "error": "Некорректный размер сообщения."})
                return
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                text = str((data or {}).get("text", "")).strip()
            except Exception:
                self._json(400, {"ok": False, "error": "Ожидается JSON."})
                return
            if not text:
                self._json(400, {"ok": False, "error": "Сообщение пустое."})
                return
            entry = chat_add(ip, "user", text)
            self._json(200, {"ok": True, "ts": entry["ts"]})
            return
        if path == "/api/admin/chats/clear":
            if not self._admin_authed():
                self._json(401, {"ok": False, "error": "Нужен админ-ключ."})
                return
            chat_clear()
            self._json(200, {"ok": True, "cleared": True})
            return
        if path == "/api/admin/chat/send":
            if not self._admin_authed():
                self._json(401, {"ok": False, "error": "Нужен админ-ключ."})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except Exception:
                length = 0
            if length <= 0 or length > 4096:
                self._json(400, {"ok": False, "error": "Некорректный размер сообщения."})
                return
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                ip = str((data or {}).get("ip", "")).strip()
                text = str((data or {}).get("text", "")).strip()
            except Exception:
                self._json(400, {"ok": False, "error": "Ожидается JSON."})
                return
            if not ip or not text:
                self._json(400, {"ok": False, "error": "Нужны ip и text."})
                return
            entry = chat_add(ip, "admin", text)
            self._json(200, {"ok": True, "ts": entry["ts"]})
            return
        if path == "/api/admin/purge-history":
            if not self._admin_authed():
                self._json(401, {"ok": False, "error": "Нужен админ-ключ."})
                return
            stamp = set_history_purge()
            self._json(200, {"ok": True, "purge": stamp})
            return
        if path == "/api/admin/clear":
            if not self._admin_authed():
                self._json(401, {"ok": False, "error": "Нужен админ-ключ."})
                return
            clear_log()
            self._json(200, {"ok": True, "cleared": True})
            return
        if path == "/api/admin/logout":
            self._json(200, {"ok": True},
                       extra_headers=[("Set-Cookie", self._admin_clear_cookie())])
            return
        if path == "/api/login":
            self._handle_login()
            return
        if path == "/api/logout":
            self._json(200, {"ok": True}, extra_headers=[("Set-Cookie", self._clear_cookie())])
            return
        if not self._authed():
            self._json(401, {"ok": False, "error": "Требуется вход."})
            return
        client = self._client_ip()
        if not rate_ok(client):
            self._json(429, {"ok": False, "error": "Слишком много запросов, подождите минуту."},
                       extra_headers=[("Retry-After", "60")])
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self._json(413, {"ok": False, "error": "Некорректный размер запроса."})
            return
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            self._json(400, {"ok": False, "error": "Ожидается JSON-объект."})
            return
        data["_client_ip"] = self._client_ip()
        self._target = _target_of(data)
        heavy = path in HEAVY_PATHS
        if heavy:
            if not heavy_ok(client):
                self._json(429, {"ok": False,
                                 "error": "Слишком много тяжёлых проверок за минуту. Подождите."},
                           extra_headers=[("Retry-After", "60")])
                return
            if not _SLOTS.acquire(blocking=False):
                self._json(503, {"ok": False,
                                 "error": "Сервер занят проверками, повторите через пару секунд."},
                           extra_headers=[("Retry-After", "5")])
                return
        try:
            result = handle_api(path, data)
        except KeyError:
            self._json(404, {"ok": False, "error": "Неизвестный метод."})
            return
        except ValueError as e:
            self._json(400, {"ok": False, "error": str(e)})
            return
        except Exception as e:  # noqa: BLE001
            self._json(502, {"ok": False, "error": "%s: %s" % (type(e).__name__, e)})
            return
        finally:
            if heavy:
                _SLOTS.release()
        if isinstance(result, str) and "ValueError" in result and (
                "Не удалось открыть" in result or "Ошибка запроса" in result):
            self._json(400, {"ok": False,
                             "error": "Внутренние и локальные адреса запрещены."})
            return
        payload = {"ok": True}
        if isinstance(result, dict):
            payload.update(result)
        else:
            payload["text"] = result
        self._json(200, payload)


def main():
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "127.0.0.1")
    srv = ThreadingHTTPServer((host, port), Handler)
    print("DantaTool Web on http://%s:%d" % (host, port), flush=True)
    if SESSION_SECRET_SOURCE == "temp":
        print("WARNING: SESSION_SECRET не задан — сессии не переживут перезапуск.", flush=True)
    _start_watchdog()
    srv.serve_forever()


if __name__ == "__main__":
    main()