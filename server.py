# -*- coding: utf-8 -*-
"""DantaTool Web — минимальный HTTP-сервер без внешних фреймворков.

Запуск: python server.py
Порт: переменная окружения PORT (по умолчанию 8000).
"""
import ipaddress
import json
import os
import socket
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin, urlparse

import requests as _real_requests

import contacts
import core

BASE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(BASE, "index.html")
MAX_BODY = 20000
RATE_LIMIT = 40
RATE_WINDOW = 60.0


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


def rate_ok(ip):
    now = time.time()
    with _RATE_LOCK:
        q = _RATE[ip]
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return False
        q.append(now)
        return True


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
        "Валиден:   %s" % ("да" if r.get("valid") else "НЕТ"),
    ]
    if r.get("warnings"):
        lines.append("")
        lines.append("Замечания:")
        lines.extend("  ! " + w for w in r["warnings"])
    lines += ["", "IP по номеру не определяется: номер и IP не связаны."]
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


def handle_api(path, data):
    if path == "/api/phone":
        return phone_text(contacts.parse_phone(str(data.get("q", ""))[:40]))
    if path == "/api/email":
        return email_text(contacts.validate_email(str(data.get("q", ""))[:254],
                                                  timeout=8.0))
    if path == "/api/ip":
        return ip_text(core.analyze_ip(str(data.get("q", ""))[:80],
                                       online=bool(data.get("online", True)),
                                       timeout=10.0))
    if path == "/api/dns":
        domain = str(data.get("domain", ""))[:253]
        mode = data.get("mode", "one")
        if mode == "all":
            return core.dns_lookup(domain, timeout=8.0)
        rtype = str(data.get("type", "A")).upper()[:12]
        return core.dns_query(domain, rtype, timeout=8.0)
    if path == "/api/whois":
        domain = str(data.get("domain", ""))[:253]
        raw = core.whois_query(domain, timeout=10.0, limit=2500)
        return core.whois_summary(raw) + "\n\n--- сырой ответ ---\n" + raw
    if path == "/api/http":
        return core.http_headers(str(data.get("url", ""))[:500], timeout=10.0)
    if path == "/api/tls":
        return core.tls_info(str(data.get("host", ""))[:253], timeout=10.0)
    if path == "/api/subdomains":
        return core.crtsh_subdomains(str(data.get("domain", ""))[:253], timeout=30.0)
    if path == "/api/mail":
        return core.mail_policy(str(data.get("domain", ""))[:253], timeout=8.0)
    if path == "/api/prop":
        return core.dns_propagation(str(data.get("domain", ""))[:253], timeout=8.0)
    if path == "/api/tech":
        return core.site_tech(str(data.get("url", ""))[:500], timeout=10.0)
    if path == "/api/owner":
        return core.site_owner(str(data.get("url", ""))[:500], timeout=12.0)
    if path == "/api/security":
        return core.security_audit(str(data.get("url", ""))[:500], timeout=12.0)
    raise KeyError(path)


class Handler(BaseHTTPRequestHandler):
    server_version = "DantaToolWeb/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, content_type="application/json; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, status, obj):
        self._send(status, json.dumps(obj, ensure_ascii=False))

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            try:
                with open(INDEX, "rb") as f:
                    body = f.read()
            except Exception:
                self._send(500, "index.html not found", "text/plain; charset=utf-8")
                return
            self._send(200, body, "text/html; charset=utf-8")
            return
        if path == "/api/health":
            self._json(200, {"ok": True, "service": "dantatool-web"})
            return
        if path == "/favicon.ico":
            self._send(204, b"")
            return
        self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        client = self.client_address[0]
        if not rate_ok(client):
            self._json(429, {"ok": False, "error": "Слишком много запросов, подождите минуту."})
            return
        path = urlparse(self.path).path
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
        try:
            text = handle_api(path, data)
        except KeyError:
            self._json(404, {"ok": False, "error": "Неизвестный метод."})
            return
        except ValueError as e:
            self._json(400, {"ok": False, "error": str(e)})
            return
        except Exception as e:  # noqa: BLE001
            self._json(502, {"ok": False, "error": "%s: %s" % (type(e).__name__, e)})
            return
        if isinstance(text, str) and "ValueError" in text and (
                "Не удалось открыть" in text or "Ошибка запроса" in text):
            self._json(400, {"ok": False,
                             "error": "Внутренние и локальные адреса запрещены."})
            return
        self._json(200, {"ok": True, "text": text})


def main():
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "127.0.0.1")
    srv = ThreadingHTTPServer((host, port), Handler)
    print("DantaTool Web on http://%s:%d" % (host, port), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()