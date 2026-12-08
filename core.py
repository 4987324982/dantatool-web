# -*- coding: utf-8 -*-
"""DantaTool 2.0 — ядро. Все сетевые/аналитические операции выделены в чистые
функции (без привязки к tkinter), чтобы их можно было протестировать и переиспользовать.
"""
import base64
import hashlib
import html
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import string
import struct
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import quote, unquote, urlparse, urlencode, parse_qs

from data import OPERATORS, CITY_CODES, IP_GEO

try:
    import requests
except Exception:  # pragma: no cover
    requests = None
try:
    import dns.resolver
    import dns.reversename
    _HAVE_DNS = True
except Exception:  # pragma: no cover
    _HAVE_DNS = False
try:
    import whois as pywhois
    _HAVE_WHOIS = True
except Exception:  # pragma: no cover
    _HAVE_WHOIS = False

DEFAULT_TIMEOUT = 6.0


# ---------------------------------------------------------------- phone ----
def _digits(raw):
    return re.sub(r"\D", "", raw or "")


def _format_ru(digits):
    if len(digits) == 11 and digits[0] == "7":
        return "+7 (%s) %s-%s-%s" % (digits[1:4], digits[4:7], digits[7:9], digits[9:11])
    if len(digits) == 11 and digits[0] == "8":
        return "8 (%s) %s-%s-%s" % (digits[1:4], digits[4:7], digits[7:9], digits[9:11])
    return digits


def analyze_phone(raw):
    """Возвращает словарь с разбором телефонного номера."""
    digits = _digits(raw)
    if not digits:
        return {"ok": False, "error": "Номер пустой"}
    res = {
        "ok": True,
        "raw": raw,
        "digits": digits,
        "country": "Россия (код +7)",
        "country_code": "+7",
        "operator": None,
        "city": None,
        "kind": None,
        "formatted": digits,
        "normalized": digits,
        "warnings": [],
    }
    # международный формат
    if digits.startswith("7") and len(digits) == 11:
        res["normalized"] = "7" + digits[1:]
        res["formatted"] = _format_ru(digits)
    elif digits.startswith("8") and len(digits) == 11:
        res["normalized"] = "7" + digits[1:]
        res["formatted"] = _format_ru(digits)
    elif digits.startswith("9") and len(digits) == 10:
        res["normalized"] = "7" + digits
        res["formatted"] = _format_ru("7" + digits)
    elif digits.startswith("7") and len(digits) == 10:
        res["normalized"] = "7" + digits
        res["formatted"] = _format_ru("7" + digits)
    else:
        res["ok"] = False
        res["error"] = "Нужно 10–11 цифр (например +7 900 123-45-67)."
        return res

    if res["normalized"][:2] == "77":
        res["warnings"].append("Серия 77 может относиться к Казахстану (+7 70x/77x), а не РФ.")
    code = res["normalized"][1:4]
    res["code"] = code
    if code in OPERATORS:
        res["operator"] = OPERATORS[code]
    if code in CITY_CODES:
        res["city"] = CITY_CODES[code]
        res["kind"] = "Городской / сервисный"
    elif res["operator"]:
        res["kind"] = "Мобильный (РФ)"
    else:
        res["warnings"].append("Код %s не найден в офлайн-базе." % code)
    if code == "800":
        res["region"] = None
        res["region_note"] = "сервисный номер, город не определяется"
    elif code in CITY_CODES:
        res["region"] = CITY_CODES[code].replace(" (городской)", "")
        res["region_note"] = "определено по коду города"
    elif code.startswith("9"):
        res["region"] = None
        res["region_note"] = "мобильные коды в РФ федеральные: регион по коду не определяется"
    else:
        res["region"] = None
        res["region_note"] = "код не найден в офлайн-базе городов"
    if res.get("kind") == "Мобильный (РФ)":
        res["warnings"].append(
            "Оператор определён по коду; после переноса номера (MNP) может отличаться")
    elif res.get("region"):
        res["warnings"].append(
            "Город определён по коду зоны; внутри зоны возможны другие населённые пункты")
    return res


# ---------------------------------------------------------------- ip -------
_IP_TABLE = []
for _a, _b, _g in IP_GEO:
    try:
        _IP_TABLE.append((int(ipaddress.IPv4Address(_a)), int(ipaddress.IPv4Address(_b)), _g))
    except Exception:
        pass


def geo_offline(ip_int):
    for a, b, g in _IP_TABLE:
        if a <= ip_int <= b:
            return g
    return None


def classify_ip(ip_obj):
    ip_int = int(ip_obj)
    kind = {
        ip_obj.is_private: "Частный (локальный)",
        ip_obj.is_loopback: "Loopback (127.0.0.0/8)",
        ip_obj.is_link_local: "Link-local (169.254.0.0/16)",
        ip_obj.is_multicast: "Мультикаст",
        ip_obj.is_reserved: "Зарезервированный",
        ip_obj.is_unspecified: "Неопределённый (0.0.0.0)",
    }
    # специальные диапазоны, которые stdlib не покрывает отдельно
    if ip_int in range(0x64400000, 0x647FFFFF):
        kind[None] = "CGNAT (100.64.0.0/10)"
    if ip_int in range(0xC6120000, 0xC613FFFF):
        kind[None] = "Документальный (192.0.2.0/24)"
    if ip_int in range(0xC6336400, 0xC63364FF):
        kind[None] = "Тест 6to4 (192.88.99.0/24)"
    if ip_int in range(0xC6F00000, 0xC6FFFFFF):
        kind[None] = "Тестовый (198.18.0.0/15)"
    if ip_int in range(0xC0000200, 0xC00002FF):
        kind[None] = "Документальный (198.51.100.0/24)"
    if ip_int in range(0xC0000001, 0xC0000002):
        kind[None] = "Документальный (203.0.113.0/24)"
    if ip_int == 0xFFFFFFFF:
        kind[None] = "Ограниченное вещание (255.255.255.255)"
    for k, v in kind.items():
        if k:
            return v
    return "Публичный"


def _geo_ipwho(ip_str, timeout):
    r = requests.get("https://ipwho.is/%s" % ip_str, timeout=timeout)
    if r.status_code != 200:
        return None, "HTTP %s" % r.status_code
    j = r.json()
    if not j.get("success"):
        return None, j.get("message") or "нет данных"
    return j, None


def _geo_freeipapi(ip_str, timeout):
    r = requests.get("https://freeipapi.com/api/json/%s" % ip_str, timeout=timeout)
    if r.status_code != 200:
        return None, "HTTP %s" % r.status_code
    j = r.json()
    if not j.get("countryCode"):
        return None, "нет данных"
    org = j.get("asnOrganization")
    return {
        "city": j.get("cityName"),
        "region": j.get("regionName"),
        "country": j.get("countryName"),
        "country_code": j.get("countryCode"),
        "continent": j.get("continent"),
        "latitude": j.get("latitude"),
        "longitude": j.get("longitude"),
        "isp": org,
        "org": org,
        "connection": {"org": org, "asn": j.get("asn")},
        "security": {"proxy": bool(j.get("isProxy"))},
    }, None


def _geo_iplocation(ip_str, timeout):
    r = requests.get("https://api.iplocation.net/?ip=%s" % ip_str, timeout=timeout)
    if r.status_code != 200:
        return None, "HTTP %s" % r.status_code
    j = r.json()
    if not j.get("country_code2"):
        return None, "нет данных"
    return {
        "country": j.get("country_name"),
        "country_code": j.get("country_code2"),
        "isp": j.get("isp"),
        "org": j.get("isp"),
    }, None


def _online_geo(ip_str, timeout=DEFAULT_TIMEOUT):
    if requests is None:
        return None, "Модуль requests недоступен"
    errors = []
    for name, fn in (("ipwho.is", _geo_ipwho),
                     ("freeipapi.com", _geo_freeipapi),
                     ("iplocation.net", _geo_iplocation)):
        try:
            data, err = fn(ip_str, timeout)
        except Exception as e:  # noqa: BLE001
            data, err = None, "сеть: %s" % type(e).__name__
        if data:
            data["_provider"] = name
            return data, None
        if err:
            errors.append("%s: %s" % (name, err))
    return None, "; ".join(errors) or "нет данных"


def _ptr(ip_str, timeout=DEFAULT_TIMEOUT):
    if not _HAVE_DNS:
        return None
    try:
        rr = dns.reversename.from_address(ip_str)
        ans = dns.resolver.resolve(rr, "PTR", lifetime=timeout)
        return str(ans[0]).rstrip(".")
    except Exception:
        return None


def _ip_whois(ip_str, timeout=DEFAULT_TIMEOUT):
    return whois_query(ip_str, timeout=timeout, limit=900)


def _risk_from_isp(isp, org, j):
    text = " ".join([str(isp or ""), str(org or "")]).lower()
    hints = {
        "hosting/датацентр": [
            "amazon", "aws", "google cloud", "azure", "digitalocean", "ovh", "hetzner",
            "linode", "vultr", "contabo", "scaleway", "hosting", "datacenter", "colo",
            "server", "cloudflare", "leaseweb", "g-core", "timeweb", "reg.ru", "selectel",
        ],
        "vpn/proxy": ["vpn", "proxy", "flare", "tor exit", "exitnode", "nat"],
    }
    for label, keys in hints.items():
        if any(k in text for k in keys):
            return label
    if j:
        sec = j.get("security")
        if isinstance(sec, dict):
            if sec.get("proxy") or sec.get("vpn") or sec.get("tor"):
                return "vpn/proxy"
        for field in ("connection", "org", "isp"):
            v = str(j.get(field) or "").lower()
            if "proxy" in v or "vpn" in v:
                return "vpn/proxy"
    return "Обычный (домашний/мобильный провайдер)"


def analyze_ip(ip_str, online=True, timeout=DEFAULT_TIMEOUT):
    """Возвращает подробное досье по IP (IPv4/IPv6)."""
    res = {"ip": ip_str, "ok": False, "sections": {}}
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except Exception:
        res["error"] = "Некорректный IP-адрес."
        return res
    res["ok"] = True
    ip_int = int(ip_obj)
    s = res["sections"]
    s["Тип"] = classify_ip(ip_obj)
    s["Версия"] = "IPv6" if ip_obj.version == 6 else "IPv4"
    offline = geo_offline(ip_int)
    if offline:
        s["Гео (офлайн, примерно)"] = offline
    s["Обратный DNS (PTR)"] = _ptr(ip_str) or "не найден"
    if online and ip_obj.version == 4:
        j, err = _online_geo(ip_str, timeout)
        if j:
            loc = ", ".join(x for x in [j.get("city"), j.get("region"), j.get("country")] if x)
            provider = j.get("_provider")
            s["Гео (онлайн)"] = (loc or "нет данных") + (" · %s" % provider if provider else "")
            s["Страна"] = "%s — %s" % (j.get("country_code") or "—", j.get("country") or "—")
            if j.get("continent"):
                s["Континент"] = j.get("continent")
            conn = j.get("connection") or {}
            s["Провайдер (ISP)"] = j.get("isp") or conn.get("org") or "—"
            if j.get("org"):
                s["Организация"] = j.get("org")
            if conn.get("asn"):
                s["ASN"] = conn.get("asn")
            if conn.get("org"):
                s["AS-имя"] = conn.get("org")
            tz = (j.get("timezone") or {}).get("id")
            offset = (j.get("timezone") or {}).get("offset")
            if tz:
                s["Часовой пояс"] = "%s (UTC %s)" % (tz, offset) if offset is not None else tz
            if j.get("latitude") is not None and j.get("longitude") is not None:
                s["Координаты"] = "%s, %s" % (j.get("latitude"), j.get("longitude"))
            if tz and isinstance(offset, (int, float)):
                local = time.gmtime(time.time() + offset)
                s["Местное время"] = "%s (%s)" % (time.strftime("%H:%M", local), tz)
            s["Риск прокси/VPN"] = _risk_from_isp(j.get("isp") or conn.get("org"), j.get("org"), j)
        elif err:
            s["Онлайн-гео"] = "ошибка: %s" % err
    s["Whois"] = _ip_whois(ip_str, timeout)
    return res


def whois_query(target, server="whois.iana.org", port=43, timeout=DEFAULT_TIMEOUT, limit=1500):
    """Простой WHOIS-клиент по порту 43 с таймаутом и реферальными серверами."""
    def _ask(srv, q):
        try:
            with socket.create_connection((srv, port), timeout=timeout) as sock:
                sock.sendall((q + "\r\n").encode("latin-1", "replace"))
                sock.settimeout(timeout)
                buf = []
                while True:
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf.append(chunk.decode("latin-1", "replace"))
                    if sum(len(b) for b in buf) > 120000:
                        break
                return "".join(buf)
        except Exception:
            return None
    text = _ask(server, target)
    ref = None
    if text:
        m = re.search(r"refer:\s*(\S+)", text, re.I)
        ref = m.group(1) if m else None
    if ref and ref != server and ref.lower() not in ("whois.iana.org", "whois.arin.net"):
        t2 = _ask(ref.strip(), target)
        if t2:
            text = t2
    if not text:
        return "Whois недоступен (нет ответа по порту 43)."
    # чистим и убираем дубли
    lines = []
    seen = set()
    for ln in text.splitlines():
        key = ln.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        lines.append(ln)
    out = "\n".join(lines)
    return out if len(out) <= limit else out[:limit] + "\n… (обрезано)"


# ---------------------------------------------------------------- dns ------
DNS_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV"]


def dns_lookup(domain, rtypes=None, timeout=DEFAULT_TIMEOUT):
    if not _HAVE_DNS:
        return "Библиотека dnspython не установлена."
    if not re.match(r"^[A-Za-z0-9.\-]+\.[A-Za-z]{1,63}$", domain):
        return "Некорректное имя домена."
    rtypes = rtypes or DNS_TYPES
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    lines = []
    for rt in rtypes:
        try:
            ans = resolver.resolve(domain, rt)
            vals = [str(x) for x in ans]
            lines.append("[%s]" % rt)
            lines.extend("   " + v for v in vals[:12])
            if len(vals) > 12:
                lines.append("   … ещё %d записей" % (len(vals) - 12))
        except dns.resolver.NoAnswer:
            if rt in ("A", "AAAA"):
                lines.append("[%s] — нет записей" % rt)
        except dns.resolver.NXDOMAIN:
            return "NXDOMAIN: домен не существует."
        except dns.resolver.NoNameservers:
            return "Ошибка DNS: не отвечают NS-серверы (проверьте интернет)."
        except Exception as e:
            if rt in ("A", "AAAA"):
                lines.append("[%s] ошибка: %s" % (rt, type(e).__name__))
    return "\n".join(lines) or "(пусто)"


DOH_ENDPOINTS = [
    ("Google", "https://dns.google/resolve"),
    ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
]


def dns_propagation(domain, timeout=8.0):
    """Сравнивает A/AAAA у Google, Cloudflare и системного резолвера."""
    if requests is None:
        return "Модуль requests недоступен."
    if not re.match(r"^[A-Za-z0-9.\-]+\.[A-Za-z]{1,63}$", domain):
        return "Некорректное имя домена."
    lines = []
    for rt, code in (("A", 1), ("AAAA", 28)):
        per = {}
        for name, url in DOH_ENDPOINTS:
            try:
                r = requests.get(url, params={"name": domain, "type": rt},
                                 headers={"Accept": "application/dns-json"},
                                 timeout=timeout)
                j = r.json()
                ans = sorted({a.get("data") for a in j.get("Answer", [])
                              if a.get("type") == code and a.get("data")})
                per[name] = ans or ["—"]
            except Exception as e:
                per[name] = ["ошибка (%s)" % type(e).__name__]
        try:
            ans = dns.resolver.resolve(domain, rt, lifetime=timeout)
            per["Системный"] = sorted({str(x).rstrip(".") for x in ans})
        except Exception:
            per["Системный"] = ["—"]
        lines.append("[%s]" % rt)
        for name, values in per.items():
            lines.append("  %-11s %s" % (name, ", ".join(values)))
        good = [tuple(v) for v in per.values() if v and not v[0].startswith(("—", "ошибка"))]
        if len(set(good)) <= 1:
            verdict = "согласовано"
        else:
            verdict = "ответы различаются (часто это CDN/геобалансировка; сверьте TTL)"
        lines.append("  Итог: %s" % verdict)
        lines.append("")
    return "\n".join(lines).rstrip()


_TECH_SIGNATURES = [
    ("WordPress", ["wp-content", "wp-includes", "/wp-json", "wordpress"]),
    ("1C-Bitrix", ["bitrix", "/bitrix/", "bx-"]),
    ("Joomla", ["joomla", "/media/system/js/"]),
    ("Drupal", ["drupal", "sites/default/files"]),
    ("React", ["__next_data__", "_next/static", "react-dom", "data-reactroot"]),
    ("Next.js", ["__next_data__", "_next/static", "x-nextjs"]),
    ("Vue", ["vue.js", "vue.min.js", "data-v-", "__vue__"]),
    ("Angular", ["ng-version", "angular.min.js", "ng-app"]),
    ("jQuery", ["jquery.min.js", "jquery.js", "jquery-"]),
    ("Bootstrap", ["bootstrap.min.css", "bootstrap.css", "bootstrap.bundle"]),
    ("Cloudflare", ["cf-ray", "__cf_bm", "cf-cache-status"]),
    ("Nginx", ["nginx"]),
    ("Apache", ["apache"]),
    ("PHP", ["phpsessid", "x-powered-by: php"]),
    ("Laravel", ["laravel_session", "xsrf-token"]),
    ("Django", ["csrftoken", "django"]),
    ("Google Analytics", ["gtag(", "googletagmanager.com/gtag"]),
    ("Яндекс.Метрика", ["mc.yandex.ru/metrika", "ym("]),
]


def site_tech(url, timeout=8.0):
    """Эвристическое определение технологий по заголовкам, cookies и HTML."""
    if requests is None:
        return "Модуль requests недоступен."
    if "://" not in url:
        url = "https://" + url
    try:
        r = _fetch(url, timeout)
    except Exception as e:
        return "Ошибка запроса: %s" % type(e).__name__
    headers = {k.lower(): v for k, v in r.headers.items()}
    cookies = " ".join(c.name.lower() for c in r.cookies)
    html = r.text[:300000].lower()
    haystack = " ".join([
        " ".join("%s: %s" % (k, v) for k, v in headers.items()),
        cookies, html,
    ]).lower()
    lines = ["URL: %s" % r.url,
             "Сервер: %s" % headers.get("server", "—"),
             "X-Powered-By: %s" % headers.get("x-powered-by", "—"),
             "CDN/прокси: %s" % (headers.get("cf-ray") and "Cloudflare" or
                                 (headers.get("x-cache") and "кэш-прокси" or "—")),
             ""]
    found = []
    for name, needles in _TECH_SIGNATURES:
        hit = next((n for n in needles if n in haystack), None)
        if hit:
            found.append((name, hit))
    if found:
        lines.append("Сигнатуры (%d):" % len(found))
        for name, hit in found:
            lines.append("  [+] %-18s (%s)" % (name, hit))
    else:
        lines.append("Явных сигнатур не найдено.")
    lines.append("")
    lines.append("Это эвристика по публичным признакам, а не точная инвентаризация.")
    return "\n".join(lines)


# ---------------------------------------------------------------- tls/HTTP -
def _peer_cert_pem(host, port=443, timeout=DEFAULT_TIMEOUT):
    """Читает сертификат с SNI (в отличие от ssl.get_server_certificate)."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as sock:
                der = sock.getpeercert(True)
        return ssl.DER_cert_to_PEM_cert(der) if der else None
    except Exception:
        return None


def tls_verify(host, port=443, timeout=8.0):
    """Проверка цепочки и имени хоста системным хранилищем.
    Возвращает (True|False|None, сообщение)."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as sock:
                sock.getpeercert()
        return True, None
    except ssl.SSLCertVerificationError as e:
        return False, getattr(e, "verify_message", str(e))
    except Exception as e:
        return None, type(e).__name__


def _cert_field_parts(cert, field, key):
    """Вытащить значения (поле `key`) из секции `field` разобранного сертификата."""
    out = []
    for group in cert.get(field, ()) or ():
        for k, v in group:
            if k == key:
                out.append(v)
    return out


def tls_info(host, port=443, timeout=DEFAULT_TIMEOUT):
    lines = ["Имя сервера (SNI): %s:%s" % (host, port)]
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as sock:
                lines.append("Версия TLS: %s" % sock.version())
                c = sock.cipher()
                lines.append("Шифр: %s" % (c[0] if c else "—"))
    except socket.timeout:
        return "Таймаут соединения с %s:%s" % (host, port)
    except Exception as e:
        return "TLS ошибка (%s): %s" % (host, type(e).__name__)
    pem = _peer_cert_pem(host, port, timeout)
    if not pem:
        lines.append("Сертификат не получен (SNI/рукопожатие).")
        return "\n".join(lines)
    try:
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        cert = ssl._ssl._test_decode_cert(path)
        try:
            os.unlink(path)
        except Exception:
            pass
    except Exception:
        lines.append("Не удалось разобрать сертификат (PEM получен).")
        return "\n".join(lines)
    cn = _cert_field_parts(cert, "subject", "commonName")
    org = _cert_field_parts(cert, "issuer", "organizationName")
    sans = [v for t, v in (cert.get("subjectAltName") or ()) if t == "DNS"]
    lines.append("Владелец (CN): %s" % (cn[0] if cn else "—"))
    lines.append("Издатель: %s" % (org[0] if org else "—"))
    lines.append("Действителен с: %s" % cert.get("notBefore", "—"))
    lines.append("Действителен до: %s" % cert.get("notAfter", "—"))
    lines.append("Серийный номер: %s" % cert.get("serialNumber", "—"))
    if sans:
        lines.append("SAN: %s" % (", ".join(sans[:20])))
    return "\n".join(lines)


def http_headers(url, timeout=DEFAULT_TIMEOUT):
    if requests is None:
        return "Модуль requests недоступен."
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True,
                         headers={"User-Agent": "DantaTool/2.0"})
        lines = []
        lines.append("URL: %s" % r.url)
        lines.append("HTTP-статус: %d %s" % (r.status_code, r.reason))
        if r.history:
            lines.append("Редиректы:")
            for h in r.history:
                lines.append("  %d %s -> %s" % (h.status_code, h.url,
                                                 h.headers.get("Location", "—")))
        lines.append("Кодировка: %s" % r.encoding)
        lines.append("Размер тела: %s Б" % len(r.content))
        lines.append("")
        lines.append("Заголовки:")
        for k, v in r.headers.items():
            lines.append("  %s: %s" % (k, v))
        return "\n".join(lines)
    except Exception as e:
        return "Ошибка запроса: %s" % type(e).__name__


# ---------------------------------------------------------------- network ---
COMMON_PORTS = [(21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"), (53, "DNS"),
                (80, "HTTP"), (110, "POP3"), (143, "IMAP"), (443, "HTTPS"),
                (465, "SMTPS"), (587, "SMTP-sub"), (993, "IMAPS"), (995, "POP3S"),
                (3306, "MySQL"), (3389, "RDP"), (5432, "PostgreSQL"), (6379, "Redis"),
                (8080, "HTTP-alt"), (8443, "HTTPS-alt")]


def scan_port(host, port, timeout=2.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _scan_port_banner(host, port, timeout=1.5):
    """Проверяет порт и пытается прочитать баннер (без TLS-расшифровки)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(0.7)
            banner = ""
            if port in (80, 8000, 8080, 8888):
                try:
                    s.sendall(("HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n" % host).encode())
                    data = s.recv(256)
                    lines = data.decode("latin-1", "replace").splitlines()
                    banner = lines[0] if lines else ""
                except Exception:
                    pass
            elif port not in (443, 8443, 465, 993, 995):
                try:
                    data = s.recv(128)
                    if data:
                        banner = data.decode("latin-1", "replace").splitlines()[0].strip()
                except Exception:
                    pass
            return True, banner[:120]
    except Exception:
        return False, ""


def port_scan(host, ports=None, timeout=1.5):
    """Параллельный TCP-скан. Возвращает [(порт, баннер), ...]."""
    ports = ports or [p for p, _ in COMMON_PORTS]
    results = []
    if not ports:
        return results
    workers = min(32, max(1, len(ports)))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(_scan_port_banner, host, p, timeout): p for p in ports}
        for fut in as_completed(futures):
            ok, banner = fut.result()
            if ok:
                results.append((futures[fut], banner))
    return sorted(results)


def _console_text(data):
    if not data:
        return ""
    encs = ("cp866", "utf-8", "cp1251") if os.name == "nt" else ("utf-8", "cp1251")
    for enc in encs:
        try:
            return data.decode(enc)
        except Exception:
            continue
    return data.decode("utf-8", "replace")


def ping_host(host, count=4, timeout=8):
    if os.name == "nt":
        cmd = ["ping", "-n", str(count), host]
    else:
        cmd = ["ping", "-c", str(count), "-W", "2", host]
    try:
        res = subprocess.run(cmd, capture_output=True, timeout=timeout,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = _console_text(res.stdout) or _console_text(res.stderr)
    except Exception as e:
        return "Ошибка ping: %s" % type(e).__name__
    lines = []
    for ln in out.splitlines():
        s = ln.strip()
        if not s:
            continue
        if re.search(r"time[=<]|TTL|TTL=|ttl=|Среднее|Average|packets|Передан|Распакет|Потеряно|потеря", s, re.I):
            lines.append(s)
    loss = re.search(r"\((\d+)%\s+(?:loss|потерь)", out, re.I) or \
        re.search(r"(\d+)%\s+packet loss", out, re.I)
    ttl = re.search(r"TTL[=:\s]+(\d+)|ttl=(\d+)", out, re.I)
    total = []
    if "Пингуется" in out or re.search(r"Pinging|ОБМЕН|Reply|bytes from", out, re.I):
        total.append("Узел отвечает на ICMP (ping)")
    if loss:
        total.append("Потери: %s%%" % loss.group(1))
    if ttl:
        total.append("TTL: %s" % (ttl.group(1) or ttl.group(2)))
    return "\n".join(total or lines or [out.strip()[:300]])


def subnet_info(cidr):
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except Exception as e:
        return "Некорректный CIDR: %s" % e
    hosts = list(net.hosts()) if net.version == 4 else None
    lines = []
    lines.append("Сеть: %s" % net)
    lines.append("Маска: %s/%s" % (net.netmask, net.prefixlen))
    if net.version == 4:
        wc = ".".join(str(255 - int(oct)) for oct in net.netmask.packed)
        lines.append("Wildcard: %s" % wc)
        lines.append("Широковещательный: %s" % net.broadcast_address)
        if hosts:
            lines.append("Первый адрес: %s" % hosts[0])
            lines.append("Последний адрес: %s" % hosts[-1])
        lines.append("Всего адресов: %s" % net.num_addresses)
        if net.num_addresses > 2:
            lines.append("Используемых хостов: %d" % (net.num_addresses - 2))
        lines.append("Класс: %s" % _class_of(net.network_address))
    else:
        lines.append("Всего адресов: %s" % net.num_addresses)
    return "\n".join(lines)


def _class_of(ip):
    n = int(ip)
    if n < 0x80000000:
        return "A"
    if n < 0xC0000000:
        return "B"
    if n < 0xE0000000:
        return "C"
    if n < 0xF0000000:
        return "D (multicast)"
    return "E (reserved)"


def local_info():
    lines = []
    lines.append("Имя хоста: %s" % socket.gethostname())
    lines.append("MAC (uuid.getnode): %s" % ":".join(("%012X" % _host_mac())[i:i+2] for i in range(0, 12, 2)))
    try:
        lines.append("Локальный IPv4: %s" % socket.gethostbyname(socket.gethostname()))
    except Exception:
        pass
    lines.append("")
    lines.append("Интерфейсы (getaddrinfo AF_UNSPEC):")
    seen = set()
    for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
        addr = info[4][0]
        if addr not in seen and not addr.startswith("127."):
            seen.add(addr)
            lines.append("  IPv4: %s" % addr)
    return "\n".join(lines)


def local_config(timeout=15):
    """Полный вывод ipconfig /all (адаптеры, шлюзы, DNS, MAC)."""
    try:
        res = subprocess.run(["ipconfig", "/all"], capture_output=True, timeout=timeout,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        text = _console_text(res.stdout) or _console_text(res.stderr)
        text = text.strip()
        return text[:12000] if text else "Пустой ответ ipconfig."
    except Exception as e:
        return "Ошибка ipconfig: %s" % type(e).__name__


def _process_map(timeout=10):
    try:
        res = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True,
                             timeout=timeout,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        text = _console_text(res.stdout)
    except Exception:
        return {}
    procs = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 2 and parts[1].isdigit():
            procs[parts[1]] = parts[0]
    return procs


def listening_ports(timeout=15):
    """Локальные TCP-порты в состоянии LISTEN с именами процессов."""
    try:
        res = subprocess.run(["netstat", "-ano"], capture_output=True, timeout=timeout,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        text = _console_text(res.stdout)
    except Exception as e:
        return "Ошибка netstat: %s" % type(e).__name__
    procs = _process_map(timeout)
    seen = set()
    rows = []
    for line in text.splitlines():
        low = line.lower()
        if "listen" not in low and "прослуш" not in low:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        proto, local, pid = parts[0].upper(), parts[1], parts[-1]
        if not pid.isdigit():
            continue
        key = (proto, local, pid)
        if key in seen:
            continue
        seen.add(key)
        rows.append((proto, local, pid, procs.get(pid, "?")))
    rows.sort(key=lambda r: r[1])
    lines = ["Слушающие порты (%d):" % len(rows), ""]
    if rows:
        for proto, local, pid, name in rows[:300]:
            lines.append("  %-4s %-24s PID %-7s %s" % (proto, local, pid, name))
    else:
        lines.append("  не найдено")
    return "\n".join(lines)


def _host_mac():
    try:
        import uuid
        return int(uuid.getnode())
    except Exception:
        return 0


def public_ip(timeout=DEFAULT_TIMEOUT):
    if requests is None:
        return None
    for url in ("https://api.ipify.org", "https://ipwho.is/"):
        try:
            r = requests.get(url, timeout=timeout)
            if url.endswith("ipwho.is/"):
                return r.json().get("ip")
            return r.text.strip()
        except Exception:
            continue
    return None


# ---------------------------------------------------------------- hashing ---
HASH_ALGOS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")


def hash_file(path):
    res = {}
    try:
        size = os.path.getsize(path)
        hashers = {a: hashlib.new(a) for a in HASH_ALGOS}
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                for h in hashers.values():
                    h.update(chunk)
        for a, h in hashers.items():
            res[a] = h.hexdigest()
        res["size"] = size
        return res
    except Exception as e:
        return {"error": "%s" % type(e).__name__}


_FILE_SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "PNG-изображение", "image/png"),
    (b"\xff\xd8\xff", "JPEG-изображение", "image/jpeg"),
    (b"GIF87a", "GIF-изображение", "image/gif"),
    (b"GIF89a", "GIF-изображение", "image/gif"),
    (b"%PDF-", "PDF-документ", "application/pdf"),
    (b"PK\x03\x04", "ZIP-архив / Office", "application/zip"),
    (b"Rar!\x1a\x07", "RAR-архив", "application/vnd.rar"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip архив", "application/x-7z-compressed"),
    (b"MZ", "Windows PE/EXE", "application/vnd.microsoft.portable-executable"),
    (b"\x7fELF", "ELF-бинарник", "application/x-elf"),
    (b"SQLite format 3\x00", "SQLite база", "application/vnd.sqlite3"),
    (b"\x1f\x8b", "GZIP-сжатие", "application/gzip"),
    (b"ID3", "MP3-аудио", "audio/mpeg"),
    (b"OggS", "OGG-медиа", "application/ogg"),
    (b"RIFF", "RIFF (WAV/AVI)", "application/octet-stream"),
    (b"%!PS", "PostScript", "application/postscript"),
    (b"{\\rtf", "RTF-документ", "application/rtf"),
    (b"\x00\x00\x01\x00", "ICO-иконка", "image/x-icon"),
    (b"BM", "BMP-изображение", "image/bmp"),
]


def file_type(path):
    """Тип по сигнатуре и энтропия первых 8 КБ."""
    try:
        with open(path, "rb") as f:
            head = f.read(8192)
    except Exception:
        return {"name": "недоступен", "mime": "", "entropy": 0.0, "magic": ""}
    name, mime = "Двоичные данные", "application/octet-stream"
    for magic, n, m in _FILE_SIGNATURES:
        if head.startswith(magic):
            name, mime = n, m
            break
    else:
        if head:
            is_text = False
            if head.startswith(b"\xef\xbb\xbf"):
                is_text = True
            else:
                try:
                    head.decode("utf-8")
                    is_text = True
                except Exception:
                    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
                    is_text = printable / len(head) > 0.9
            if is_text:
                name, mime = "Текст", "text/plain"
    counts = [0] * 256
    for b in head:
        counts[b] += 1
    entropy = 0.0
    total = len(head)
    if total:
        for c in counts:
            if c:
                p = c / total
                entropy -= p * math.log2(p)
    return {"name": name, "mime": mime, "entropy": entropy, "magic": head[:8].hex()}


def hash_text(text, algo="sha256"):
    try:
        h = hashlib.new(algo)
        h.update(text.encode("utf-8"))
        return h.hexdigest()
    except Exception as e:
        return "Ошибка: %s" % e


# ---------------------------------------------------------------- password --
_COMMON_PW = {
    "123456", "password", "123456789", "qwerty", "12345", "1234", "111111",
    "12345678", "dragon", "123123", "baseball", "abc123", "football", "monkey",
    "letmein", "696969", "shadow", "master", "666666", "qwertyuiop", "123321",
}


def _pw_classes(pw):
    checks = [
        (bool(re.search(r"[a-z]", pw)), "строчные (a-z)"),
        (bool(re.search(r"[A-Z]", pw)), "заглавные (A-Z)"),
        (bool(re.search(r"[0-9]", pw)), "цифры (0-9)"),
        (bool(re.search(r"[^0-9A-Za-z]", pw)), "спецсимволы (!@#…)"),
        (len(pw) >= 8, "длина ≥ 8"),
        (len(pw) >= 14, "длина ≥ 14"),
    ]
    return [name for ok, name in checks if ok]


def pwned_count(password, timeout=8.0):
    """Сколько раз пароль встречался в утечках (HIBP, k-анонимность).
    На сервер уходят только первые 5 символов SHA-1, сам пароль — нет."""
    if requests is None:
        return None, "requests недоступен"
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        r = requests.get("https://api.pwnedpasswords.com/range/" + prefix,
                         timeout=timeout, headers={"User-Agent": "DantaTool/2.4"})
        if r.status_code != 200:
            return None, "HTTP %d" % r.status_code
        for line in r.text.splitlines():
            parts = line.strip().split(":")
            if len(parts) == 2 and parts[0].upper() == suffix:
                return int(parts[1]), None
        return 0, None
    except Exception as e:
        return None, type(e).__name__


def password_strength(pw):
    if not pw:
        return {"score": 0, "verdict": "Пустой пароль", "lines": ["Введите пароль для анализа."], "log10": 0}
    n = len(pw)
    charset = 0
    if re.search(r"[a-z]", pw):
        charset += 26
    if re.search(r"[A-Z]", pw):
        charset += 26
    if re.search(r"[0-9]", pw):
        charset += 10
    if re.search(r"[^0-9A-Za-z]", pw):
        charset += 40
    charset = max(charset, 1)
    entropy = n * math.log2(charset) if charset > 1 else 0
    common = pw.lower() in _COMMON_PW
    classes = _pw_classes(pw)
    # время перебора: 1e10 хэшей/с (GPU) и 1e3 (офлайн медленно) — оценка грубая
    log10 = entropy * math.log10(2)
    time_gpu = 10 ** (log10 - 10)
    time_cpu = 10 ** (log10 - 3)

    def _plural(v, one, few, many):
        n = int(v)
        if n % 10 == 1 and n % 100 != 11:
            return one
        if 2 <= n % 10 <= 4 and not (12 <= n % 100 <= 14):
            return few
        return many

    def _human(sec):
        if sec < 1:
            return "мгновенно"
        for one, few, many, div in (("год", "года", "лет", 31536000),
                                    ("день", "дня", "дней", 86400),
                                    ("час", "часа", "часов", 3600),
                                    ("минута", "минуты", "минут", 60)):
            if sec >= div:
                v = sec / div
                word = many if v >= 1e6 else _plural(v, one, few, many)
                return "%s %s" % (_fmt_num(v), word)
        return "%d сек" % sec

    def _fmt_num(v):
        if v >= 1e9:
            return "%.0f млрд" % (v / 1e9)
        if v >= 1e6:
            return "%.0f млн" % (v / 1e6)
        if v >= 1e3:
            return "%.0f тыс." % (v / 1e3)
        return "%.0f" % v

    score = 0
    if len(pw) >= 8:
        score += 1
    if len(pw) >= 12:
        score += 1
    if len(pw) >= 16:
        score += 1
    score += min(len(classes), 4)
    if common:
        score = 0
    score = min(score, 10)
    verdict = {0: "Очень слабый", 1: "Очень слабый", 2: "Слабый", 3: "Слабый",
               4: "Средний", 5: "Средний", 6: "Неплохо", 7: "Сильный",
               8: "Очень сильный", 9: "Отличный", 10: "Отличный"}[score]
    lines = [
        "Длина: %d символов" % n,
        "Энтропия: %.1f бит" % entropy,
        "Выполнено условий: %s" % ("нет" if not classes else ", ".join(classes)),
        "Словарь частого пароля: %s" % ("ДА — немедленно смените" if common else "нет"),
        "Оценка перебора (GPU, 10 млрд/с): %s" % _human(time_gpu),
        "Оценка перебора (CPU, 1000/с): %s" % _human(time_cpu),
    ]
    return {"score": score, "verdict": verdict, "lines": lines, "log10": log10}


# ---------------------------------------------------------------- text -----
def b2h(data):
    return data.hex()


def h2b(hexdata):
    try:
        return bytes.fromhex(re.sub(r"[\s:]", "", hexdata))
    except Exception:
        return None


def b64e(data):
    import base64
    return base64.b64encode(data).decode()


def b64d(s):
    import base64
    return base64.b64decode(s, validate=True)


def urlinfo(url):
    p = urlparse(url if "://" in url else "//" + url)
    return {
        "scheme": p.scheme or "—",
        "netloc": p.netloc or "—",
        "hostname": p.hostname or "—",
        "port": p.port if p.port else (443 if p.scheme == "https" else 80 if p.scheme == "http" else "—"),
        "path": p.path or "/",
        "params": p.params or "—",
        "query": p.query or "—",
        "fragment": p.fragment or "—",
        "params_list": parse_qs(p.query) if p.query else {},
    }


# ------------------------------------------------------------- web audit ---
SECURITY_HEADERS = [
    ("Strict-Transport-Security", "HSTS"),
    ("Content-Security-Policy", "CSP"),
    ("X-Frame-Options", "X-Frame-Options"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "Referrer-Policy"),
    ("Permissions-Policy", "Permissions-Policy"),
    ("Cross-Origin-Opener-Policy", "COOP"),
]


def _fetch(url, timeout):
    return requests.get(url, timeout=timeout, allow_redirects=True,
                        headers={"User-Agent": "DantaTool/2.4 (+local audit)"})


def site_audit(url, timeout=8.0):
    """HTTP-аудит: статус, редиректы, время ответа, заголовки безопасности, cookies."""
    if requests is None:
        return "Модуль requests недоступен."
    if "://" not in url:
        url = "https://" + url
    try:
        t0 = time.time()
        r = _fetch(url, timeout)
        elapsed = (time.time() - t0) * 1000
    except Exception as e:
        return "Ошибка запроса: %s" % type(e).__name__
    lines = ["URL: %s" % r.url,
             "Статус: %d %s" % (r.status_code, r.reason),
             "Время ответа: %.0f мс" % elapsed,
             "Размер тела: %s Б" % len(r.content),
             "Сервер: %s" % r.headers.get("Server", "—"),
             "Тип контента: %s" % r.headers.get("Content-Type", "—"),
             "HTTP: %s" % ("HTTP/2+" if (getattr(r.raw, "version", 10) or 10) >= 20 else "HTTP/1.x")]
    if r.history:
        lines.append("")
        lines.append("Редиректы (%d):" % len(r.history))
        for h in r.history:
            lines.append("  %d %s → %s" % (h.status_code, h.url, h.headers.get("Location", "—")))
    lines.append("")
    lines.append("Заголовки безопасности:")
    ok = 0
    for header, label in SECURITY_HEADERS:
        value = r.headers.get(header)
        if value:
            ok += 1
            short = value if len(value) <= 70 else value[:67] + "…"
            lines.append("  [+] %-26s %s" % (label, short))
        else:
            lines.append("  [ ] %-26s отсутствует" % label)
    lines.append("  Итог: %d из %d" % (ok, len(SECURITY_HEADERS)))
    if r.cookies:
        lines.append("")
        lines.append("Cookies:")
        for c in r.cookies:
            flags = []
            if c.secure:
                flags.append("Secure")
            if c.has_nonstandard_attr("HttpOnly"):
                flags.append("HttpOnly")
            same = c._rest.get("SameSite") if hasattr(c, "_rest") else None
            if same:
                flags.append("SameSite=" + same)
            lines.append("  %s (%s)" % (c.name, ", ".join(flags) or "без флагов"))
    return "\n".join(lines)


def site_files(host, timeout=8.0):
    """robots.txt и sitemap.xml: доступность и базовое содержимое."""
    if requests is None:
        return "Модуль requests недоступен."
    base = ("https://" + host) if "://" not in host else host
    out = []
    try:
        r = _fetch(base.rstrip("/") + "/robots.txt", timeout)
        out.append("robots.txt: HTTP %d, %d Б" % (r.status_code, len(r.content)))
        if r.status_code == 200:
            disallow = [ln for ln in r.text.splitlines() if ln.lower().startswith(("disallow:", "allow:"))]
            out.append("  правил: %d" % len(disallow))
            out.extend("  " + x for x in disallow[:10])
    except Exception as e:
        out.append("robots.txt: ошибка (%s)" % type(e).__name__)
    try:
        r = _fetch(base.rstrip("/") + "/sitemap.xml", timeout)
        out.append("")
        out.append("sitemap.xml: HTTP %d, %d Б" % (r.status_code, len(r.content)))
        if r.status_code == 200:
            urls = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text, re.I)
            out.append("  URL в карте: %d" % len(urls))
            out.extend("  " + u for u in urls[:10])
    except Exception as e:
        out.append("sitemap.xml: ошибка (%s)" % type(e).__name__)
    return "\n".join(out)


def cert_days_left(host, timeout=8.0):
    """Сколько дней осталось до истечения TLS-сертификата (None, если не прочитать)."""
    try:
        pem = ssl.get_server_certificate((host, 443), timeout=timeout)
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        try:
            cert = ssl._ssl._test_decode_cert(path)
        finally:
            try:
                os.unlink(path)
            except Exception:
                pass
        exp = cert.get("notAfter")
        if not exp:
            return None
        dt = datetime.strptime(exp, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return (dt - datetime.now(timezone.utc)).days
    except Exception:
        return None


def crtsh_subdomains(domain, timeout=30.0, limit=200):
    """Поддомены из публичных Certificate Transparency логов (crt.sh)."""
    if requests is None:
        return "Модуль requests недоступен."
    try:
        r = requests.get("https://crt.sh/",
                         params={"q": "%." + domain, "output": "json", "exclude": "expired"},
                         timeout=timeout, headers={"User-Agent": "DantaTool/2.4"})
    except Exception as e:
        return "crt.sh недоступен: %s" % type(e).__name__
    if r.status_code != 200:
        return "crt.sh вернул HTTP %d (попробуйте позже)" % r.status_code
    try:
        data = r.json()
    except Exception:
        return "crt.sh вернул не-JSON (вероятно, перегрузка; попробуйте позже)"
    names = set()
    for row in data:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().rstrip(".")
            if n.startswith("*."):
                n = n[2:]
            if n and (n == domain or n.endswith("." + domain)):
                names.add(n)
    if not names:
        return "В CT-логах поддомены не найдены."
    ordered = sorted(names)
    lines = ["Найдено уникальных имён: %d" % len(ordered), ""]
    lines.extend("  " + n for n in ordered[:limit])
    if len(ordered) > limit:
        lines.append("  … ещё %d" % (len(ordered) - limit))
    return "\n".join(lines)


def mail_policy(domain, timeout=6.0):
    """SPF и DMARC из TXT-записей."""
    if not _HAVE_DNS:
        return "dnspython недоступен."
    def _txt(name):
        try:
            ans = dns.resolver.resolve(name, "TXT", lifetime=timeout)
            return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
        except Exception:
            return []
    spf = [t for t in _txt(domain) if t.lower().startswith("v=spf1")]
    dmarc = [t for t in _txt("_dmarc." + domain) if t.lower().startswith("v=dmarc1")]
    lines = []
    lines.append("SPF: %s" % (spf[0] if spf else "не найден"))
    lines.append("DMARC: %s" % (dmarc[0] if dmarc else "не найден"))
    if dmarc and "p=none" in dmarc[0].lower():
        lines.append("  ! политика p=none — письма не отклоняются")
    if not spf:
        lines.append("  ! без SPF домен легче подделать в поле From")
    return "\n".join(lines)


# --------------------------------------------------------------- whois -----
_WHOIS_PATTERNS = {
    "registrar": r"^[ \t]*Registrar:[ \t]*(.+)$",
    "created": r"^[ \t]*(?:Creation Date|Created On|created|Registration Time):[ \t]*(.+)$",
    "expires": r"^[ \t]*(?:Registry Expiry Date|Registrar Registration Expiration Date|"
               r"Expiration Date|Expiry Date|paid-till):[ \t]*(.+)$",
    "updated": r"^[ \t]*(?:Updated Date|Last Updated On|changed):[ \t]*(.+)$",
    "org": r"^[ \t]*(?:Registrant Organization|org):[ \t]*(.+)$",
    "status": r"^[ \t]*(?:Domain Status|state):[ \t]*(.+)$",
    "nserver": r"^[ \t]*(?:Name Server|nserver):[ \t]*(.+)$",
}
_DATE_FORMATS = ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S",
                 "%Y-%m-%d", "%d.%m.%Y", "%Y.%m.%d", "%d-%b-%Y", "%d.%m.%Y %H:%M:%S")


def _parse_any_date(value):
    v = value.strip().split(" (")[0].strip()
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(v, fmt)
        except Exception:
            continue
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except Exception:
        return None


def whois_summary(text):
    """Вытаскивает ключевые поля из сырого WHOIS-ответа."""
    if not text or text.startswith("Whois недоступен"):
        return "WHOIS недоступен."
    found = {}
    for line in text.splitlines():
        for key, pattern in _WHOIS_PATTERNS.items():
            m = re.match(pattern, line, re.I)
            if not m:
                continue
            val = m.group(1).strip()
            if not val:
                continue
            if key in ("status", "nserver"):
                found.setdefault(key, [])
                if val not in found[key] and len(found[key]) < 6:
                    found[key].append(val)
            else:
                found.setdefault(key, val)
    if not found:
        return "Ключевые поля WHOIS не распознаны (сырой ответ ниже)."
    lines = []
    if "registrar" in found:
        lines.append("Регистратор: %s" % found["registrar"])
    if "org" in found:
        lines.append("Организация: %s" % found["org"])
    if "created" in found:
        lines.append("Создан: %s" % found["created"])
    if "updated" in found:
        lines.append("Обновлён: %s" % found["updated"])
    if "expires" in found:
        lines.append("Истекает: %s" % found["expires"])
        dt = _parse_any_date(found["expires"])
        if dt:
            now = datetime.now(dt.tzinfo) if dt.tzinfo else datetime.now()
            days = (dt - now).days
            lines.append("Дней до окончания: %d%s" % (days, "  ! продлите домен" if days < 30 else ""))
    if found.get("status"):
        lines.append("Статусы: %s" % "; ".join(found["status"]))
    if found.get("nserver"):
        lines.append("NS: %s" % ", ".join(found["nserver"]))
    return "\n".join(lines)


# ------------------------------------------------------------- network -----
def traceroute(host, max_hops=15, timeout=45):
    if os.name == "nt":
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "700", host]
    else:
        import shutil
        if shutil.which("traceroute"):
            cmd = ["traceroute", "-n", "-m", str(max_hops), "-q", "1", "-w", "2", host]
        elif shutil.which("tracepath"):
            cmd = ["tracepath", "-n", "-m", str(max_hops), host]
        else:
            return "Traceroute недоступен: в системе нет traceroute/tracepath."
    try:
        res = subprocess.run(cmd, capture_output=True, timeout=timeout,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = _console_text(res.stdout) or _console_text(res.stderr)
    except subprocess.TimeoutExpired:
        return "Traceroute не уложился в %d с (сеть медленная или узел не отвечает)." % timeout
    except Exception as e:
        return "Ошибка traceroute: %s" % type(e).__name__
    lines = [ln.rstrip() for ln in out.splitlines() if ln.strip()]
    return "\n".join(lines[:45]) or "Пустой ответ traceroute."


# ------------------------------------------------------------- password ----
def generate_password(length=20, lower=True, upper=True, digits=True, symbols=True,
                      avoid_ambiguous=True):
    pools = []
    if lower:
        pools.append(string.ascii_lowercase)
    if upper:
        pools.append(string.ascii_uppercase)
    if digits:
        pools.append(string.digits)
    if symbols:
        pools.append("!@#$%^&*()-_=+[]{};:,.?/")
    if not pools:
        return None, "Выберите хотя бы один набор символов"
    if length < len(pools):
        return None, "Длина меньше числа выбранных наборов"
    alphabet = "".join(pools)
    if avoid_ambiguous:
        alphabet = "".join(c for c in alphabet if c not in "0O1lI|")
        pools = ["".join(c for c in p if c not in "0O1lI|") or p for p in pools]
    chars = [secrets.choice(p) for p in pools]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars), None


# --------------------------------------------------------------- utils -----
def jwt_decode(token):
    token = (token or "").strip()
    parts = token.split(".")
    if len(parts) < 2:
        return "Не похоже на JWT: нужно минимум два сегмента через точку."
    def _dec(seg):
        pad = "=" * (-len(seg) % 4)
        return base64.urlsafe_b64decode(seg + pad)
    try:
        header = json.loads(_dec(parts[0]))
        payload = json.loads(_dec(parts[1]))
    except Exception as e:
        return "Не удалось разобрать JWT: %s" % e
    out = {
        "header": header,
        "payload": payload,
        "signature_present": len(parts) > 2 and bool(parts[2]),
    }
    return json.dumps(out, ensure_ascii=False, indent=2) + "\n\nПодпись не проверяется."


def timestamp_info(value):
    s = str(value).strip()
    try:
        num = float(s.replace(",", "."))
        ts = num / 1000.0 if abs(num) > 1e12 else num
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        local = dt.astimezone()
        return "\n".join([
            "Unix (сек): %d" % int(ts),
            "Unix (мс): %d" % int(ts * 1000),
            "UTC: %s" % dt.strftime("%Y-%m-%d %H:%M:%S"),
            "Локально: %s" % local.strftime("%Y-%m-%d %H:%M:%S %z"),
            "ISO: %s" % dt.isoformat(),
        ])
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return "Введите Unix-время (секунды/миллисекунды) или дату ISO, например 2026-12-06T12:00:00Z"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return "\n".join([
        "Unix (сек): %d" % int(dt.timestamp()),
        "Unix (мс): %d" % int(dt.timestamp() * 1000),
        "UTC: %s" % dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "Локально: %s" % dt.astimezone().strftime("%Y-%m-%d %H:%M:%S %z"),
    ])


def new_uuid():
    return str(uuid.uuid4())


# ------------------------------------------------------- security audit ----
SEVERITY_WEIGHTS = {"high": 25, "medium": 10, "low": 3}
SEVERITY_LABELS = {"high": "ВЫСОКИЙ", "medium": "СРЕДНИЙ", "low": "НИЗКИЙ",
                   "info": "ИНФО", "ok": "ОК"}


def security_audit(url, timeout=10.0):
    """Пассивный аудит публичной конфигурации сайта.

    Проверяет HTTPS/HSTS, CSP и другие заголовки, cookies, CORS, HTTP-методы,
    смешанный контент, раскрытие версий, security.txt, TLS и DNSSEC.
    Не отправляет эксплойты, не перебирает пути и не атакует формы.
    """
    if requests is None:
        return "Модуль requests недоступен."
    if "://" not in url:
        url = "https://" + url
    findings = []

    def add(sev, title, detail, rec=""):
        findings.append((sev, title, detail, rec))

    try:
        r = _fetch(url, timeout)
    except Exception as e:
        return "Не удалось открыть %s: %s" % (url, type(e).__name__)
    final = r.url
    parsed = urlparse(final)
    host = parsed.hostname or ""
    is_https = final.startswith("https://")
    h = r.headers

    if is_https:
        add("ok", "HTTPS включён", "Итоговый адрес отдаётся по HTTPS.")
    else:
        add("high", "Нет HTTPS", "Сайт доступен по HTTP без шифрования.",
            "Настройте редирект на HTTPS и HSTS.")

    hsts = h.get("Strict-Transport-Security")
    if is_https:
        if not hsts:
            add("medium", "HSTS не включён", "Заголовок Strict-Transport-Security отсутствует.",
                "Добавьте: max-age=31536000; includeSubDomains.")
        else:
            m = re.search(r"max-age=(\d+)", hsts, re.I)
            if not m or int(m.group(1)) < 15552000:
                add("low", "HSTS слишком короткий", hsts[:100],
                    "Увеличьте max-age минимум до 180 дней.")
            if "includesubdomains" not in hsts.lower():
                add("low", "HSTS без includeSubDomains", hsts[:100],
                    "Добавьте includeSubDomains, если все поддомены на HTTPS.")
            add("ok", "HSTS", hsts[:100])

    csp = h.get("Content-Security-Policy")
    if not csp:
        add("medium", "CSP отсутствует", "Нет Content-Security-Policy.",
            "Введите CSP с nonce/hash вместо unsafe-inline.")
    else:
        low_csp = csp.lower()
        if "unsafe-inline" in low_csp:
            add("medium", "CSP разрешает unsafe-inline", "Ослабляет защиту от XSS.",
                "Уберите unsafe-inline, используйте nonce или hash.")
        if "unsafe-eval" in low_csp:
            add("low", "CSP разрешает unsafe-eval", "Разрешает eval() в скриптах.",
                "Уберите unsafe-eval.")
        if re.search(r"(?:^|[ ;])\*(?:[ ;]|$)", csp):
            add("medium", "CSP разрешает *", "Слишком широкий источник.",
                "Ограничьте источники конкретными доменами.")
        add("ok", "CSP", csp[:100])

    xfo = h.get("X-Frame-Options")
    csp_frame = bool(csp and "frame-ancestors" in csp.lower())
    if not xfo and not csp_frame:
        add("medium", "Нет защиты от clickjacking",
            "Нет X-Frame-Options и CSP frame-ancestors.",
            "Добавьте X-Frame-Options: DENY или frame-ancestors 'self'.")

    if (h.get("X-Content-Type-Options") or "").lower() != "nosniff":
        add("low", "Нет X-Content-Type-Options", "Браузер может угадывать MIME-тип.",
            "Добавьте X-Content-Type-Options: nosniff.")
    if not h.get("Referrer-Policy"):
        add("low", "Нет Referrer-Policy", "Referer уходит на внешние сайты целиком.",
            "Добавьте Referrer-Policy: strict-origin-when-cross-origin.")
    if not h.get("Permissions-Policy"):
        add("info", "Нет Permissions-Policy", "Доступ к API браузера не ограничен.",
            "Ограничьте камеру, микрофон и геолокацию.")

    disclose = []
    for hname in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        value = h.get(hname)
        if value and re.search(r"\d", value):
            disclose.append("%s: %s" % (hname, value))
    if disclose:
        add("low", "Раскрываются версии ПО", "; ".join(disclose),
            "Скройте версии в Server и X-Powered-By.")

    try:
        set_cookies = r.raw.headers.getlist("Set-Cookie")
    except Exception:
        raw_cookie = h.get("Set-Cookie")
        set_cookies = [raw_cookie] if raw_cookie else []
    for sc in set_cookies[:20]:
        if not sc:
            continue
        name = sc.split("=", 1)[0].strip() or "?"
        low_sc = sc.lower()
        missing = []
        if is_https and "secure" not in low_sc:
            missing.append("Secure")
        if "httponly" not in low_sc:
            missing.append("HttpOnly")
        if "samesite" not in low_sc:
            missing.append("SameSite")
        if missing:
            sev = "medium" if "Secure" in missing else "low"
            add(sev, "Cookie %s без флагов" % name, "нет: " + ", ".join(missing),
                "Добавьте: " + ", ".join(missing) + ".")
        if "samesite=none" in low_sc and "secure" not in low_sc:
            add("high", "Cookie %s: SameSite=None без Secure" % name,
                "Браузер отклонит такую cookie в стороннем контексте.",
                "Добавьте Secure или выберите SameSite=Lax/Strict.")

    acao = h.get("Access-Control-Allow-Origin")
    acac = (h.get("Access-Control-Allow-Credentials") or "").lower()
    if acao == "*":
        if acac == "true":
            add("high", "CORS: * вместе с credentials",
                "Access-Control-Allow-Origin: * и Allow-Credentials: true.",
                "Ограничьте Origin конкретным доменом.")
        else:
            add("low", "CORS открыт для всех", "Access-Control-Allow-Origin: *.",
                "Ограничьте Origin, если отдаёте приватные данные.")

    try:
        opt = requests.options(final, timeout=timeout, allow_redirects=False,
                               headers={"User-Agent": "DantaTool/2.4"})
        allow = opt.headers.get("Allow")
        if allow:
            methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
            if "TRACE" in methods:
                add("medium", "Разрешён метод TRACE", "Allow: %s" % allow,
                    "Отключите TRACE на сервере.")
            risky = methods & {"PUT", "DELETE", "PATCH"}
            if risky:
                add("medium", "Разрешены методы %s" % ", ".join(sorted(risky)),
                    "Allow: %s" % allow, "Отключите лишние методы на сервере.")
    except Exception:
        pass

    for hname, label in (("Cross-Origin-Opener-Policy", "COOP"),
                         ("Cross-Origin-Embedder-Policy", "COEP"),
                         ("Cross-Origin-Resource-Policy", "CORP")):
        if not h.get(hname):
            add("info", "Нет %s" % label, "Заголовок %s отсутствует." % hname,
                "Добавьте %s, если используете изоляцию источников." % hname)

    if is_https:
        try:
            http_url = "http://" + parsed.netloc + parsed.path
            hr = requests.get(http_url, timeout=timeout, allow_redirects=False,
                              headers={"User-Agent": "DantaTool/3.0"})
            location = hr.headers.get("Location", "")
            if hr.status_code in (301, 302, 307, 308) and location.lower().startswith("https://"):
                add("ok", "HTTP→HTTPS", "HTTP редиректит на HTTPS.")
            elif hr.status_code == 200:
                add("high", "HTTP не редиректит на HTTPS",
                    "Страница открывается по http:// без шифрования.",
                    "Настройте постоянный 301-редирект на HTTPS.")
            else:
                add("info", "HTTP→HTTPS", "HTTP отвечает %d." % hr.status_code)
        except Exception:
            pass

        body = r.text[:400000]
        bad = re.findall(r'(?:src|action)\s*=\s*["\'](http://[^"\']+)', body, re.I)
        bad += re.findall(r'<link[^>]+href\s*=\s*["\'](http://[^"\']+)', body, re.I)
        bad = list(dict.fromkeys(bad))
        if bad:
            add("medium", "Смешанный контент",
                "%d http-ресурсов, например %s" % (len(bad), bad[0][:90]),
                "Переведите все ресурсы на HTTPS.")

        scripts = re.findall(r"<script\b[^>]*>", body, re.I)
        external = [t for t in scripts
                    if re.search(r"src\s*=\s*[\"']https?://", t, re.I)]
        no_sri = [t for t in external if "integrity=" not in t.lower()]
        if external:
            if no_sri:
                add("low", "Нет SRI у внешних скриптов",
                    "%d из %d внешних script без integrity." % (len(no_sri), len(external)),
                    "Добавьте integrity и crossorigin для сторонних скриптов.")
            else:
                add("ok", "SRI", "Все внешние скрипты с integrity.")

    base = "%s://%s" % (parsed.scheme, parsed.netloc)
    try:
        st = requests.get(base + "/.well-known/security.txt", timeout=timeout,
                          headers={"User-Agent": "DantaTool/2.4"})
        if st.status_code == 200 and "contact:" in st.text.lower():
            add("ok", "security.txt", "Найден контакт для сообщений об уязвимостях.")
        else:
            add("info", "security.txt", "Файл не найден.",
                "Добавьте /.well-known/security.txt с контактом.")
    except Exception:
        add("info", "security.txt", "Не удалось проверить.")

    if is_https and host:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, 443), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as sock:
                    ver = sock.version()
                    cipher = sock.cipher()[0] if sock.cipher() else "—"
            if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
                add("high", "Устаревший TLS", "%s, %s" % (ver, cipher),
                    "Отключите TLS 1.0/1.1, оставьте 1.2+.")
            elif ver:
                add("ok", "TLS", "%s, %s" % (ver, cipher))
        except Exception as e:
            add("medium", "TLS не проверился", type(e).__name__,
                "Проверьте цепочку сертификата и доступность 443.")
        days = cert_days_left(host, timeout=timeout)
        if days is not None:
            if days < 0:
                add("high", "Сертификат истёк", "%d дн. назад" % (-days),
                    "Срочно обновите сертификат.")
            elif days < 14:
                add("medium", "Сертификат скоро истекает", "Осталось %d дн." % days,
                    "Обновите сертификат заранее.")
            else:
                add("ok", "Сертификат", "Осталось %d дн." % days)
        trusted, terr = tls_verify(host, timeout=timeout)
        if trusted is True:
            add("ok", "Доверие сертификату", "Цепочка и имя хоста подтверждены.")
        elif trusted is False:
            msg = str(terr or "").lower()
            if any(k in msg for k in ("expired", "hostname", "self-signed", "self signed")):
                add("high", "Сертификат не прошёл проверку", str(terr),
                    "Установите валидный сертификат для этого домена.")
            else:
                add("info", "Проверка цепочки", "Локальное хранилище: %s" % terr,
                    "Проверьте промежуточные сертификаты и корневое хранилище.")
        else:
            add("info", "Проверка TLS", "Не удалось: %s" % terr)

    if host:
        try:
            d = requests.get("https://dns.google/resolve",
                             params={"name": host, "type": "A"}, timeout=timeout)
            j = d.json()
            if j.get("AD"):
                add("ok", "DNSSEC", "Подпись подтверждена резолвером Google.")
            else:
                add("info", "DNSSEC", "Не подтверждён (AD=false).",
                    "Включите DNSSEC у регистратора, если он поддерживается.")
        except Exception:
            pass

    score = max(0, 100 - sum(SEVERITY_WEIGHTS.get(f[0], 0) for f in findings))
    if score >= 90:
        verdict = "хорошо"
    elif score >= 70:
        verdict = "есть замечания"
    elif score >= 50:
        verdict = "слабая конфигурация"
    else:
        verdict = "высокий риск"
    counts = {s: sum(1 for f in findings if f[0] == s) for s in ("high", "medium", "low")}
    order = {"high": 0, "medium": 1, "low": 2, "info": 3, "ok": 4}
    findings.sort(key=lambda f: order.get(f[0], 9))

    lines = [
        "ПАССИВНЫЙ АУДИТ БЕЗОПАСНОСТИ",
        "URL: %s" % final,
        "Статус: %d %s" % (r.status_code, r.reason),
        "Оценка: %d/100 — %s" % (score, verdict),
        "Найдено: высоких %d, средних %d, низких %d" %
        (counts["high"], counts["medium"], counts["low"]),
        "",
    ]
    for sev, title, detail, rec in findings:
        lines.append("[%s] %s" % (SEVERITY_LABELS.get(sev, sev.upper()), title))
        if detail:
            lines.append("   " + detail)
        if rec:
            lines.append("   Рекомендация: " + rec)
        lines.append("")
    lines.append("Это проверка публичной конфигурации, а не пентест: SQLi, XSS,")
    lines.append("перебор путей и эксплуатация уязвимостей не выполняются.")
    return "\n".join(lines)


# -------------------------------------------------------- owner/server -----
def _resolve_ips(host, timeout=8.0):
    ips = []
    if _HAVE_DNS:
        for rt in ("A", "AAAA"):
            try:
                ans = dns.resolver.resolve(host, rt, lifetime=timeout)
                for x in ans:
                    item = (str(x), rt)
                    if item not in ips:
                        ips.append(item)
            except Exception:
                pass
    if not ips:
        try:
            for fam, _, _, _, sa in socket.getaddrinfo(host, None):
                ip = sa[0]
                rt = "A" if fam == socket.AF_INET else "AAAA"
                if (ip, rt) not in ips:
                    ips.append((ip, rt))
        except Exception:
            pass
    return ips


def _vcard_get(entity):
    out = {}
    vc = entity.get("vcardArray")
    if not vc or len(vc) < 2:
        return out
    for item in vc[1]:
        if not isinstance(item, (list, tuple)) or len(item) < 4:
            continue
        name, value = item[0], item[3]
        if isinstance(value, list):
            value = ", ".join(str(v) for v in value if v)
        if name in ("fn", "org", "email", "adr") and value and name not in out:
            out[name] = str(value)
    return out


def ip_rdap(ip, timeout=8.0):
    """Регистрационные данные сети по IP (RDAP): имя, диапазон, владелец, abuse."""
    if requests is None:
        return {}
    try:
        r = requests.get("https://rdap.org/ip/" + ip, timeout=timeout,
                         headers={"Accept": "application/rdap+json",
                                  "User-Agent": "DantaTool/3.0"})
        if r.status_code != 200:
            return {}
        j = r.json()
    except Exception:
        return {}
    info = {}
    if j.get("name"):
        info["name"] = j["name"]
    if j.get("handle"):
        info["handle"] = j["handle"]
    start, end = j.get("startAddress"), j.get("endAddress")
    if start and end:
        info["range"] = "%s – %s" % (start, end)
    cidrs = []
    for c in j.get("cidr0_cidrs") or []:
        if c.get("v4prefix"):
            cidrs.append("%s/%s" % (c["v4prefix"], c.get("length")))
        elif c.get("v6prefix"):
            cidrs.append("%s/%s" % (c["v6prefix"], c.get("length")))
    if cidrs:
        info["cidrs"] = cidrs
    if j.get("country"):
        info["country"] = j["country"]
    events = {e.get("eventAction"): e.get("eventDate") for e in (j.get("events") or [])}
    if events.get("registration"):
        info["registered"] = events["registration"]

    def walk(entities):
        for ent in entities or []:
            roles = set(ent.get("roles") or [])
            v = _vcard_get(ent)
            if any(r in roles for r in ("registrant", "administrative", "technical")) \
                    and not info.get("org"):
                info["org"] = v.get("org") or v.get("fn")
            if "abuse" in roles and not info.get("abuse"):
                info["abuse"] = v.get("email")
            walk(ent.get("entities"))

    walk(j.get("entities"))
    return info


def domain_owner(host, timeout=10.0):
    """Публичные регистрационные данные домена: RDAP, при 404 — WHOIS."""
    info = {}
    j = None
    try:
        r = requests.get("https://rdap.org/domain/" + host, timeout=timeout,
                         headers={"Accept": "application/rdap+json",
                                  "User-Agent": "DantaTool/3.0"})
        if r.status_code == 200:
            j = r.json()
    except Exception:
        j = None
    if j:
        info["source"] = "RDAP"
        events = {e.get("eventAction"): e.get("eventDate")
                  for e in (j.get("events") or [])}
        info["created"] = events.get("registration")
        info["expires"] = events.get("expiration")
        info["updated"] = events.get("last changed")
        status = j.get("status") or []
        if status:
            info["status"] = ", ".join(status)
        ns = [n.get("ldhName", "").rstrip(".") for n in (j.get("nameservers") or [])
              if n.get("ldhName")]
        if ns:
            info["ns"] = ", ".join(ns)

        def walk(entities):
            for ent in entities or []:
                roles = set(ent.get("roles") or [])
                v = _vcard_get(ent)
                if "registrar" in roles and not info.get("registrar"):
                    info["registrar"] = v.get("fn") or v.get("org") or ent.get("handle")
                if "registrant" in roles:
                    if not info.get("registrant"):
                        info["registrant"] = v.get("org") or v.get("fn")
                    if not info.get("registrant_country") and v.get("adr"):
                        info["registrant_country"] = v["adr"]
                if "abuse" in roles and not info.get("abuse"):
                    info["abuse"] = v.get("email")
                walk(ent.get("entities"))

        walk(j.get("entities"))
    else:
        raw = whois_query(host, limit=6000)
        info["source"] = "WHOIS"

        def grab(pat):
            m = re.search(pat, raw, re.M | re.I)
            return m.group(1).strip() if m else None

        info["registrar"] = grab(r"^[ \t]*Registrar:[ \t]*(.+)$")
        info["registrant"] = grab(r"^[ \t]*(?:Registrant Organization|org):[ \t]*(.+)$")
        info["created"] = grab(r"^[ \t]*(?:Creation Date|created|Created On):[ \t]*(.+)$")
        info["expires"] = grab(r"^[ \t]*(?:Registry Expiry Date|paid-till|Expiration Date|Expiry Date):[ \t]*(.+)$")
        info["abuse"] = grab(r"(?:Abuse email|e-mail):[ \t]*(\S+@\S+)")
        info["ns"] = grab(r"^[ \t]*(?:Name Server|nserver):[ \t]*(.+)$")
        info["status"] = grab(r"^[ \t]*(?:Domain Status|state):[ \t]*(.+)$")
        if info.get("registrant", "").endswith(":"):
            info["registrant"] = None
    return {k: v for k, v in info.items() if v}


def cert_fields(host, timeout=8.0):
    try:
        pem = _peer_cert_pem(host, 443, timeout)
        if not pem:
            return {}
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        try:
            cert = ssl._ssl._test_decode_cert(path)
        finally:
            try:
                os.unlink(path)
            except Exception:
                pass
        cn = _cert_field_parts(cert, "subject", "commonName")
        org = _cert_field_parts(cert, "subject", "organizationName")
        issuer = _cert_field_parts(cert, "issuer", "organizationName")
        return {"cn": cn[0] if cn else None,
                "org": org[0] if org else None,
                "issuer": issuer[0] if issuer else None,
                "not_after": cert.get("notAfter")}
    except Exception:
        return {}


def site_owner(url, timeout=10.0):
    """Владелец домена и IP сервера по публичным данным."""
    if requests is None:
        return "Модуль requests недоступен."
    raw = (url or "").strip()
    if not raw:
        return "Введите URL."
    if "://" not in raw:
        raw = "https://" + raw
    p = urlparse(raw)
    host = p.hostname
    if not host:
        return "Не удалось выделить домен из URL."
    lines = ["ВЛАДЕЛЕЦ И СЕРВЕР", "Хост: %s" % host, ""]

    ips = _resolve_ips(host, timeout)
    v4 = [x for x, t in ips if t == "A"]
    v6 = [x for x, t in ips if t == "AAAA"]
    lines.append("СЕРВЕР")
    if v4:
        lines.append("  IPv4: " + ", ".join(v4[:4]))
    if v6:
        lines.append("  IPv6: " + ", ".join(v6[:2]))
    if not ips:
        lines.append("  IP не определён (DNS не ответил)")
    primary = v4[0] if v4 else (v6[0] if v6 else None)
    j = None
    if primary:
        j, err = _online_geo(primary, timeout)
        if j:
            loc = ", ".join(x for x in [j.get("city"), j.get("region"), j.get("country")] if x)
            conn = j.get("connection") or {}
            lines.append("  Гео (примерно): %s" % (loc or "—"))
            lines.append("  Провайдер/хостинг: %s" % (j.get("isp") or conn.get("org") or "—"))
            lines.append("  Организация: %s" % (j.get("org") or conn.get("org") or "—"))
            lines.append("  ASN: %s — %s" % (conn.get("asn") or "—", conn.get("org") or "—"))
        elif err:
            lines.append("  Гео: не удалось (%s)" % err)
        ptr = _ptr(primary, timeout)
        if ptr:
            lines.append("  PTR: %s" % ptr)
        rd = ip_rdap(primary, timeout=timeout)
        if rd:
            if rd.get("name"):
                lines.append("  Сеть: %s" % rd["name"])
            if rd.get("range"):
                lines.append("  Диапазон: %s" % rd["range"])
            if rd.get("cidrs"):
                lines.append("  CIDR: %s" % ", ".join(rd["cidrs"][:4]))
            if rd.get("org"):
                lines.append("  Владелец сети: %s" % rd["org"])
            if rd.get("abuse"):
                lines.append("  Abuse сети: %s" % rd["abuse"])

    server = powered = title = "—"
    cdn = []
    try:
        r = _fetch(raw, timeout)
        server = r.headers.get("Server", "—")
        powered = r.headers.get("X-Powered-By", "—")
        m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        if r.headers.get("cf-ray"):
            cdn.append("Cloudflare")
        if "akamai" in (r.headers.get("server", "") +
                        r.headers.get("x-akamai-request-id", "")).lower():
            cdn.append("Akamai")
        if r.headers.get("x-cache"):
            cdn.append("кэш-прокси")
    except Exception:
        pass
    lines.append("  HTTP-сервер: %s" % server)
    if powered != "—":
        lines.append("  X-Powered-By: %s" % powered)
    if cdn:
        lines.append("  CDN/прокси: %s" % ", ".join(sorted(set(cdn))))
    if title and title != "—":
        lines.append("  Заголовок сайта: %s" % title)
    cf = cert_fields(host, timeout)
    if cf:
        parts = []
        if cf.get("cn"):
            parts.append("CN=%s" % cf["cn"])
        if cf.get("org"):
            parts.append("O=%s" % cf["org"])
        if cf.get("issuer"):
            parts.append("издатель=%s" % cf["issuer"])
        if cf.get("not_after"):
            parts.append("до %s" % cf["not_after"])
        lines.append("  TLS-сертификат: " + ", ".join(parts))
    lines.append("")

    di = domain_owner(host, timeout)
    lines.append("ВЛАДЕЛЕЦ ДОМЕНА (публичные данные)")
    lines.append("  Источник: %s" % di.get("source", "—"))
    if di.get("registrar"):
        lines.append("  Регистратор: %s" % di["registrar"])
    owner = di.get("registrant")
    if owner and "redact" in owner.lower():
        owner = None
    lines.append("  Владелец (registrant): %s" %
                 (owner or "не раскрыт (приватность WHOIS/RDAP)"))
    if di.get("registrant_country"):
        lines.append("  Страна регистранта: %s" % di["registrant_country"])
    if di.get("created"):
        lines.append("  Создан: %s" % di["created"])
    if di.get("expires"):
        line = "  Истекает: %s" % di["expires"]
        dt = _parse_any_date(di["expires"])
        if dt:
            now = datetime.now(dt.tzinfo) if dt.tzinfo else datetime.now()
            line += " (%d дн.)" % (dt - now).days
        lines.append(line)
    if di.get("abuse"):
        lines.append("  Abuse-контакт: %s" % di["abuse"])
    if di.get("ns"):
        lines.append("  NS: %s" % di["ns"])
    if di.get("status"):
        lines.append("  Статус: %s" % di["status"])
    lines.append("")

    lines.append("ВЫВОД")
    if primary:
        hosting = "—"
        if j:
            hosting = j.get("isp") or (j.get("connection") or {}).get("org") or "—"
        lines.append("  IP сервера: %s" % primary)
        lines.append("  Обслуживает: %s" % hosting)
    lines.append("  Владелец по регистратору: %s" % (owner or "скрыт"))
    if not owner and cf.get("org"):
        lines.append("  Признак владельца по TLS: %s" % cf["org"])
    lines.append("")
    lines.append("IP — это адрес, который отдаёт DNS. У CDN (Cloudflare, Akamai)")
    lines.append("это edge-узел, а не origin-сервер. Владелец в WHOIS может быть")
    lines.append("скрыт по закону о персональных данных; такие данные не деанонимизируются.")
    return "\n".join(lines)


# ------------------------------------------------------------- batches -----
def batch_ip(lines, do_ptr=True, timeout=4.0):
    """Пакетный разбор IP: тип, версия, PTR, офлайн-гео. До 100 строк."""
    rows = []
    for raw in lines[:100]:
        value = (raw or "").strip()
        if not value:
            continue
        try:
            obj = ipaddress.ip_address(value)
        except Exception:
            rows.append([value, "—", "—", "—", "неверный IP"])
            continue
        version = "IPv6" if obj.version == 6 else "IPv4"
        ptr = _ptr(value, timeout) if (do_ptr and obj.is_global) else ""
        geo = geo_offline(int(obj)) if obj.version == 4 else ""
        rows.append([value, classify_ip(obj), version, ptr or "", geo or ""])
    return rows


def compare_files(path_a, path_b):
    """Сравнение двух файлов по потокам: размер, первый differing байт, SHA-256."""
    for p in (path_a, path_b):
        if not os.path.isfile(p):
            return "Файл не найден: %s" % p
    try:
        size_a = os.path.getsize(path_a)
        size_b = os.path.getsize(path_b)
        same = True
        first_diff = None
        offset = 0
        with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
            while True:
                ca = fa.read(1 << 20)
                cb = fb.read(1 << 20)
                if ca != cb:
                    same = False
                    limit = min(len(ca), len(cb))
                    for i in range(limit):
                        if ca[i] != cb[i]:
                            first_diff = offset + i
                            break
                    if first_diff is None:
                        first_diff = offset + limit
                    break
                if not ca and not cb:
                    break
                offset += len(ca)
        ha = hash_file(path_a).get("sha256", "—")
        hb = hash_file(path_b).get("sha256", "—")
    except Exception as e:
        return "Ошибка сравнения: %s" % type(e).__name__
    lines = ["Файл A: %s" % path_a,
             "  размер: %d Б, SHA-256: %s" % (size_a, ha),
             "Файл B: %s" % path_b,
             "  размер: %d Б, SHA-256: %s" % (size_b, hb),
             ""]
    if same:
        lines.append("ИТОГ: файлы идентичны")
    else:
        lines.append("ИТОГ: файлы различаются")
        if first_diff is not None:
            lines.append("Первое различие: байт №%d" % first_diff)
            if size_a != size_b:
                lines.append("Размеры различаются на %d Б" % abs(size_a - size_b))
    return "\n".join(lines)


# ---------------------------------------------------------------- text -----
def url_fields(url):
    info = urlinfo(url)
    lines = ["Схема:      %s" % info["scheme"],
             "Хост:       %s" % info["hostname"],
             "Порт:       %s" % info["port"],
             "Путь:       %s" % info["path"],
             "Query:      %s" % info["query"],
             "Фрагмент:   %s" % info["fragment"]]
    if info["params_list"]:
        lines.append("")
        lines.append("Параметры:")
        for key, values in info["params_list"].items():
            lines.append("  %s = %s" % (key, ", ".join(values)))
    return "\n".join(lines)


def html_escape(text):
    return html.escape(text, quote=True)


def html_unescape(text):
    return html.unescape(text)


def dns_query(domain, rtype="A", timeout=6.0):
    """Один DNS-запрос произвольного типа."""
    if not _HAVE_DNS:
        return "dnspython недоступен."
    if not re.match(r"^[A-Za-z0-9.\-]+\.[A-Za-z]{1,63}$", domain):
        return "Некорректное имя домена."
    rtype = (rtype or "A").strip().upper()
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    try:
        ans = resolver.resolve(domain, rtype)
        values = [str(x) for x in ans]
        if not values:
            return "Нет записей %s." % rtype
        lines = ["[%s] %s" % (rtype, domain)]
        lines.extend("  " + v for v in values)
        return "\n".join(lines)
    except dns.resolver.NXDOMAIN:
        return "NXDOMAIN: домен не существует."
    except dns.resolver.NoAnswer:
        return "Нет записей %s." % rtype
    except dns.resolver.NoNameservers:
        return "NS-серверы не отвечают."
    except Exception as e:
        return "Ошибка %s: %s" % (rtype, type(e).__name__)


def hash_files(paths):
    """Пакетные хэши файлов: path, size, md5, sha1, sha256, sha512, error."""
    rows = []
    for p in paths:
        r = hash_file(p)
        if "error" in r:
            rows.append([p, "", "", "", "", "", r["error"]])
        else:
            rows.append([p, str(r["size"]), r["md5"], r["sha1"],
                         r["sha256"], r["sha512"], ""])
    return rows


# ---------------------------------------------------------- image meta -----
def _gps_deg(value, ref):
    parts = [float(x) for x in value]
    while len(parts) < 3:
        parts.append(0.0)
    deg = parts[0] + parts[1] / 60.0 + parts[2] / 3600.0
    if str(ref).upper() in ("S", "W"):
        deg = -deg
    return deg


def image_metadata(path):
    """EXIF изображения: камера, дата, ПО, автор, GPS-координаты."""
    try:
        from PIL import Image, ExifTags
    except Exception:
        return "Pillow недоступен."
    try:
        im = Image.open(path)
    except Exception as e:
        return "Не удалось открыть изображение: %s" % type(e).__name__
    lines = ["Файл: %s" % path,
             "Формат: %s" % im.format,
             "Размер: %dx%d" % im.size,
             "Режим: %s" % im.mode]
    try:
        exif = im.getexif()
    except Exception:
        exif = None
    if not exif:
        lines += ["", "EXIF не найден — метаданных камеры/GPS нет."]
        return "\n".join(lines)
    data = {}
    for tag_id, value in exif.items():
        tag = ExifTags.TAGS.get(tag_id, str(tag_id))
        data[tag] = value
    interesting = [("Make", "Камера"), ("Model", "Модель"), ("LensModel", "Объектив"),
                   ("DateTimeOriginal", "Снято"), ("DateTime", "Дата"),
                   ("Software", "ПО"), ("Artist", "Автор"),
                   ("Copyright", "Копирайт"), ("ImageDescription", "Описание")]
    lines.append("")
    lines.append("EXIF-поля (%d):" % len(data))
    for tag, label in interesting:
        if tag in data:
            lines.append("  %-12s %s" % (label, str(data[tag])[:120]))
    gps = {}
    try:
        gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
    except Exception:
        try:
            gps_ifd = exif.get_ifd(0x8825)
        except Exception:
            gps_ifd = {}
    for k, v in (gps_ifd or {}).items():
        gps[ExifTags.GPSTAGS.get(k, str(k))] = v
    if gps:
        lat, lon = gps.get("GPSLatitude"), gps.get("GPSLongitude")
        if lat and lon:
            try:
                latd = _gps_deg(lat, gps.get("GPSLatitudeRef", "N"))
                lond = _gps_deg(lon, gps.get("GPSLongitudeRef", "E"))
                lines.append("")
                lines.append("GPS: %.6f, %.6f" % (latd, lond))
                lines.append("  https://www.openstreetmap.org/?mlat=%.6f&mlon=%.6f" % (latd, lond))
                lines.append("  ! Координаты сохранены в файле — уберите EXIF перед публикацией.")
            except Exception:
                pass
    used = {tag for tag, _ in interesting}
    extra = [k for k in data if k not in used][:8]
    if extra:
        lines.append("  Прочие: " + ", ".join(extra))
    lines.append("")
    lines.append("Файл только читается; метаданные не изменяются.")
    return "\n".join(lines)


# ------------------------------------------------------- subnet discovery --
def discover_hosts(cidr, timeout=0.3, workers=96):
    """Ищет хосты в частной IPv4-подсети по TCP-портам (без ICMP)."""
    try:
        net = ipaddress.ip_network((cidr or "").strip(), strict=False)
    except Exception as e:
        return "Некорректный CIDR: %s" % e
    if net.version != 4:
        return "Поддерживается только IPv4."
    if not (net.is_private or net.is_loopback or net.is_link_local):
        return "Разрешены только частные диапазоны: 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16."
    if net.num_addresses > 1024:
        return "Слишком большая сеть: максимум /22 (1024 адреса)."
    hosts = list(net.hosts())
    if not hosts:
        return "В этой сети нет адресов для проверки."

    def probe(ip):
        for port in (80, 443, 22, 445, 3389, 8080):
            try:
                with socket.create_connection((str(ip), port), timeout=timeout):
                    return str(ip)
            except Exception:
                continue
        return None

    found = []
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(hosts)))) as ex:
        for result in ex.map(probe, hosts):
            if result:
                found.append(result)
    found.sort(key=lambda x: int(ipaddress.ip_address(x)))
    lines = ["Сеть: %s" % net,
             "Проверено адресов: %d" % len(hosts),
             "Найдено хостов: %d" % len(found),
             ""]
    lines.extend("  " + ip for ip in found)
    if not found:
        lines.append("  Хосты не ответили на TCP 80/443/22/445/3389/8080.")
    lines.append("")
    lines.append("Проверка только по TCP; устройства с закрытыми портами могут не отобразиться.")
    return "\n".join(lines)


# ----------------------------------------------------------- passphrase ----
PASSPHRASE_WORDS = [
    "amber", "anchor", "apple", "arrow", "atlas", "autumn", "badge", "bamboo",
    "beacon", "birch", "blaze", "bloom", "boulder", "breeze", "bridge", "bronze",
    "brook", "cactus", "candle", "canyon", "cedar", "chalk", "cherry", "cinder",
    "cliff", "cloud", "cobalt", "comet", "copper", "coral", "cosmos", "creek",
    "crimson", "crystal", "dawn", "delta", "desert", "drift", "eagle", "echo",
    "ember", "falcon", "feather", "field", "flame", "flint", "forest", "fossil",
    "frost", "galaxy", "garden", "glacier", "granite", "grape", "harbor", "hazel",
    "heron", "honey", "indigo", "island", "ivory", "jade", "jasper", "jungle",
    "kettle", "lagoon", "lantern", "lemon", "lilac", "lotus", "lunar", "maple",
    "marble", "meadow", "meteor", "mint", "mirror", "mist", "moon", "moss",
    "nectar", "nickel", "noble", "north", "oasis", "ocean", "olive", "onyx",
    "opal", "orbit", "orchid", "otter", "pearl", "pebble", "pepper", "pine",
    "planet", "plum", "polar", "pond", "prism", "quartz", "quill", "rain",
    "raven", "reef", "ridge", "river", "robin", "rock", "rose", "ruby",
    "sage", "sail", "sand", "sapphire", "scarlet", "shadow", "shell", "silver",
    "sky", "slate", "snow", "solar", "spark", "spring", "spruce", "star",
    "steel", "stone", "storm", "stream", "summit", "sun", "sunset", "swamp",
    "swift", "thyme", "tide", "tiger", "timber", "topaz", "trail", "tulip",
    "valley", "velvet", "violet", "walnut", "wave", "willow", "wind", "winter",
    "wolf", "wood", "zephyr",
]


def generate_passphrase(words=4, sep="-", add_number=True):
    """Парольная фраза из случайных слов; возвращает строку."""
    try:
        count = max(3, min(8, int(words)))
    except Exception:
        count = 4
    picked = [secrets.choice(PASSPHRASE_WORDS) for _ in range(count)]
    if add_number:
        picked.append(str(secrets.randbelow(90) + 10))
    return sep.join(picked)