# -*- coding: utf-8 -*-
"""Проверка контактов: международные телефоны и e-mail.

Телефон: страна, E.164, формат, тип номера, оператор (РФ), правдоподобность длины.
E-mail: синтаксис, IDN, MX/A-записи, одноразовые домены, ролевые ящики, опечатки.
"""
import re
import socket

from data import OPERATORS, CITY_CODES

try:
    import dns.resolver
    _HAVE_DNS = True
except Exception:  # pragma: no cover
    _HAVE_DNS = False

# код страны -> (название, мин. длина национального номера, макс. длина)
COUNTRY_CODES = {
    "7": ("Россия / Казахстан", 10, 10),
    "375": ("Беларусь", 9, 9),
    "380": ("Украина", 9, 9),
    "373": ("Молдова", 8, 8),
    "374": ("Армения", 8, 8),
    "994": ("Азербайджан", 9, 9),
    "995": ("Грузия", 9, 9),
    "996": ("Кыргызстан", 9, 9),
    "998": ("Узбекистан", 9, 9),
    "992": ("Таджикистан", 9, 9),
    "370": ("Литва", 8, 8),
    "371": ("Латвия", 8, 8),
    "372": ("Эстония", 7, 8),
    "48": ("Польша", 9, 9),
    "49": ("Германия", 10, 11),
    "33": ("Франция", 9, 9),
    "39": ("Италия", 9, 10),
    "34": ("Испания", 9, 9),
    "351": ("Португалия", 9, 9),
    "31": ("Нидерланды", 9, 9),
    "32": ("Бельгия", 8, 9),
    "41": ("Швейцария", 9, 9),
    "43": ("Австрия", 10, 11),
    "45": ("Дания", 8, 8),
    "46": ("Швеция", 9, 9),
    "47": ("Норвегия", 8, 8),
    "358": ("Финляндия", 9, 10),
    "420": ("Чехия", 9, 9),
    "421": ("Словакия", 9, 9),
    "36": ("Венгрия", 9, 9),
    "40": ("Румыния", 9, 9),
    "359": ("Болгария", 8, 9),
    "381": ("Сербия", 9, 9),
    "385": ("Хорватия", 9, 9),
    "386": ("Словения", 8, 8),
    "30": ("Греция", 10, 10),
    "90": ("Турция", 10, 10),
    "972": ("Израиль", 9, 9),
    "971": ("ОАЭ", 9, 9),
    "86": ("Китай", 11, 11),
    "91": ("Индия", 10, 10),
    "81": ("Япония", 10, 10),
    "82": ("Южная Корея", 9, 10),
    "65": ("Сингапур", 8, 8),
    "61": ("Австралия", 9, 9),
    "64": ("Новая Зеландия", 8, 9),
    "1": ("США / Канада", 10, 10),
    "44": ("Великобритания", 10, 10),
    "27": ("ЮАР", 9, 9),
    "20": ("Египет", 10, 10),
    "234": ("Нигерия", 10, 10),
    "254": ("Кения", 9, 9),
    "212": ("Марокко", 9, 9),
    "216": ("Тунис", 8, 8),
    "55": ("Бразилия", 10, 11),
    "52": ("Мексика", 10, 10),
    "54": ("Аргентина", 10, 10),
    "56": ("Чили", 9, 9),
    "57": ("Колумбия", 10, 10),
    "51": ("Перу", 9, 9),
}
_CODES_BY_LEN = sorted(COUNTRY_CODES, key=len, reverse=True)

DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "temp-mail.org", "10minutemail.com",
    "guerrillamail.com", "sharklasers.com", "yopmail.com", "throwawaymail.com",
    "trashmail.com", "getnada.com", "dispostable.com", "maildrop.cc",
    "fakeinbox.com", "tempinbox.com", "mintemail.com", "mailnesia.com",
    "spamgourmet.com", "mytemp.email", "emailondeck.com", "moakt.com",
    "1secmail.com", "burnermail.io", "mailcatch.com", "inboxkitten.com",
    "tempr.email", "discard.email", "mailsac.com", "emailfake.com",
    "generator.email", "cock.li",
}
ROLE_ACCOUNTS = {
    "admin", "administrator", "info", "support", "sales", "hr", "office",
    "help", "helpdesk", "billing", "postmaster", "webmaster", "noreply",
    "no-reply", "marketing", "contact", "mail", "root", "abuse", "security",
}
COMMON_DOMAINS = [
    "gmail.com", "yandex.ru", "ya.ru", "mail.ru", "bk.ru", "list.ru",
    "inbox.ru", "internet.ru", "rambler.ru", "outlook.com", "hotmail.com",
    "live.com", "icloud.com", "me.com", "yahoo.com", "proton.me",
    "googlemail.com",
]


def _levenshtein(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _group(national, sizes):
    out, i = [], 0
    for s in sizes:
        if i >= len(national):
            break
        out.append(national[i:i + s])
        i += s
    if i < len(national):
        out.append(national[i:])
    return " ".join(out)


def _format_phone(cc, nat, country):
    if cc == "7":
        if len(nat) == 10:
            return "+7 (%s) %s-%s-%s" % (nat[:3], nat[3:6], nat[6:8], nat[8:10])
    if cc == "375" and len(nat) == 9:
        return "+375 (%s) %s-%s-%s" % (nat[:2], nat[2:5], nat[5:7], nat[7:9])
    if cc == "380" and len(nat) == 9:
        return "+380 (%s) %s-%s-%s" % (nat[:2], nat[2:5], nat[5:7], nat[7:9])
    if cc == "1" and len(nat) == 10:
        return "+1 (%s) %s-%s" % (nat[:3], nat[3:6], nat[6:10])
    return ("+%s " % cc) + _group(nat, (3, 3, 2, 2))


def _ru_type(nat):
    if len(nat) != 10:
        return "—", "Неверная длина для РФ"
    code = nat[:3]
    if nat[0] == "9":
        return "Мобильный", ""
    if code == "800":
        return "Бесплатный вызов (8-800)", ""
    if code in CITY_CODES:
        return "Городской (%s)" % CITY_CODES[code].replace(" (городской)", ""), ""
    if nat[0] in "348":
        return "Городской / зоновый", "Город по коду не определён"
    return "Нестандартный код", "Проверьте код оператора/города"


def parse_phone(raw):
    """Разбор международного номера с проверкой правдоподобности."""
    res = {"ok": False, "raw": raw, "warnings": []}
    if not raw or not str(raw).strip():
        res["error"] = "Номер пустой"
        return res
    s = str(raw).strip()
    has_plus = s.startswith("+")
    digits = re.sub(r"\D", "", s)
    if not digits:
        res["error"] = "В номере нет цифр"
        return res

    # локальные российские форматы без +
    if not has_plus and len(digits) == 11 and digits[0] in "78":
        cc, nat = "7", digits[1:]
    elif not has_plus and len(digits) == 10 and digits[0] == "9":
        cc, nat = "7", digits
    else:
        cc = None
        for code in _CODES_BY_LEN:
            if digits.startswith(code):
                cc = code
                break
        if cc is None:
            res["error"] = "Не удалось определить код страны (нужен формат +<код><номер>)"
            return res
        nat = digits[len(cc):]

    # +7: Россия или Казахстан
    country = COUNTRY_CODES[cc][0]
    if cc == "7":
        if nat[:1] in "67" and len(nat) == 10:
            country = "Казахстан"
        else:
            country = "Россия"
    lo, hi = COUNTRY_CODES[cc][1], COUNTRY_CODES[cc][2]

    res.update({
        "ok": True,
        "country_code": "+" + cc,
        "country": country,
        "national": nat,
        "e164": "+" + cc + nat,
        "digits": digits,
    })

    # тип и оператор
    ptype, note = "—", ""
    if cc == "7" and country == "Россия" and len(nat) == 10:
        ptype, note = _ru_type(nat)
        if nat[0] == "9":
            op = OPERATORS.get(nat[:3])
            res["operator"] = op or None
            if not op:
                res["warnings"].append("Код %s отсутствует в офлайн-базе операторов" % nat[:3])
        elif nat[:3] in CITY_CODES:
            res["operator"] = None
        else:
            res["operator"] = None
    elif cc == "7" and country == "Казахстан":
        ptype = "Мобильный (KZ)" if nat[:1] in "67" else "Городской (KZ)"
        res["operator"] = None
    else:
        ptype = "Не определён (нет базы для страны)"
        res["operator"] = None

    res["type"] = ptype
    if note:
        res["warnings"].append(note)

    # регион: только для городских кодов; мобильные коды РФ федеральные
    region, region_note = None, ""
    if cc == "7" and country == "Россия" and len(nat) == 10:
        code = nat[:3]
        if code == "800":
            region_note = "сервисный номер, город не определяется"
        elif code in CITY_CODES:
            region = CITY_CODES[code].replace(" (городской)", "")
            region_note = "определено по коду города"
        elif nat[0] == "9":
            region_note = "мобильные коды в РФ федеральные: регион по коду не определяется"
        else:
            region_note = "код не найден в офлайн-базе городов"
    else:
        region_note = "нет офлайн-базы регионов для этой страны"
    res["region"] = region
    res["region_note"] = region_note
    if cc == "7" and country == "Россия":
        if ptype == "Мобильный":
            res["warnings"].append(
                "Оператор определён по коду; после переноса номера (MNP) может отличаться")
        elif region:
            res["warnings"].append(
                "Город определён по коду зоны; внутри зоны возможны другие населённые пункты")

    res["formatted"] = _format_phone(cc, nat, country)

    # правдоподобность
    valid = lo <= len(nat) <= hi
    if not valid:
        res["warnings"].append(
            "Длина национального номера %d, ожидается %d–%d" % (len(nat), lo, hi))
    if len(cc) + len(nat) > 15:
        valid = False
        res["warnings"].append("E.164 допускает не более 15 цифр")
    if nat and nat == nat[0] * len(nat):
        res["warnings"].append("Номер состоит из одинаковых цифр")
        valid = False
    res["valid"] = valid
    res["length_ok"] = lo <= len(nat) <= hi
    return res


# ------------------------------------------------------------------ email --
_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.\-]+$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$")


def _syntax_email(addr):
    """Возвращает (normalized, error|None, warnings, local, domain)."""
    warnings = []
    s = (addr or "").strip()
    if not s:
        return None, "Пустая строка", warnings, None, None
    if s.count("@") != 1:
        return None, "Должен быть ровно один символ @", warnings, None, None
    local, domain = s.rsplit("@", 1)
    if not local or not domain:
        return None, "Пустая часть до или после @", warnings, local, domain
    if len(s) > 254:
        return None, "Адрес длиннее 254 символов", warnings, local, domain
    if len(local) > 64:
        return None, "Локальная часть длиннее 64 символов", warnings, local, domain
    if not _EMAIL_LOCAL_RE.match(local):
        return None, "Недопустимые символы в локальной части", warnings, local, domain
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return None, "Точки в локальной части расставлены неверно", warnings, local, domain
    domain_l = domain.lower()
    if domain_l.startswith(".") or domain_l.endswith(".") or ".." in domain_l:
        return None, "Точки в домене расставлены неверно", warnings, local, domain
    labels = domain_l.split(".")
    if len(labels) < 2:
        return None, "Домен должен содержать точку (example.com)", warnings, local, domain
    if len(labels[-1]) < 2:
        return None, "Слишком короткая зона домена", warnings, local, domain
    for lab in labels:
        if len(lab) > 63:
            return None, "Метка домена длиннее 63 символов", warnings, local, domain
        if not _LABEL_RE.match(lab):
            if lab.startswith("xn--"):
                continue
            return None, "Недопустимая метка домена: %s" % lab, warnings, local, domain
    if labels[-1].isdigit():
        return None, "Домен не может заканчиваться числом", warnings, local, domain
    try:
        domain_l.encode("idna")
    except Exception:
        return None, "Домен не проходит IDN-кодирование", warnings, local, domain
    if re.search(r"[A-Za-z]", domain_l):
        domain_l = domain_l.lower()
    return "%s@%s" % (local, domain_l), None, warnings, local, domain_l


def check_mx(domain, timeout=5.0):
    """Возвращает (список MX, ошибка). MX может отсутствовать — тогда A-запись."""
    if not _HAVE_DNS:
        return None, "dnspython недоступен"
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=timeout)
        mx = sorted([(int(r.preference), str(r.exchange).rstrip(".")) for r in answers])
        return mx, None
    except dns.resolver.NXDOMAIN:
        return None, "Домен не существует (NXDOMAIN)"
    except dns.resolver.NoAnswer:
        try:
            dns.resolver.resolve(domain, "A", lifetime=timeout)
            return [], None
        except Exception:
            return None, "Нет MX и A-записей"
    except dns.resolver.NoNameservers:
        return None, "NS-серверы не отвечают"
    except Exception as e:
        return None, "DNS-ошибка: %s" % type(e).__name__


_MAIL_PROVIDERS = [
    ("Google Workspace", "google.com"),
    ("Google Workspace", "googlemail.com"),
    ("Microsoft 365", "outlook.com"),
    ("Microsoft 365", "protection.outlook.com"),
    ("Яндекс 360", "yandex"),
    ("Mail.ru", "mail.ru"),
    ("Zoho Mail", "zoho"),
    ("Proton Mail", "proton"),
    ("Amazon SES", "amazonses"),
    ("SendGrid", "sendgrid"),
    ("Mailgun", "mailgun"),
]


def mx_provider(mx_list):
    if not mx_list:
        return None
    text = " ".join(host.lower() for _, host in mx_list)
    for name, key in _MAIL_PROVIDERS:
        if key in text:
            return name
    return None


def email_typo(domain):
    best = None
    for d in COMMON_DOMAINS:
        dist = _levenshtein(domain, d)
        if dist == 0:
            return None
        limit = 1 if len(domain) < 8 else 2
        if dist <= limit and (best is None or dist < best[0]):
            best = (dist, d)
    return best[1] if best else None


def validate_email(addr, mx=True, timeout=5.0, mx_cache=None):
    """Полная проверка e-mail. mx=False — только синтаксис (офлайн).
    mx_cache — словарь domain -> (mx_list, error) для пакетных проверок."""
    res = {"ok": False, "raw": addr, "warnings": [], "checks": [], "deliverable": None}
    norm, err, warns, local, domain = _syntax_email(addr)
    res["warnings"].extend(warns)
    if err:
        res["error"] = err
        res["verdict"] = "Некорректный"
        return res
    res["ok"] = True
    res["normalized"] = norm
    res["local"] = local
    res["domain"] = domain
    res["checks"].append("Синтаксис: корректен")

    if domain in DISPOSABLE_DOMAINS:
        res["disposable"] = True
        res["warnings"].append("Одноразовый/временный почтовый домен")
    else:
        res["disposable"] = False
        res["checks"].append("Домен не в списке одноразовых")

    if local.lower() in ROLE_ACCOUNTS:
        res["role"] = True
        res["warnings"].append("Ролевой ящик (%s@) — обычно не личный" % local)
    else:
        res["role"] = False

    typo = email_typo(domain)
    if typo:
        res["typo"] = typo
        res["warnings"].append("Возможна опечатка в домене: %s → %s" % (domain, typo))

    if mx:
        if mx_cache is not None and domain in mx_cache:
            mx_list, mx_err = mx_cache[domain]
        else:
            mx_list, mx_err = check_mx(domain, timeout=timeout)
            if mx_cache is not None:
                mx_cache[domain] = (mx_list, mx_err)
        if mx_err:
            hard_fail = ("NXDOMAIN" in mx_err) or ("Нет MX и A-записей" in mx_err)
            res["deliverable"] = False if hard_fail else None
            res["warnings"].append(mx_err)
            res["checks"].append("Доставка: %s" % mx_err)
        elif mx_list:
            res["mx"] = mx_list
            res["deliverable"] = True
            res["checks"].append("MX: %d записей, основной %s" %
                                 (len(mx_list), mx_list[0][1]))
            provider = mx_provider(mx_list)
            if provider:
                res["provider"] = provider
                res["checks"].append("Почтовый провайдер: %s" % provider)
        else:
            res["mx"] = []
            res["deliverable"] = True
            res["checks"].append("MX нет, но есть A-запись (доставка возможна)")
    else:
        res["mx"] = None
        res["checks"].append("MX не проверялся (офлайн)")

    if not mx:
        res["verdict"] = "Синтаксис OK (доставка не проверена)"
    elif res.get("disposable") or res.get("typo"):
        res["verdict"] = "Подозрительный"
    elif res["deliverable"] is True:
        res["verdict"] = "OK"
    elif res["deliverable"] is False:
        res["verdict"] = "Подозрительный (проблема с доменом)"
    else:
        res["verdict"] = "Синтаксис OK (домен не проверен)"
    return res


def detect_kind(line):
    s = (line or "").strip()
    if not s:
        return None
    if "@" in s:
        return "email"
    return "phone"


def validate_contact(line, mx=True):
    kind = detect_kind(line)
    if kind == "email":
        return kind, validate_email(line, mx=mx)
    if kind == "phone":
        return kind, parse_phone(line)
    return None, {"error": "Пустая строка"}
