#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Утренняя сводка по ежедневнику «График работ».
Читает state.json из Cloud.ru S3 и собирает письмо/сообщение:
  • что на сегодня
  • что на завтра
  • если на завтра записей нет — «Завтра выходной»

Запуск:
  python3 digest.py                 # показать текст в консоли (ничего не отправлять)
  python3 digest.py --send-email    # отправить письмо (параметры SMTP из env)
"""
import base64, hashlib, hmac, json, os, re, sys, urllib.parse, urllib.request
import datetime as dt
from email.message import EmailMessage
import smtplib

# ---------- доступ к бакету (те же ключи, что в странице) ----------
# Ключи доступа НЕ хранятся в файле — только в переменных окружения (секретах GitHub).
S3 = {
    "bucket":   os.getenv("S3_BUCKET",  ""),
    "keyId":    os.getenv("S3_KEY_ID",  ""),
    "secret":   os.getenv("S3_SECRET",  ""),
    "tenant":   os.getenv("S3_TENANT",  ""),
    "endpoint": os.getenv("S3_ENDPOINT","https://s3.cloud.ru"),
    "region":   os.getenv("S3_REGION",  "ru-central-1"),
    "object":   os.getenv("S3_OBJECT",  "state.json"),
}
_missing = [k for k in ("bucket", "keyId", "secret", "tenant") if not S3[k]]
if _missing:
    raise SystemExit("Не заданы переменные окружения: " +
                     ", ".join({"bucket":"S3_BUCKET","keyId":"S3_KEY_ID",
                                "secret":"S3_SECRET","tenant":"S3_TENANT"}[k] for k in _missing))

def _sign(k, msg):
    return hmac.new(k, msg, hashlib.sha256).digest()

def presigned_get_url(key, expires=600):
    host = urllib.parse.urlsplit(S3["endpoint"]).netloc
    now = dt.datetime.now(dt.timezone.utc)
    amz = now.strftime("%Y%m%dT%H%M%SZ"); day = amz[:8]
    scope = f"{day}/{S3['region']}/s3/aws4_request"
    path = f"/{S3['bucket']}/{key}"
    q = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"{S3['tenant']}:{S3['keyId']}/{scope}",
        "X-Amz-Date": amz,
        "X-Amz-Expires": str(expires),
        "X-Amz-SignedHeaders": "host",
    }
    enc = "&".join(
        urllib.parse.quote(k, safe="-_.~") + "=" + urllib.parse.quote(v, safe="-_.~")
        for k, v in sorted(q.items())
    )
    canonical = "\n".join(["GET", path, enc, f"host:{host}\n", "host", "UNSIGNED-PAYLOAD"])
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amz, scope,
        hashlib.sha256(canonical.encode()).hexdigest(),
    ])
    k = _sign(("AWS4" + S3["secret"]).encode(), day.encode())
    k = _sign(k, S3["region"].encode()); k = _sign(k, b"s3"); k = _sign(k, b"aws4_request")
    sig = hmac.new(k, string_to_sign.encode(), hashlib.sha256).hexdigest()
    return f"{S3['endpoint'].rstrip('/')}{path}?{enc}&X-Amz-Signature={sig}"

def fetch_state():
    url = presigned_get_url(S3["object"])
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"state": {"days": {}, "buy": [], "forget": []}}
        raise

def fetch_state_s3_api():
    """Тот же GET, но через S3 API (не website-эндпоинт) — на случай блокировок."""
    return fetch_state()


# ---------- резервные копии состояния ----------
BACKUP_PREFIX = os.getenv("BACKUP_PREFIX", "backup/")
BACKUP_KEEP_DAYS = int(os.getenv("BACKUP_KEEP_DAYS", "90"))

def _s3_signed(method, key="", query="", body=b"", content_type=None):
    """Запрос к S3 с подписью в заголовках (выполняется на сервере, CORS не мешает)."""
    host = urllib.parse.urlsplit(S3["endpoint"]).netloc
    now = dt.datetime.now(dt.timezone.utc)
    amz = now.strftime("%Y%m%dT%H%M%SZ"); day = amz[:8]
    scope = f"{day}/{S3['region']}/s3/aws4_request"
    payload_hash = hashlib.sha256(body).hexdigest()
    hdrs = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz}
    if content_type:
        hdrs["content-type"] = content_type
    keys = sorted(hdrs)
    canonical_headers = "".join(f"{k}:{hdrs[k]}\n" for k in keys)
    signed = ";".join(keys)
    path = f"/{S3['bucket']}" + (f"/{key}" if key else "")
    canonical_request = "\n".join([method, path, query, canonical_headers, signed, payload_hash])
    string_to_sign = "\n".join(["AWS4-HMAC-SHA256", amz, scope,
                                 hashlib.sha256(canonical_request.encode()).hexdigest()])
    k = _sign(("AWS4" + S3["secret"]).encode(), day.encode())
    k = _sign(k, S3["region"].encode()); k = _sign(k, b"s3"); k = _sign(k, b"aws4_request")
    sig = hmac.new(k, string_to_sign.encode(), hashlib.sha256).hexdigest()
    url = f"{S3['endpoint'].rstrip('/')}{path}" + (f"?{query}" if query else "")
    req = urllib.request.Request(url, data=body if method in ("PUT", "POST") else None, method=method)
    for key_name, val in hdrs.items():
        if key_name != "host":
            req.add_header(key_name, val)
    req.add_header("Authorization",
                   f"AWS4-HMAC-SHA256 Credential={S3['tenant']}:{S3['keyId']}/{scope}, "
                   f"SignedHeaders={signed}, Signature={sig}")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def backup_state(raw, force=False):
    """Кладёт копию state.json в backup/state-ГГГГ-ММ-ДД.json и чистит старые копии."""
    if raw is None:
        return "нет данных для копии"
    today = dt.date.today().isoformat()
    key = f"{BACKUP_PREFIX}state-{today}.json"
    status, body = _s3_signed("PUT", key, body=raw, content_type="application/json")
    if status not in (200, 201):
        return f"ошибка копии {status}: {body[:120].decode('utf-8', 'ignore')}"
    removed = 0
    cutoff = (dt.date.today() - dt.timedelta(days=BACKUP_KEEP_DAYS)).isoformat()
    st, listing = _s3_signed("GET", "", query=urllib.parse.urlencode(
        {"list-type": "2", "prefix": BACKUP_PREFIX}))
    if st == 200:
        for k in re.findall(r"<Key>([^<]+)</Key>", listing.decode("utf-8", "ignore")):
            m = re.search(r"(\d{4}-\d{2}-\d{2})\.json$", k)
            if m and m.group(1) < cutoff:
                dst, _ = _s3_signed("DELETE", k)
                if dst in (200, 204):
                    removed += 1
    return f"{key} ({len(raw)} байт)" + (f", удалено старых: {removed}" if removed else "")

def list_backups():
    st, listing = _s3_signed("GET", "", query=urllib.parse.urlencode(
        {"list-type": "2", "prefix": BACKUP_PREFIX}))
    if st != 200:
        return [f"ошибка списка {st}"]
    keys = sorted(re.findall(r"<Key>([^<]+)</Key>", listing.decode("utf-8", "ignore")))
    return keys or ["копий пока нет"]

def restore_state(date_str):
    """Возвращает state.json из копии за указанную дату (ГГГГ-ММ-ДД)."""
    key = f"{BACKUP_PREFIX}state-{date_str}.json"
    st, body = _s3_signed("GET", key)
    if st != 200:
        return f"копия {key} не найдена (HTTP {st})"
    st2, resp = _s3_signed("PUT", S3["object"], body=body, content_type="application/json")
    if st2 not in (200, 201):
        return f"ошибка восстановления {st2}: {resp[:120].decode('utf-8','ignore')}"
    return f"state.json восстановлен из {key} ({len(body)} байт)"

# ---------- форматирование ----------
DOW_SHORT = ["пн","вт","ср","чт","пт","сб","вс"]
DOW = ["понедельник","вторник","среда","четверг","пятница","суббота","воскресенье"]
MONTHS = ["января","февраля","марта","апреля","мая","июня","июля",
          "августа","сентября","октября","ноября","декабря"]

def human_date(d):
    return f"{DOW[d.weekday()]}, {d.day} {MONTHS[d.month-1]}"

def short_date(d):
    return f"{DOW_SHORT[d.weekday()]}, {d.day:02d}.{d.month:02d}"

def money(v):
    try: return f"{int(float(v)):,}".replace(",", " ") + " ₽"
    except Exception: return ""

def plural(n):
    if n % 10 == 1 and n % 100 != 11: return "задача"
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14: return "задачи"
    return "задач"

def entry_lines(e, n=None):
    head = e.get("title") or e.get("text") or "—"
    num = f"{n}) " if n else "• "
    lines = [f" {num}{head}".rstrip()]
    meta = []
    if e.get("time"):  meta.append("⏰ " + str(e["time"]))
    if e.get("name"):  meta.append("👤 " + str(e["name"]))
    if e.get("addr"):  meta.append("📍 " + str(e["addr"]))
    if e.get("phone"): meta.append("📞 " + str(e["phone"]))
    if meta: lines.append("    " + " · ".join(meta))
    if e.get("text") and e.get("title"): lines.append("    " + str(e["text"]))
    cash = []
    if e.get("total"):   cash.append("сумма " + money(e["total"]))
    if e.get("advance"): cash.append("аванс " + money(e["advance"]))
    if e.get("rest"):    cash.append("остаток " + money(e["rest"]))
    if cash: lines.append("    💰 " + ", ".join(cash))
    if e.get("note"): lines.append("    📝 " + str(e["note"]))
    return lines

def day_section(st, date, prefix):
    """Возвращает список строк для одного дня."""
    day = (st.get("days") or {}).get(date.isoformat()) or {}
    entries = day.get("entries") or []
    is_off = day.get("type") == "off"
    head = f"{prefix.upper()} — {human_date(date)}"
    if entries:
        head += f" · {len(entries)} {plural(len(entries))}" + (" (выходной)" if is_off else "")
        out = [head]
        for i, e in enumerate(entries, 1):
            out += entry_lines(e, i)
        return out
    if is_off:
        return [head, " Выходной — записей нет."]
    if prefix == "Завтра":
        return [head, " Завтра выходной 🎉"]
    return [head, " На сегодня записей нет."]

def build_digest(state, today=None):
    today = today or dt.date.today()
    tomorrow = today + dt.timedelta(days=1)
    st = state.get("state", state)

    lines = ["Доброе утро!", ""]
    lines += day_section(st, today, "Сегодня")
    lines += [""]
    lines += day_section(st, tomorrow, "Завтра")

    forget = [i.get("text","") for i in (st.get("forget") or []) if i.get("text")]
    buy    = [i.get("text","") for i in (st.get("buy") or []) if i.get("text")]
    if forget:
        lines += ["", "⭐ НЕ ЗАБЫТЬ"] + [f" • {t}" for t in forget]
    if buy:
        lines += ["", "📦 КУПИТЬ"] + [f" • {t}" for t in buy]
    lines += ["", "—", "ЕЖЕДНЕВНИК: https://grafik-works.s3-website.cloud.ru/index.html"]

    text = "\n".join(lines).strip() + "\n"
    n_today = len(((st.get("days") or {}).get(today.isoformat()) or {}).get("entries") or [])
    n_tomorrow = len(((st.get("days") or {}).get(tomorrow.isoformat()) or {}).get("entries") or [])
    subject = f"График на {today.strftime('%d.%m')}: сегодня {n_today}, завтра {n_tomorrow or 'выходной' if n_tomorrow==0 else n_tomorrow}"
    return subject, text

def build_html(text):
    out = []
    for line in text.split("\n"):
        esc = line.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
        if line.startswith(("СЕГОДНЯ","ЗАВТРА")):
            out.append(f"<h3 style='margin:18px 0 6px;font-size:16px;color:#111'>{esc}</h3>")
        elif line.startswith(("⭐","📦")):
            out.append(f"<p style='margin:16px 0 4px;font-weight:600;color:#111'>{esc}</p>")
        elif "выходной" in line.lower():
            out.append(f"<p style='margin:4px 0;font-size:15px;color:#2e7d32'>{esc}</p>")
        elif line.strip() == "":
            out.append("<div style='height:4px'></div>")
        else:
            out.append(f"<div style='font-size:14px;line-height:1.55;color:#222;white-space:pre-wrap'>{esc}</div>")
    return ("<div style='font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;"
            "max-width:580px;padding:4px'>" + "".join(out) + "</div>")

# ---------- отправка ----------
def send_email(subject, text, html):
    host = os.environ["SMTP_HOST"]; port = int(os.getenv("SMTP_PORT", "465"))
    user = os.environ["SMTP_USER"]; pwd = os.environ["SMTP_PASS"]
    to   = [a.strip() for a in os.environ["MAIL_TO"].split(",") if a.strip()]
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.getenv("MAIL_FROM", user)
    msg["To"] = ", ".join(to)
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=30) as s:
            s.login(user, pwd); s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=30) as s:
            s.starttls(); s.login(user, pwd); s.send_message(msg)
    return to

def tg_whoami():
    """Показать chat_id: напишите боту любое сообщение и запустите с --tg-whoami."""
    token = os.environ.get("TG_BOT_TOKEN")
    if not token:
        print("Не задан TG_BOT_TOKEN"); return
    with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/getUpdates", timeout=30) as r:
        data = json.loads(r.read().decode())
    chats = {}
    for upd in data.get("result", []):
        msg = upd.get("message") or upd.get("edited_message") or {}
        ch = msg.get("chat") or {}
        if ch.get("id"):
            chats[ch["id"]] = ch.get("first_name") or ch.get("title") or ch.get("username") or ""
    if not chats:
        print("Сообщений боту пока не было — напишите ему в Telegram и повторите")
    for cid, name in chats.items():
        print(f"chat_id: {cid}  ({name})")

def send_email_brevo(subject, text, html):
    """Отправка через Brevo API: нужен только ключ API, пароль приложения не требуется.
    Бесплатный тариф — 300 писем в сутки. Адрес отправителя нужно подтвердить в кабинете Brevo."""
    key = os.environ["BREVO_KEY"]
    sender = os.getenv("MAIL_FROM") or os.getenv("SMTP_USER") or os.getenv("MAIL_TO")
    to = [a.strip() for a in os.environ["MAIL_TO"].split(",") if a.strip()]
    payload = json.dumps({
        "sender": {"email": sender, "name": "График работ"},
        "to": [{"email": t} for t in to],
        "subject": subject,
        "textContent": text,
        "htmlContent": html,
    }).encode()
    req = urllib.request.Request("https://api.brevo.com/v3/smtp/email", data=payload)
    req.add_header("api-key", key)
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json")
    with urllib.request.urlopen(req, timeout=30) as r:
        return "brevo " + str(r.status) + " → " + ", ".join(to)

def send_email_any(subject, text, html):
    """SMTP, если задан SMTP_HOST; иначе Brevo, если задан BREVO_KEY."""
    if os.getenv("SMTP_HOST") and os.getenv("SMTP_PASS"):
        return ", ".join(send_email(subject, text, html))
    if os.getenv("BREVO_KEY"):
        return send_email_brevo(subject, text, html)
    raise RuntimeError("не настроен ни SMTP, ни BREVO_KEY")

def send_telegram(text):
    """Telegram-бот: бесплатно, настройка 5 минут (@BotFather)."""
    token = os.environ["TG_BOT_TOKEN"]; chat = os.environ["TG_CHAT_ID"]
    data = urllib.parse.urlencode({"chat_id": chat, "text": text,
                                   "disable_web_page_preview": "true"}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
    with urllib.request.urlopen(req, timeout=30) as r:
        return "telegram " + str(r.status)

def send_whatsapp_twilio(text):
    """WhatsApp через Twilio (sandbox или боевой номер)."""
    sid = os.environ["TWILIO_SID"]; token = os.environ["TWILIO_TOKEN"]
    frm = os.getenv("TWILIO_FROM", "whatsapp:+14155238886")
    to  = os.environ["WA_TO"]  # вида whatsapp:+79160000000
    data = urllib.parse.urlencode({"From": frm, "To": to, "Body": text}).encode()
    req = urllib.request.Request(
        f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json", data=data)
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{sid}:{token}".encode()).decode())
    with urllib.request.urlopen(req, timeout=30) as r:
        return "twilio " + str(r.status)

def send_whatsapp_meta(text):
    """WhatsApp Cloud API (Meta): нужен business-аккаунт и одобренный шаблон."""
    token = os.environ["WA_TOKEN"]; phone_id = os.environ["WA_PHONE_ID"]
    to = os.environ["WA_TO"].replace("whatsapp:", "").replace("+", "")
    payload = json.dumps({
        "messaging_product": "whatsapp", "to": to, "type": "text",
        "text": {"body": text}
    }).encode()
    req = urllib.request.Request(f"https://graph.facebook.com/v20.0/{phone_id}/messages", data=payload)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30) as r:
        return "meta " + str(r.status)

if __name__ == "__main__":
    if "--tg-whoami" in sys.argv:
        tg_whoami(); sys.exit(0)
    if "--list-backups" in sys.argv:
        for k in list_backups():
            print(" ", k)
        sys.exit(0)
    if "--restore" in sys.argv:
        date_str = sys.argv[sys.argv.index("--restore") + 1]
        print(restore_state(date_str))
        sys.exit(0)

    raw = None
    try:
        with urllib.request.urlopen(presigned_get_url(S3["object"]), timeout=30) as r:
            raw = r.read()
        state = json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        state = {"state": {"days": {}, "buy": [], "forget": []}}
    subject, text = build_digest(state)
    print("ТЕМА:", subject)
    print("-" * 50)
    print(text)
    if "--backup" in sys.argv:
        print("Резервная копия:", backup_state(raw))
    if "--send-all" in sys.argv:
        if os.getenv("MAIL_TO") and (os.getenv("BREVO_KEY") or (os.getenv("SMTP_HOST") and os.getenv("SMTP_PASS"))):
            print("Почта:", send_email_any(subject, text, build_html(text)))
        if os.getenv("TG_BOT_TOKEN") and os.getenv("TG_CHAT_ID"):
            print("Telegram:", send_telegram(text))
    if "--send-telegram" in sys.argv:
        print("Отправлено:", send_telegram(text))
    if "--send-whatsapp" in sys.argv:
        if os.getenv("TWILIO_SID"):
            print("Отправлено:", send_whatsapp_twilio(text))
        else:
            print("Отправлено:", send_whatsapp_meta(text))
    if "--send-email" in sys.argv:
        print("Отправлено:", send_email_any(subject, text, build_html(text)))

