#!/usr/bin/env python3
"""
Journal IT Top -> зашифрованный data.enc.json + уведомления в Telegram.

  python sync.py            забрать данные, сообщить в Telegram о новых оценках/пропусках/дз
  python sync.py --digest   то же + вечерний дайджест (расписание на завтра и косяки)
  python sync.py --probe    показать сырые ответы журнала (нужно для первой настройки)

Все переменные окружения описаны в README.md.
"""
import argparse
import base64
import html
import json
import os
import sys
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

TZ = ZoneInfo("Europe/Moscow")
DATA_FILE = "data.enc.json"
ITERATIONS = 200_000
LOW_MARK = int(os.environ.get("LOW_MARK") or "6")  # оценка не выше этой считается косяком

# ---------------------------------------------------------------------------
# НАСТРОЙКА API ЖУРНАЛА.
# Адреса и названия полей собраны по памяти и НЕ проверены на твоём аккаунте.
# Если что-то пришло пустым, запусти `python sync.py --probe`, посмотри реальные
# ответы и поправь только этот блок.
# ---------------------------------------------------------------------------
BASE = os.environ.get("JOURNAL_API", "https://msapi.top-academy.ru/api/v2").rstrip("/")
SITE = os.environ.get("JOURNAL_SITE", "https://journal.top-academy.ru")
PATHS = {
    "login": "/auth/login",
    "schedule": "/schedule/operations/get-by-date",  # ?date_filter=YYYY-MM-DD
    "visits": "/progress/operations/student-visits",  # посещаемость и оценки по парам
    "homework": "/homework/operations/list",  # ?page=1&type=0&status=N
    "hw_submit": "/homework/operations/create",  # multipart: id, answerText, spentTimeHour, spentTimeMin, file?
    "hw_delete": "/homework/operations/delete",  # id of submitted homework_stud
}
HW_STATUS_CODES = [0, 1, 2, 3]
# какой код статуса что значит (сверь через --probe)
HW_STATUS_MAP = {0: "overdue", 1: "checked", 2: "sent", 3: "todo"}

# для каждого поля перечислены возможные имена, берётся первое найденное
F = {
    "subject": ["spec_name", "subject_name", "name_spec", "subject"],
    "teacher": ["teacher_name", "fio_teach", "teacher"],
    "room": ["room_name", "room", "audience"],
    "start": ["started_at", "start", "time_start"],
    "end": ["finished_at", "end", "time_end"],
    "date": ["date_visit", "date", "lesson_date"],
    "topic": ["lesson_theme", "theme", "topic", "name"],
    "num": ["lesson_number", "lesson"],
    "att": ["status_was", "was", "visit"],
    "hw_mark": ["mark", "homework_mark", "grade"],
    "hw_deadline": ["overdue_time", "deadline", "due_date"],
    "hw_issued": ["creation_time", "issued", "created_at"],
    "hw_id": ["id", "homework_id"],
    "hw_file": ["filename", "file_name", "file"],
    "hw_file_path": ["file_path", "file_url", "path"],
    "hw_comment": ["comment", "description", "text_comment"],
}
MARK_FIELDS = {
    "class": ["class_work_mark"],
    "hw": ["home_work_mark"],
    "control": ["control_work_mark"],
    "lab": ["lab_work_mark"],
    "practice": ["practical_work_mark"],
    "final": ["final_work_mark"],
}
KIND_NAMES = {
    "class": "работа на паре",
    "hw": "домашка",
    "control": "контрольная",
    "lab": "лабораторная",
    "practice": "практика",
    "final": "итоговая работа",
}

# ---------------------------------------------------------------------------
# Утилиты
# ---------------------------------------------------------------------------


def env(name, required=True, default=None):
    value = os.environ.get(name, default)
    if required and not value:
        sys.exit(f"Не задана переменная окружения {name}")
    return value


def pick(item, keys, default=None):
    if isinstance(item, dict):
        for key in keys:
            if item.get(key) not in (None, ""):
                return item[key]
    return default


def as_list(value):
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("data", "items", "results", "list"):
            if isinstance(value.get(key), list):
                return value[key]
    return []


def num(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number == 0:
        return None
    return int(number) if number == int(number) else number


def hhmm(value):
    text = str(value or "")
    if "T" in text:
        text = text.split("T", 1)[1]
    elif " " in text:
        text = text.split(" ", 1)[1]
    return text[:5]


def day(value):
    return str(value or "")[:10]


def esc(value):
    return html.escape(str(value or ""))


def fmt_date(iso):
    dt = datetime.strptime(iso, "%Y-%m-%d")
    names = ["пн", "вт", "ср", "чт", "пт", "сб", "вс"]
    months = ["янв", "фев", "мар", "апр", "мая", "июн", "июл", "авг", "сен", "окт", "ноя", "дек"]
    return f"{names[dt.weekday()]}, {dt.day} {months[dt.month - 1]}"


# ---------------------------------------------------------------------------
# Журнал
# ---------------------------------------------------------------------------


def login(session):
    city = os.environ.get("JOURNAL_CITY")
    payload = {
        "application_key": env("JOURNAL_APP_KEY"),
        "id_city": int(city) if city else None,
        "username": env("JOURNAL_LOGIN"),
        "password": env("JOURNAL_PASSWORD"),
    }
    response = session.post(BASE + PATHS["login"], json=payload, timeout=30)
    if response.status_code >= 400:
        sys.exit(f"Журнал не пустил (код {response.status_code}). Проверь логин, пароль, JOURNAL_APP_KEY.")
    token = pick(response.json(), ["access_token", "token"])
    if not token:
        sys.exit("Журнал не вернул токен. Запусти с --probe и посмотри ответ входа.")
    session.headers["Authorization"] = "Bearer " + token


def get_json(session, path, params=None):
    response = session.get(BASE + path, params=params, timeout=30)
    response.raise_for_status()
    return response.json()


def fetch_raw(session, today):
    raw = {"schedule": [], "visits": None, "homework": []}
    for offset in range(8):
        iso = (today + timedelta(days=offset)).isoformat()
        items = get_json(session, PATHS["schedule"], {"date_filter": iso})
        raw["schedule"].append({"date": iso, "items": items})
    raw["visits"] = get_json(session, PATHS["visits"])
    for code in HW_STATUS_CODES:
        collected = []
        for page in range(1, 11):
            chunk = as_list(get_json(session, PATHS["homework"], {"page": page, "type": 0, "status": code}))
            if not chunk:
                break
            collected.extend(chunk)
        raw["homework"].append([code, collected])
    return raw


def norm_schedule(raw):
    out = []
    for entry in raw["schedule"]:
        for item in as_list(entry["items"]):
            out.append(
                {
                    "date": day(pick(item, F["date"], entry["date"])),
                    "start": hhmm(pick(item, F["start"])),
                    "end": hhmm(pick(item, F["end"])),
                    "subject": pick(item, F["subject"], "—"),
                    "teacher": pick(item, F["teacher"], ""),
                    "room": str(pick(item, F["room"], "")),
                }
            )
    out.sort(key=lambda x: (x["date"], x["start"]))
    return out


def norm_lessons(raw, today_iso):
    out = []
    for item in as_list(raw["visits"]):
        date = day(pick(item, F["date"]))
        if not date or date > today_iso:
            continue
        marks = {}
        for kind, keys in MARK_FIELDS.items():
            value = num(pick(item, keys))
            if value is not None:
                marks[kind] = value
        status = pick(item, F["att"])
        if status in (1, "1", True):
            att = "yes"
        elif status in (2, "2"):
            att = "late"
        elif status in (0, "0", False):
            att = "no"
        else:
            att = "?"
        out.append(
            {
                "date": date,
                "num": pick(item, F["num"]),
                "subject": pick(item, F["subject"], "—"),
                "teacher": pick(item, F["teacher"], ""),
                "topic": pick(item, F["topic"], ""),
                "att": att,
                "marks": marks,
            }
        )
    out.sort(key=lambda x: (x["date"], x["num"] or 0))
    return out


def _hw_submission(item):
    """Extract student submission block if present."""
    sub = item.get("homework_stud") or item.get("homework_student") or item.get("submission")
    if not isinstance(sub, dict):
        return None
    mark = num(pick(sub, ["mark", "grade"]))
    return {
        "id": pick(sub, ["id"]),
        "answer": pick(sub, ["stud_answer", "answerText", "answer", "text"], "") or "",
        "filename": pick(sub, ["filename", "file_name"], "") or "",
        "file_path": str(pick(sub, ["file_path", "file_url", "tmp_file"], "") or ""),
        "mark": mark,
        "created": day(pick(sub, ["creation_time", "created_at"])),
    }


def norm_homework(raw, today_iso):
    seen = {}
    for code, items in raw["homework"]:
        for item in as_list(items):
            subject = pick(item, F["subject"], "—")
            topic = pick(item, F["topic"], "")
            issued = day(pick(item, F["hw_issued"]))
            deadline = day(pick(item, F["hw_deadline"]))
            hw_id = pick(item, F["hw_id"])
            # mark can live on the item or inside student submission
            sub = _hw_submission(item)
            mark = num(pick(item, F["hw_mark"]))
            if mark is None and sub:
                mark = sub.get("mark")
            status = "checked" if mark else HW_STATUS_MAP.get(code, "todo")
            if status == "todo" and deadline and deadline < today_iso:
                status = "overdue"
            # teacher materials
            teacher_file = pick(item, F["hw_file"], "") or ""
            teacher_path = str(pick(item, F["hw_file_path"], "") or "")
            comment = pick(item, F["hw_comment"], "") or ""
            # nested comment object
            hc = item.get("homework_comment")
            if isinstance(hc, dict):
                comment = comment or (pick(hc, ["text_comment", "comment", "text"], "") or "")
                if not teacher_path:
                    teacher_path = str(pick(hc, ["attachment_path", "attachment", "file_path"], "") or "")
            key = f"{hw_id or subject}|{topic}|{issued}"
            seen[key] = {
                "key": key,
                "id": hw_id,
                "subject": subject,
                "topic": topic,
                "teacher": pick(item, F["teacher"], ""),
                "issued": issued,
                "deadline": deadline,
                "status": status,
                "mark": mark,
                "comment": comment,
                "file_name": teacher_file,
                "file_path": teacher_path,
                "submission": sub,
            }
    out = list(seen.values())
    out.sort(key=lambda x: (x["deadline"] or "9999", x["subject"]))
    return out


def build_data(raw, now):
    today_iso = now.date().isoformat()
    return {
        "v": 1,
        "generated_at": now.isoformat(timespec="seconds"),
        "student": {"name": os.environ.get("STUDENT_NAME", ""), "group": os.environ.get("STUDENT_GROUP", "")},
        "settings": {"low_mark": LOW_MARK},
        "schedule": norm_schedule(raw),
        "lessons": norm_lessons(raw, today_iso),
        "homework": norm_homework(raw, today_iso),
    }


# ---------------------------------------------------------------------------
# Шифрование (то же самое читает браузер через WebCrypto)
# ---------------------------------------------------------------------------


def derive_key(password, salt, iterations):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def encrypt(obj, password):
    salt, iv = os.urandom(16), os.urandom(12)
    key = derive_key(password, salt, ITERATIONS)
    ciphertext = AESGCM(key).encrypt(iv, json.dumps(obj, ensure_ascii=False).encode("utf-8"), None)
    b64 = lambda raw: base64.b64encode(raw).decode()
    return {"v": 1, "iter": ITERATIONS, "salt": b64(salt), "iv": b64(iv), "ct": b64(ciphertext)}


def decrypt(blob, password):
    key = derive_key(password, base64.b64decode(blob["salt"]), blob.get("iter", ITERATIONS))
    plain = AESGCM(key).decrypt(base64.b64decode(blob["iv"]), base64.b64decode(blob["ct"]), None)
    return json.loads(plain.decode("utf-8"))


def load_old(password):
    if not os.path.exists(DATA_FILE):
        return None
    try:
        with open(DATA_FILE, encoding="utf-8") as handle:
            return decrypt(json.load(handle), password)
    except Exception:
        print("Старый data.enc.json не расшифровался (другой пароль?). Начинаю с чистого листа.", file=sys.stderr)
        return None


def canon(data):
    stable = {k: v for k, v in data.items() if k != "generated_at"}
    return json.dumps(stable, sort_keys=True, ensure_ascii=False)


# ---------------------------------------------------------------------------
# События и сообщения
# ---------------------------------------------------------------------------


def diff_events(old, new):
    events = []
    old_marks = {(l["date"], l["subject"], k): v for l in old["lessons"] for k, v in l["marks"].items()}
    old_absent = {(l["date"], l["subject"]) for l in old["lessons"] if l["att"] == "no"}
    old_hw = {h["key"]: h for h in old["homework"]}
    for lesson in new["lessons"]:
        for kind, value in lesson["marks"].items():
            if old_marks.get((lesson["date"], lesson["subject"], kind)) != value:
                events.append(("mark", lesson, kind, value))
        if lesson["att"] == "no" and (lesson["date"], lesson["subject"]) not in old_absent:
            events.append(("absent", lesson))
    for hw in new["homework"]:
        before = old_hw.get(hw["key"])
        if before is None:
            events.append(("hw_new", hw))
        elif before["status"] != "checked" and hw["status"] == "checked":
            events.append(("hw_checked", hw))
        elif before["status"] != "overdue" and hw["status"] == "overdue":
            events.append(("hw_overdue", hw))
    return events


def format_event(event):
    kind = event[0]
    if kind == "mark":
        _, lesson, mark_kind, value = event
        warn = "⚠️ " if value <= LOW_MARK else ""
        return (
            f"{warn}<b>Новая оценка: {value}</b>\n{esc(lesson['subject'])}, {KIND_NAMES.get(mark_kind, mark_kind)}\n"
            f"{fmt_date(lesson['date'])}. {esc(lesson['topic'])}"
        )
    if kind == "absent":
        lesson = event[1]
        return f"❌ <b>Пропуск</b>\n{esc(lesson['subject'])}, {fmt_date(lesson['date'])}\n{esc(lesson['topic'])}"
    if kind == "hw_new":
        hw = event[1]
        due = f"срок {fmt_date(hw['deadline'])}" if hw["deadline"] else "срок не указан"
        return f"📝 <b>Новая домашка</b>\n{esc(hw['subject'])}: {esc(hw['topic'])}\n{due}"
    if kind == "hw_checked":
        hw = event[1]
        mark = f"оценка {hw['mark']}" if hw["mark"] else "проверено"
        return f"✅ <b>Домашку проверили</b>\n{esc(hw['subject'])}: {esc(hw['topic'])}\n{mark}"
    hw = event[1]
    return f"⏰ <b>Домашка просрочена</b>\n{esc(hw['subject'])}: {esc(hw['topic'])}\nсрок был {fmt_date(hw['deadline'])}"


def find_problems(data, now):
    today = now.date()
    today_iso = today.isoformat()
    since = (today - timedelta(days=14)).isoformat()
    lines = []
    for hw in data["homework"]:
        if hw["status"] == "overdue":
            lines.append(f"⏰ Просрочено: {esc(hw['subject'])}: {esc(hw['topic'])} (срок {fmt_date(hw['deadline'])})")
    for hw in data["homework"]:
        if hw["status"] == "todo" and hw["deadline"]:
            left = (datetime.strptime(hw["deadline"], "%Y-%m-%d").date() - today).days
            if 0 <= left <= 2:
                when = ["сегодня", "завтра", "послезавтра"][left]
                lines.append(f"📝 Срок {when}: {esc(hw['subject'])}: {esc(hw['topic'])}")
    for lesson in sorted(data["lessons"], key=lambda l: l["date"], reverse=True):
        if not (since <= lesson["date"] <= today_iso):
            continue
        if lesson["att"] == "no":
            lines.append(f"❌ Пропуск: {esc(lesson['subject'])}, {fmt_date(lesson['date'])}")
        for kind, value in lesson["marks"].items():
            if value <= LOW_MARK:
                lines.append(f"⚠️ Оценка {value}: {esc(lesson['subject'])}, {KIND_NAMES.get(kind, kind)}, {fmt_date(lesson['date'])}")
    return lines


def build_digest(data, now):
    tomorrow = (now.date() + timedelta(days=1)).isoformat()
    lines = [f"<b>Завтра, {fmt_date(tomorrow)}</b>"]
    pairs = [s for s in data["schedule"] if s["date"] == tomorrow]
    if pairs:
        for pair in pairs:
            room = f", ауд. {esc(pair['room'])}" if pair["room"] else ""
            lines.append(f"{pair['start']}–{pair['end']}  {esc(pair['subject'])}{room}")
    else:
        lines.append("Пар нет")
    problems = find_problems(data, now)
    lines.append("")
    if problems:
        lines.append(f"<b>Косяки ({len(problems)})</b>")
        lines.extend(problems[:20])
        if len(problems) > 20:
            lines.append(f"…и ещё {len(problems) - 20}")
    else:
        lines.append("<b>Косяков нет.</b>")
    return "\n".join(lines)


def tg_send(text):
    token, chat = os.environ.get("TG_TOKEN"), os.environ.get("TG_CHAT_ID")
    if not token or not chat:
        print("[Telegram не настроен, печатаю сюда]\n" + text + "\n")
        return
    response = requests.post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        json={"chat_id": chat, "text": text[:4000], "parse_mode": "HTML", "disable_web_page_preview": True},
        timeout=30,
    )
    if not response.ok:
        print(f"Telegram ответил кодом {response.status_code}: {response.text[:200]}", file=sys.stderr)


def tg_api(method, **params):
    token = os.environ.get("TG_TOKEN")
    if not token:
        return None
    response = requests.post(f"https://api.telegram.org/bot{token}/{method}", json=params, timeout=30)
    if not response.ok:
        print(f"Telegram {method}: {response.status_code} {response.text[:200]}", file=sys.stderr)
        return None
    data = response.json()
    return data.get("result") if data.get("ok") else None


def tg_download_file(file_id, dest_path):
    token = os.environ.get("TG_TOKEN")
    meta = tg_api("getFile", file_id=file_id)
    if not meta or not meta.get("file_path"):
        return False
    url = f"https://api.telegram.org/file/bot{token}/{meta['file_path']}"
    response = requests.get(url, timeout=60)
    if not response.ok:
        return False
    with open(dest_path, "wb") as handle:
        handle.write(response.content)
    return True


# ---------------------------------------------------------------------------
# Сдача домашки через API журнала (секреты GitHub / env)
# ---------------------------------------------------------------------------


def submit_homework(session, homework_id, answer_text="", hours=0, minutes=0, file_path=None):
    """POST /homework/operations/create — как в официальном кабинете и ботах."""
    data = {
        "id": str(homework_id),
        "answerText": answer_text or "",
        "spentTimeHour": str(int(hours)).zfill(2),
        "spentTimeMin": str(int(minutes)).zfill(2),
    }
    files = None
    handle = None
    try:
        if file_path and os.path.isfile(file_path):
            handle = open(file_path, "rb")
            files = {"file": (os.path.basename(file_path), handle, "application/octet-stream")}
        response = session.post(
            BASE + PATHS["hw_submit"],
            data=data,
            files=files,
            timeout=60,
        )
    finally:
        if handle:
            handle.close()
    if response.status_code in (200, 201):
        return True, "ok"
    return False, f"код {response.status_code}: {response.text[:300]}"


def parse_time_spent(text):
    """'1:30', '90', '1ч 20м' → (hours, minutes)."""
    text = (text or "").strip().lower().replace(" ", "")
    if not text:
        return 0, 30
    if ":" in text:
        parts = text.split(":")
        try:
            return int(parts[0] or 0), int(parts[1] or 0)
        except ValueError:
            return 0, 30
    import re

    h = re.search(r"(\d+)\s*ч", text)
    m = re.search(r"(\d+)\s*м", text)
    if h or m:
        return int(h.group(1) if h else 0), int(m.group(1) if m else 0)
    try:
        total = int(text)
        return total // 60, total % 60
    except ValueError:
        return 0, 30


def process_telegram_commands(session, data):
    """
    Читает новые сообщения бота и обрабатывает сдачу ДЗ.

    /hw — список активных домашек с ID
    /submit <id> [время] — сдать (текст и/или файл из того же сообщения)
      пример: /submit 12345 1:30
              и приложить файл или написать текст ответа
    """
    chat = os.environ.get("TG_CHAT_ID")
    if not os.environ.get("TG_TOKEN") or not chat:
        return

    offset_file = ".tg_offset"
    offset = None
    if os.path.exists(offset_file):
        try:
            offset = int(open(offset_file, encoding="utf-8").read().strip())
        except ValueError:
            offset = None

    params = {"timeout": 0, "allowed_updates": ["message"]}
    if offset is not None:
        params["offset"] = offset
    updates = tg_api("getUpdates", **params) or []

    hw_by_id = {str(h["id"]): h for h in data.get("homework", []) if h.get("id") is not None}
    max_update = offset

    for upd in updates:
        max_update = max(max_update or 0, upd["update_id"] + 1)
        msg = upd.get("message") or {}
        if str(msg.get("chat", {}).get("id")) != str(chat):
            continue
        text = (msg.get("text") or msg.get("caption") or "").strip()
        if not text and not msg.get("document") and not msg.get("photo"):
            continue

        lower = text.lower()
        if lower.startswith("/hw") or lower == "/homeworks":
            lines = ["<b>Домашки к сдаче</b>"]
            active = [h for h in data.get("homework", []) if h.get("status") in ("todo", "overdue")]
            if not active:
                lines.append("Сейчас нечего сдавать.")
            else:
                for h in active[:20]:
                    hid = h.get("id") or "?"
                    due = fmt_date(h["deadline"]) if h.get("deadline") else "без срока"
                    lines.append(f"• <code>{hid}</code> {esc(h['subject'])}: {esc(h['topic'])} ({due})")
                lines.append("")
                lines.append("Сдать: <code>/submit ID 1:30</code> + файл или текст")
            tg_send("\n".join(lines))
            continue

        if not lower.startswith("/submit"):
            continue

        parts = text.split(None, 2)  # /submit ID [time or rest]
        if len(parts) < 2:
            tg_send("Формат: <code>/submit ID 1:30</code>\nID смотри в /hw или на сайте.\nМожно приложить файл и написать текст.")
            continue
        hw_id = parts[1].strip()
        rest = parts[2] if len(parts) > 2 else ""
        # rest may be "1:30" or "1:30 текст" or just text
        hours, minutes = 0, 30
        answer = rest
        if rest:
            first = rest.split(None, 1)
            th, tm = parse_time_spent(first[0])
            if first[0] and (":" in first[0] or first[0].isdigit() or "ч" in first[0].lower()):
                hours, minutes = th, tm
                answer = first[1] if len(first) > 1 else ""

        file_path = None
        tmp_name = None
        if msg.get("document"):
            doc = msg["document"]
            tmp_name = doc.get("file_name") or "homework.bin"
            file_path = f"/tmp/jt_{hw_id}_{tmp_name}"
            if not tg_download_file(doc["file_id"], file_path):
                tg_send("❌ Не удалось скачать файл из Telegram.")
                continue
        elif msg.get("photo"):
            photo = msg["photo"][-1]
            tmp_name = "photo.jpg"
            file_path = f"/tmp/jt_{hw_id}_photo.jpg"
            if not tg_download_file(photo["file_id"], file_path):
                tg_send("❌ Не удалось скачать фото из Telegram.")
                continue

        meta = hw_by_id.get(str(hw_id))
        title = f"{meta['subject']}: {meta['topic']}" if meta else f"ID {hw_id}"
        ok, detail = submit_homework(session, hw_id, answer, hours, minutes, file_path)
        if file_path and os.path.exists(file_path):
            try:
                os.remove(file_path)
            except OSError:
                pass
        if ok:
            tg_send(f"✅ <b>Сдано</b>\n{esc(title)}\nвремя {hours}:{str(minutes).zfill(2)}")
        else:
            tg_send(f"❌ Не удалось сдать «{esc(title)}»\n{esc(detail)}")

    if max_update is not None:
        # подтверждаем апдейты в Telegram (важно для GitHub Actions без постоянного диска)
        tg_api("getUpdates", offset=max_update, timeout=0)
        try:
            with open(offset_file, "w", encoding="utf-8") as handle:
                handle.write(str(max_update))
        except OSError:
            pass


def probe(raw):
    """Show response shapes only; never print account data or field values."""
    def shape(value, depth=0):
        if isinstance(value, dict):
            if depth >= 3:
                return {key: type(item).__name__ for key, item in value.items()}
            return {key: shape(item, depth + 1) for key, item in value.items()}
        if isinstance(value, list):
            sample = next((item for item in value if item is not None), None)
            return {"type": "list", "sample": shape(sample, depth + 1) if sample is not None else None}
        return type(value).__name__

    def show(title, value):
        items = as_list(value)
        print(f"\n=== {title}: записей {len(items)} ===")
        sample = next((item for item in items if item is not None), None)
        if sample is not None:
            print(json.dumps(shape(sample), ensure_ascii=False, indent=2))
        elif isinstance(value, dict):
            print(json.dumps(shape(value), ensure_ascii=False, indent=2))
        else:
            print("Нет примера записи")

    show("расписание (первый день с парами)", next((e["items"] for e in raw["schedule"] if as_list(e["items"])), []))
    show("посещаемость и оценки", raw["visits"])
    for code, items in raw["homework"]:
        show(f"домашки, status={code}", items)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--digest", action="store_true")
    parser.add_argument("--probe", action="store_true")
    parser.add_argument("--submit", metavar="HW_ID", help="Сдать домашку по ID из журнала")
    parser.add_argument("--text", default="", help="Текстовый ответ к --submit")
    parser.add_argument("--file", default="", help="Путь к файлу для --submit")
    parser.add_argument("--time", default="0:30", help="Затраченное время ЧЧ:ММ (по умолчанию 0:30)")
    parser.add_argument("--process-tg", action="store_true", help="Только обработать команды Telegram (/hw, /submit)")
    args = parser.parse_args()

    now = datetime.now(TZ)
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0", "Referer": SITE + "/", "Origin": SITE})

    fixture = os.environ.get("JOURNAL_FIXTURE")
    if fixture:
        with open(fixture, encoding="utf-8") as handle:
            raw = json.load(handle)
        # для submit всё равно нужен живой логин
        if args.submit or args.process_tg:
            login(session)
    else:
        login(session)
        raw = fetch_raw(session, now.date())

    if args.probe:
        probe(raw)
        return

    data = build_data(raw, now)

    # Ручная сдача из CLI / GitHub Actions workflow_dispatch
    if args.submit:
        hours, minutes = parse_time_spent(args.time)
        ok, detail = submit_homework(
            session,
            args.submit,
            answer_text=args.text,
            hours=hours,
            minutes=minutes,
            file_path=args.file or None,
        )
        if ok:
            print(f"Домашка {args.submit} сдана")
            tg_send(f"✅ <b>Сдано через sync</b>\nID <code>{esc(args.submit)}</code>")
        else:
            print(f"Ошибка сдачи: {detail}", file=sys.stderr)
            tg_send(f"❌ Сдача ID <code>{esc(args.submit)}</code> не удалась\n{esc(detail)}")
            sys.exit(1)
        if not args.digest and not args.process_tg:
            return

    # Команды из Telegram (/hw, /submit + файл)
    try:
        process_telegram_commands(session, data)
    except Exception as exc:
        print(f"Telegram commands: {exc}", file=sys.stderr)

    if args.process_tg:
        return

    password = env("DATA_PASSWORD")
    old = load_old(password)

    if old is None:
        tg_send(
            "✅ Бот подключён к журналу.\n"
            "Пишу о новых оценках, пропусках и домашках.\n\n"
            "Сдача ДЗ из Telegram:\n"
            "• /hw — список с ID\n"
            "• /submit ID 1:30 — сдать (можно с файлом и текстом)"
        )
        args.digest = True
    else:
        events = diff_events(old, data)
        for event in events[:15]:
            tg_send(format_event(event))
        if len(events) > 15:
            tg_send(f"…и ещё {len(events) - 15} изменений, смотри на сайте.")

    if old is None or canon(old) != canon(data):
        with open(DATA_FILE, "w", encoding="utf-8") as handle:
            json.dump(encrypt(data, password), handle)
        print("data.enc.json обновлён")
    else:
        print("Изменений нет")

    if args.digest:
        tg_send(build_digest(data, now))


if __name__ == "__main__":
    main()
