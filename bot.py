#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Снежок — Telegram-бот, магазин подписки и сервер лицензий.

Запуск:
    pip install -r requirements.txt
    copy .env.example .env      (Windows)
    python bot.py

Что умеет:
  * тарифы: пробник 15 ₽ / 1 день, месяц 79 ₽, навсегда 129 ₽;
  * оплата RollyPay (mock-режим — локальная страница оплаты);
  * рефералы: +2 часа за первую оплату друга;
  * бонус +4 часа за подписку на канал;
  * ключи Ed25519 с ограничением срока;
  * API активации с привязкой к устройству;
  * веб-админка: статистика, блокировка, выпуск и отзыв ключей.
"""

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parent


# ---------------------------------------------------------------- .env

def load_env(path: Path) -> None:
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip("'\"")
            if key and key not in os.environ:
                os.environ[key] = value
    except FileNotFoundError:
        pass


load_env(ROOT / ".env")

TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
BOT_USERNAME = os.environ.get("BOT_USERNAME", "").strip().lstrip("@")
ADMINS = {int(x) for x in os.environ.get("ADMIN_IDS", "").replace(" ", "").split(",") if x.strip().isdigit()}
CHANNEL = os.environ.get("CHANNEL", "@snezhok_app").strip()
PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://127.0.0.1:8787").strip().rstrip("/")
PORT = int(os.environ.get("PORT", "8787"))
PAYMENT_MODE = os.environ.get("PAYMENT_MODE", "mock").strip().lower()
ROLLY_API = os.environ.get("ROLLYPAY_API_URL", "").strip()
ROLLY_SHOP = os.environ.get("ROLLYPAY_SHOP_ID", "").strip()
ROLLY_SECRET = os.environ.get("ROLLYPAY_SECRET", "").strip()
ADMIN_LOGIN = os.environ.get("ADMIN_LOGIN", "admin").strip()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "").strip()
ADMIN_SECRET = os.environ.get("ADMIN_SECRET", ADMIN_PASSWORD or secrets.token_hex(16))

CHANNEL_URL = "https://t.me/snezhok_app"

KEYS_DIR = ROOT / "keys"
DATA_DIR = ROOT / "data"
STORE_PATH = DATA_DIR / "store.json"
DATA_DIR.mkdir(exist_ok=True)

def key_material(env_name: str, file_name: str) -> bytes:
    """PEM из переменной окружения (для PaaS) или из файла keys/."""
    raw = os.environ.get(env_name, "").strip()
    if raw:
        return raw.replace("\\n", "\n").encode()
    path = KEYS_DIR / file_name
    if not path.exists():
        raise SystemExit(
            f"Нет ключа подписи: задайте {env_name} или положите {path}"
        )
    return path.read_bytes()


PRIVATE: Ed25519PrivateKey = serialization.load_pem_private_key(
    key_material("VENDOR_PRIVATE_KEY", "vendor_private.pem"), password=None
)
PUBLIC: Ed25519PublicKey = serialization.load_pem_public_key(
    key_material("VENDOR_PUBLIC_KEY", "vendor_public.pem")
)

LOCK = threading.RLock()

DEFAULT_DB = {"users": {}, "orders": {}, "devices": {}, "revoked": [], "seq": 1000}


def load_db() -> dict:
    try:
        with STORE_PATH.open(encoding="utf-8") as fh:
            data = json.load(fh)
        for key, value in DEFAULT_DB.items():
            data.setdefault(key, value)
        return data
    except (FileNotFoundError, json.JSONDecodeError):
        return json.loads(json.dumps(DEFAULT_DB))


DB = load_db()


def save_db() -> None:
    tmp = STORE_PATH.with_suffix(".json.tmp")
    with LOCK:
        tmp.write_text(json.dumps(DB, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(STORE_PATH)


# ---------------------------------------------------------------- тарифы

LIFETIME = 4102444800  # 01.01.2100
PLANS = {
    "trial": {"id": "trial", "title": "Пробник", "price": 15, "seconds": 86400, "once": True, "note": "1 день"},
    "month": {"id": "month", "title": "Месяц", "price": 79, "seconds": 30 * 86400, "once": False, "note": "30 дней"},
    "lifetime": {"id": "lifetime", "title": "Навсегда", "price": 129, "seconds": 0, "once": False, "note": "бессрочно"},
}
REF_BONUS = 2 * 3600
CHANNEL_BONUS = 4 * 3600

now = lambda: int(time.time())


def fmt_ts(ts: int) -> str:
    if ts >= LIFETIME - 86400:
        return "бессрочно"
    return time.strftime("%d.%m.%Y %H:%M", time.localtime(ts))


def human(sec: int) -> str:
    if sec >= 365 * 86400:
        return f"{sec // (365 * 86400)} г."
    if sec >= 86400:
        return f"{sec // 86400} дн. {(sec % 86400) // 3600} ч."
    if sec >= 3600:
        return f"{sec // 3600} ч. {(sec % 3600) // 60} мин."
    return f"{max(1, sec // 60)} мин."


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


# ---------------------------------------------------------------- лицензии

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign_bytes(data: bytes) -> bytes:
    return PRIVATE.sign(data)


def issue_key(user: dict) -> str:
    if not user.get("firstActivated"):
        user["firstActivated"] = now()
    payload = {
        "v": 1,
        "jti": str(uuid.uuid4()),
        "tg": user["id"],
        "plan": user.get("plan") or "custom",
        "exp": user.get("subUntil", 0),
        "iat": now(),
        "u": user.get("username") or "",
        "n": user.get("name") or "",
    }
    body = b64u(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode())
    key = f"SZK1.{body}.{b64u(sign_bytes(body.encode()))}"
    user["key"] = key
    user["keyJti"] = payload["jti"]
    user["keyIssued"] = payload["iat"]
    return key


def parse_key(key: str) -> dict | None:
    parts = str(key or "").strip().split(".")
    if len(parts) != 3 or parts[0] != "SZK1":
        return None
    try:
        body = parts[1].encode()
        signature = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        PUBLIC.verify(signature, body)
        return json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except Exception:
        return None


def issue_token(payload: dict) -> str:
    body = b64u(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode())
    return f"SZT1.{body}.{b64u(sign_bytes(body.encode()))}"


def grant(user: dict, seconds: int, plan_id: str | None = None) -> str:
    target = plan_id or user.get("plan") or "month"
    base = max(now(), user.get("subUntil", 0))
    user["subUntil"] = LIFETIME if target == "lifetime" else base + seconds
    user["plan"] = target
    key = issue_key(user)
    save_db()
    return key


def ensure_user(from_user: dict) -> dict:
    uid = str(from_user["id"])
    with LOCK:
        user = DB["users"].get(uid)
        name = " ".join(x for x in [from_user.get("first_name"), from_user.get("last_name")] if x)
        if not user:
            user = {
                "id": int(uid), "username": from_user.get("username") or "", "name": name,
                "created": now(), "subUntil": 0, "plan": None, "trialUsed": False,
                "refBy": None, "refCount": 0, "refPaid": 0, "channelBonus": False,
                "key": None, "blocked": False,
            }
            DB["users"][uid] = user
            save_db()
        else:
            user["username"] = from_user.get("username") or user.get("username", "")
            user["name"] = name or user.get("name", "")
        return user


def is_admin(uid: int) -> bool:
    return uid in ADMINS


# ---------------------------------------------------------------- Telegram

def tg(method: str, params: dict | None = None) -> dict:
    url = f"https://api.telegram.org/bot{TOKEN}/{method}"
    data = json.dumps(params or {}).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as error:
        try:
            return json.loads(error.read().decode())
        except Exception:
            return {"ok": False, "description": str(error)}
    except Exception as error:
        return {"ok": False, "description": str(error)}


def send(chat_id, text, extra=None) -> dict:
    params = {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}
    if extra:
        params.update(extra)
    return tg("sendMessage", params)


def answer_callback(callback_id: str, text: str = "") -> None:
    tg("answerCallbackQuery", {"callback_query_id": callback_id, "text": text})


def get_avatar(user: dict):
    """Аватар из Telegram (data URL). Сеть ограничена 4 с, кэш на 3 дня."""
    cached = user.get("avatar")
    if cached and now() - int(user.get("avatarAt", 0)) < 3 * 86400:
        return cached
    box: dict = {}
    worker = threading.Thread(target=lambda: box.setdefault("v", _fetch_avatar(user)), daemon=True)
    worker.start()
    worker.join(4.0)
    return box.get("v") or cached


def _fetch_avatar(user: dict):
    cached = user.get("avatar")
    if cached and now() - int(user.get("avatarAt", 0)) < 3 * 86400:
        return cached
    result = tg("getUserProfilePhotos", {"user_id": user["id"], "limit": 1})
    photos = (result.get("result") or {}).get("photos") if result.get("ok") else None
    if not photos:
        user["avatar"] = None
        user["avatarAt"] = now()
        save_db()
        return None
    sizes = photos[0] or []
    size = next((s for s in sizes if int(s.get("width", 0)) >= 100), sizes[-1] if sizes else None)
    if not size:
        return cached
    info = tg("getFile", {"file_id": size["file_id"]})
    file_path = (info.get("result") or {}).get("file_path") if info.get("ok") else None
    if not file_path:
        return cached
    try:
        with urllib.request.urlopen(f"https://api.telegram.org/file/bot{TOKEN}/{file_path}", timeout=20) as response:
            data = response.read()
    except Exception:
        return cached
    if len(data) > 400_000:
        return cached
    mime = "image/png" if file_path.lower().endswith(".png") else "image/jpeg"
    avatar = "data:" + mime + ";base64," + base64.b64encode(data).decode()
    user["avatar"] = avatar
    user["avatarAt"] = now()
    save_db()
    return avatar


def welcome_text() -> str:
    return (
        "<b>Снежок</b> — зима на рабочем столе Windows.\n\n"
        "Здесь можно купить подписку и получить ключ активации.\n\n"
        "<b>Тарифы</b>\n"
        "• Пробник — 15 ₽ / 1 день\n"
        "• Месяц — 79 ₽\n"
        "• Навсегда — 129 ₽\n\n"
        "За каждого друга, который оформит подписку, — <b>+2 часа</b>.\n"
        f"За подписку на <a href=\"{CHANNEL_URL}\">канал</a> — <b>+4 часа</b>."
    )


def main_keyboard() -> dict:
    return {"inline_keyboard": [
        [{"text": "Купить подписку", "callback_data": "buy"}],
        [{"text": "Мой ключ", "callback_data": "key"}, {"text": "Статус", "callback_data": "status"}],
        [{"text": "Рефералы (+2 ч)", "callback_data": "ref"}],
        [{"text": "Бонус за канал (+4 ч)", "callback_data": "channel"}],
        [{"text": "Канал Снежка", "url": CHANNEL_URL}],
    ]}


def plans_keyboard() -> dict:
    return {"inline_keyboard": [
        [{"text": "Пробник — 15 ₽ / 1 день", "callback_data": "buy:trial"}],
        [{"text": "Месяц — 79 ₽", "callback_data": "buy:month"}],
        [{"text": "Навсегда — 129 ₽", "callback_data": "buy:lifetime"}],
        [{"text": "Назад", "callback_data": "menu"}],
    ]}


# ---------------------------------------------------------------- заказы и оплата

def new_order(user: dict, plan_id: str) -> dict:
    with LOCK:
        DB["seq"] = int(DB.get("seq", 1000)) + 1
        order = {
            "id": f"A{DB['seq']}", "userId": user["id"], "plan": plan_id,
            "amount": PLANS[plan_id]["price"], "status": "pending", "created": now(),
        }
        DB["orders"][order["id"]] = order
        save_db()
        return order


def create_payment(order: dict, plan: dict) -> str:
    if PAYMENT_MODE == "mock":
        return f"{PUBLIC_URL}/pay/{order['id']}"
    if not ROLLY_API or not ROLLY_SHOP:
        raise RuntimeError("RollyPay не настроен: заполните ROLLYPAY_* в .env")
    body = json.dumps({
        "shop_id": ROLLY_SHOP,
        "order_id": order["id"],
        "amount": order["amount"],
        "currency": "RUB",
        "description": f"Снежок — {plan['title']}",
        "callback_url": f"{PUBLIC_URL}/rollypay/callback",
        "success_url": f"{PUBLIC_URL}/paid",
    }).encode()
    request = urllib.request.Request(
        ROLLY_API.rstrip("/") + "/payments", data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {ROLLY_SECRET}"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        data = json.loads(response.read().decode())
    url = data.get("payment_url") or data.get("url") or data.get("pay_url")
    if not url:
        raise RuntimeError("RollyPay не вернул ссылку на оплату")
    return url


def deliver(order_id: str, source: str = "callback") -> dict:
    with LOCK:
        order = DB["orders"].get(order_id)
        if not order:
            return {"ok": False, "error": "Заказ не найден"}
        if order["status"] == "paid":
            return {"ok": True, "already": True, "order": order}
        user = DB["users"].get(str(order["userId"]))
        if not user:
            return {"ok": False, "error": "Пользователь не найден"}
        plan = PLANS[order["plan"]]
        order["status"] = "paid"
        order["paidAt"] = now()
        order["source"] = source
        if plan.get("once"):
            user["trialUsed"] = True
        key = grant(user, plan["seconds"], plan["id"])

        inviter_payload = None
        if user.get("refBy") and not user.get("refPaid") and order["plan"] != "trial":
            inviter = DB["users"].get(str(user["refBy"]))
            if inviter:
                if inviter.get("subUntil", 0) < LIFETIME - 86400:
                    grant(inviter, REF_BONUS, inviter.get("plan") or "month")
                inviter["refPaid"] = int(inviter.get("refPaid", 0)) + 1
                save_db()
                inviter_payload = {
                    "id": inviter["id"], "subUntil": inviter["subUntil"], "key": inviter["key"],
                }
            user["refPaid"] = True
        save_db()
        uid = user["id"]
        until = user["subUntil"]

    send(uid,
         "<b>Оплата получена</b>\n"
         f"Тариф: {plan['title']} ({plan['amount']} ₽)\n"
         f"Подписка активна до: <b>{fmt_ts(until)}</b>\n\n"
         f"Ваш ключ:\n<code>{esc(key)}</code>\n\n"
         "Вставьте его в приложении «Снежок» → «Активация».")
    if inviter_payload:
        send(inviter_payload["id"],
             "По вашей ссылке оформили подписку. Начислено <b>+2 часа</b>.\n"
             f"Подписка до: {fmt_ts(inviter_payload['subUntil'])}\n"
             f"Новый ключ:\n<code>{esc(inviter_payload['key'])}</code>")
    return {"ok": True, "order": order, "key": key}


# ---------------------------------------------------------------- бот

def check_channel(uid: int) -> None:
    with LOCK:
        user = DB["users"].get(str(uid))
    if not user:
        return
    result = tg("getChatMember", {"chat_id": CHANNEL, "user_id": uid})
    status = (result.get("result") or {}).get("status", "") if result.get("ok") else ""
    if status in ("member", "administrator", "creator"):
        if user.get("channelBonus"):
            return send(uid, "Бонус за канал уже получен.")
        with LOCK:
            user["channelBonus"] = True
            key = grant(user, CHANNEL_BONUS, user.get("plan") or "month")
            until = user["subUntil"]
        return send(uid,
                    "Спасибо за подписку на канал. Начислено <b>+4 часа</b>.\n"
                    f"Подписка до: {fmt_ts(until)}\n"
                    f"Ключ:\n<code>{esc(key)}</code>")
    send(uid, f"Подпишитесь на <a href=\"{CHANNEL_URL}\">канал</a> и нажмите кнопку «Бонус за канал» ещё раз.")


def handle_message(msg: dict) -> None:
    if not msg.get("from") or msg["from"].get("is_bot"):
        return
    text = (msg.get("text") or "").strip()
    user = ensure_user(msg["from"])
    if user.get("blocked"):
        return send(user["id"], "Доступ к боту ограничен. Обратитесь в поддержку.")
    low = text.lower()

    if low.startswith("/start"):
        parts = text.split()
        if len(parts) > 1 and parts[1].startswith("ref_") and not user.get("refBy") and not user.get("refPaid"):
            try:
                inviter_id = int(parts[1][4:])
            except ValueError:
                inviter_id = 0
            if inviter_id and str(inviter_id) != str(user["id"]) and str(inviter_id) in DB["users"]:
                with LOCK:
                    user["refBy"] = inviter_id
                    inviter = DB["users"][str(inviter_id)]
                    inviter["refCount"] = int(inviter.get("refCount", 0)) + 1
                    save_db()
        return send(user["id"], welcome_text(), {"reply_markup": main_keyboard()})

    if low == "/buy":
        return send(user["id"], "<b>Выберите тариф</b>\n\nПробник — 15 ₽ на 1 день, один раз.\nМесяц — 79 ₽.\nНавсегда — 129 ₽.\n\nОплата через RollyPay.",
                    {"reply_markup": plans_keyboard()})

    if low == "/key" or low == "/status":
        if user.get("subUntil", 0) <= now():
            return send(user["id"], "Подписка неактивна. Купить: /buy")
        if low == "/status":
            return send(user["id"], f"Подписка активна до <b>{fmt_ts(user['subUntil'])}</b>.\nОсталось: {human(user['subUntil'] - now())}.")
        if not user.get("key"):
            with LOCK:
                issue_key(user)
                save_db()
        return send(user["id"], f"Подписка до: <b>{fmt_ts(user['subUntil'])}</b>\n\nКлюч:\n<code>{esc(user['key'])}</code>")

    if low == "/ref":
        link = f"https://t.me/{BOT_USERNAME}?start=ref_{user['id']}" if BOT_USERNAME else "укажите BOT_USERNAME в .env"
        return send(user["id"],
                    f"<b>Реферальная ссылка</b>\n{link}\n\n"
                    f"Приглашено: {user.get('refCount', 0)}\n"
                    f"Оформили подписку: {user.get('refPaid', 0)}\n\n"
                    "За каждого друга, который оформит подписку, — +2 часа.")

    if low == "/channel":
        return check_channel(user["id"])

    if low == "/id":
        return send(user["id"], f"Ваш Telegram ID: <code>{user['id']}</code>")

    if low == "/help":
        return send(user["id"], "/buy — тарифы\n/key — мой ключ\n/status — статус\n/ref — рефералы\n/channel — бонус за канал\n/id — мой ID")

    if is_admin(user["id"]):
        parts = text.split()
        if low.startswith("/grant") and len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
            target = DB["users"].get(parts[1])
            if not target:
                return send(user["id"], "Пользователь не найден.")
            with LOCK:
                grant(target, max(1, int(parts[2])) * 86400, target.get("plan") or "month")
                save_db()
            return send(user["id"], f"Выдано {parts[2]} дн. Ключ:\n<code>{esc(target['key'])}</code>")
        if low.startswith("/revoke") and len(parts) >= 2 and parts[1].isdigit():
            with LOCK:
                target = DB["users"].get(parts[1])
                if not target:
                    return send(user["id"], "Пользователь не найден.")
                if target.get("keyJti") and target["keyJti"] not in DB["revoked"]:
                    DB["revoked"].append(target["keyJti"])
                target["subUntil"] = min(target.get("subUntil", 0), now())
                save_db()
            return send(user["id"], f"Подписка пользователя {parts[1]} отозвана.")
        if low == "/stats":
            users = DB["users"].values()
            active = sum(1 for u in users if u.get("subUntil", 0) > now())
            paid = [o for o in DB["orders"].values() if o.get("status") == "paid"]
            revenue = sum(o.get("amount", 0) for o in paid)
            return send(user["id"], f"Пользователей: {len(DB['users'])}\nАктивных: {active}\nОплат: {len(paid)}\nВыручка: {revenue} ₽")


def handle_callback(cb: dict) -> None:
    data = cb.get("data") or ""
    user = ensure_user(cb["from"])
    if user.get("blocked"):
        return answer_callback(cb["id"], "Доступ ограничен.")
    message = cb.get("message") or {}
    chat_id = (message.get("chat") or {}).get("id") or user["id"]
    message_id = message.get("message_id")

    if data == "buy":
        answer_callback(cb["id"])
        return tg("editMessageText", {"chat_id": chat_id, "message_id": message_id,
                                      "text": "<b>Выберите тариф</b>\n\nПробник — 15 ₽ на 1 день, один раз.\nМесяц — 79 ₽.\nНавсегда — 129 ₽.",
                                      "parse_mode": "HTML", "reply_markup": plans_keyboard()})
    if data == "menu":
        answer_callback(cb["id"])
        return tg("editMessageText", {"chat_id": chat_id, "message_id": message_id,
                                      "text": welcome_text(), "parse_mode": "HTML",
                                      "disable_web_page_preview": True, "reply_markup": main_keyboard()})
    if data == "key":
        answer_callback(cb["id"])
        if user.get("subUntil", 0) <= now():
            return send(user["id"], "Активной подписки нет. Купите её командой /buy.")
        if not user.get("key"):
            with LOCK:
                issue_key(user)
                save_db()
        return send(user["id"], f"Подписка до: <b>{fmt_ts(user['subUntil'])}</b>\n\nКлюч:\n<code>{esc(user['key'])}</code>")
    if data == "status":
        answer_callback(cb["id"])
        if user.get("subUntil", 0) > now():
            return send(user["id"], f"Подписка активна до <b>{fmt_ts(user['subUntil'])}</b>.\nОсталось: {human(user['subUntil'] - now())}.")
        return send(user["id"], "Подписка неактивна. Купить: /buy")
    if data == "ref":
        answer_callback(cb["id"])
        link = f"https://t.me/{BOT_USERNAME}?start=ref_{user['id']}" if BOT_USERNAME else "BOT_USERNAME не задан"
        return send(user["id"], f"<b>Реферальная ссылка</b>\n{link}\n\nПриглашено: {user.get('refCount', 0)}\nОформили подписку: {user.get('refPaid', 0)}")
    if data == "channel":
        answer_callback(cb["id"])
        return check_channel(user["id"])
    if data.startswith("buy:"):
        plan_id = data[4:]
        plan = PLANS.get(plan_id)
        if not plan:
            return answer_callback(cb["id"], "Неизвестный тариф")
        if plan.get("once") and user.get("trialUsed"):
            return answer_callback(cb["id"], "Пробник уже использован")
        order = new_order(user, plan_id)
        try:
            url = create_payment(order, plan)
        except Exception as error:
            return send(user["id"], "Не удалось создать платёж: " + esc(str(error)))
        with LOCK:
            order["paymentUrl"] = url
            save_db()
        answer_callback(cb["id"])
        return send(user["id"],
                    f"<b>Заказ {order['id']}</b>\n{plan['title']} — {plan['amount']} ₽\n\n"
                    "Оплатите по кнопке ниже. После оплаты бот пришлёт ключ.",
                    {"reply_markup": {"inline_keyboard": [[{"text": f"Оплатить {plan['amount']} ₽", "url": url}]]}})


def poll() -> None:
    offset = 0
    while True:
        try:
            result = tg("getUpdates", {"offset": offset, "timeout": 30,
                                       "allowed_updates": ["message", "callback_query"]})
            if result.get("ok"):
                for update in result.get("result", []):
                    offset = update["update_id"] + 1
                    try:
                        if "message" in update:
                            handle_message(update["message"])
                        if "callback_query" in update:
                            handle_callback(update["callback_query"])
                    except Exception as error:
                        print("update error:", error)
        except Exception as error:
            print("poll error:", error)
        time.sleep(1)


# ---------------------------------------------------------------- HTTP

def json_response(handler, code: int, obj: dict) -> None:
    body = json.dumps(obj, ensure_ascii=False).encode()
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def html_response(handler, code: int, text: str, headers: dict | None = None) -> None:
    body = text.encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    for key, value in (headers or {}).items():
        handler.send_header(key, value)
    handler.end_headers()
    handler.wfile.write(body)


def read_body(handler) -> bytes:
    length = int(handler.headers.get("Content-Length") or 0)
    return handler.rfile.read(length) if length else b""


def page(title: str, content: str) -> str:
    return f"""<!doctype html><html lang="ru"><head><meta charset="utf-8">
<title>{esc(title)}</title><style>
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#0a0a0b;color:#ececee;font:15px "Segoe UI",sans-serif}}
.card{{width:380px;background:#131315;border:1px solid #26262b;border-radius:16px;padding:28px;text-align:center}}
h1{{font-size:20px;margin:0 0 8px}}p{{color:#8f8f94;margin:0 0 18px}}
a.btn{{display:inline-block;background:#ff5a36;color:#1c0c07;text-decoration:none;font-weight:700;padding:11px 20px;border-radius:10px}}
</style></head><body><div class="card"><h1>{esc(title)}</h1>{content}</div></body></html>"""


# ---------- админка

def admin_cookie(handler) -> str:
    raw = handler.headers.get("Cookie") or ""
    for part in raw.split(";"):
        name, _, value = part.strip().partition("=")
        if name == "sz_admin":
            return value
    return ""


def csrf_for(cookie: str) -> str:
    return hmac.new(ADMIN_SECRET.encode(), cookie.encode(), hashlib.sha256).hexdigest()[:32]


def admin_authorized(handler) -> bool:
    if not ADMIN_PASSWORD:
        return False
    header = handler.headers.get("Authorization") or ""
    if not header.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(header[6:]).decode()
        login, _, password = decoded.partition(":")
        return login == ADMIN_LOGIN and secrets.compare_digest(password, ADMIN_PASSWORD)
    except Exception:
        return False


def admin_page(query: str, csrf: str) -> str:
    with LOCK:
        users = list(DB["users"].values())
        orders = sorted(DB["orders"].values(), key=lambda o: o.get("created", 0), reverse=True)[:25]
    q = query.strip().lower()
    if q:
        users = [u for u in users if q in str(u.get("id")) or q in (u.get("username") or "").lower()
                 or q in (u.get("name") or "").lower()]
    users.sort(key=lambda u: u.get("created", 0), reverse=True)
    users = users[:200]
    active = sum(1 for u in DB["users"].values() if u.get("subUntil", 0) > now())
    blocked = sum(1 for u in DB["users"].values() if u.get("blocked"))
    paid = [o for o in DB["orders"].values() if o.get("status") == "paid"]
    revenue = sum(o.get("amount", 0) for o in paid)

    rows = []
    for u in users:
        until = "бессрочно" if u.get("subUntil", 0) >= LIFETIME - 86400 else (
            fmt_ts(u["subUntil"]) if u.get("subUntil", 0) > now() else "—")
        state = "заблокирован" if u.get("blocked") else ("активна" if u.get("subUntil", 0) > now() else "нет")
        key = esc((u.get("key") or "")[:34]) + ("…" if u.get("key") else "")
        action = "unblock" if u.get("blocked") else "block"
        action_label = "Разблокировать" if u.get("blocked") else "Заблокировать"
        rows.append(f"""<tr>
<td><code>{u['id']}</code></td>
<td>@{esc(u.get('username') or '—')}<div class=muted>{esc(u.get('name') or '')}</div></td>
<td>{esc(u.get('plan') or '—')}</td><td>{until}</td><td>{state}</td>
<td class=refs>{u.get('refCount',0)} / {u.get('refPaid',0)}</td>
<td class=key>{key}</td>
<td class=actions>
<form method=post action=/admin/action><input type=hidden name=csrf value="{csrf}"><input type=hidden name=user_id value="{u['id']}"><input type=hidden name=action value="{action}"><button class=warn>{action_label}</button></form>
<form method=post action=/admin/action><input type=hidden name=csrf value="{csrf}"><input type=hidden name=user_id value="{u['id']}"><input type=hidden name=action value=grant><input type=number name=days value=30 min=1 max=3650 class=days><button>Выдать</button></form>
<form method=post action=/admin/action><input type=hidden name=csrf value="{csrf}"><input type=hidden name=user_id value="{u['id']}"><input type=hidden name=action value=reissue><button>Ключ</button></form>
<form method=post action=/admin/action><input type=hidden name=csrf value="{csrf}"><input type=hidden name=user_id value="{u['id']}"><input type=hidden name=action value=revoke><button class=warn>Отозвать</button></form>
</td></tr>""")

    order_rows = "".join(
        f"<tr><td><code>{esc(o['id'])}</code></td><td>{esc(o.get('userId'))}</td><td>{esc(o.get('plan'))}</td>"
        f"<td>{o.get('amount')} ₽</td><td>{esc(o.get('status'))}</td><td>{fmt_ts(o.get('created', 0))}</td></tr>"
        for o in orders
    )

    return f"""<!doctype html><html lang=ru><head><meta charset=utf-8><title>Снежок — админка</title><style>
:root{{--bg:#0a0a0b;--surface:#131315;--line:#26262b;--text:#ececee;--dim:#8f8f94;--accent:#ff5a36}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.4 "Segoe UI",sans-serif}}
header{{padding:18px 28px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:24px;flex-wrap:wrap}}
h1{{font-size:18px;margin:0;font-weight:700}}h2{{font-size:14px;margin:0 0 12px;font-weight:700}}
.stats{{display:flex;gap:10px;flex-wrap:wrap;margin-left:auto}}
.stat{{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:8px 14px;min-width:92px}}
.stat b{{display:block;font-size:17px}}.stat span{{color:var(--dim);font-size:10px;text-transform:uppercase;letter-spacing:.06em}}
main{{padding:18px 28px 40px;display:grid;gap:16px}}
.card{{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px 16px}}
table{{width:100%;border-collapse:collapse;font-size:12px}}
th,td{{text-align:left;padding:7px 6px;border-bottom:1px solid #1c1c20;vertical-align:top}}
th{{color:var(--dim);font-size:10px;text-transform:uppercase;letter-spacing:.05em;font-weight:600}}
.muted{{color:var(--dim);font-size:10px}}.refs{{white-space:nowrap}}.key{{max-width:220px;word-break:break-all;color:#8f8f94;font-size:10px}}
.actions{{display:flex;gap:4px;flex-wrap:wrap;align-items:center}}
.actions form{{display:flex;gap:3px;margin:0}}
button{{background:#1b1b1f;color:var(--text);border:1px solid #2e2e34;border-radius:6px;padding:4px 7px;font:inherit;font-size:10.5px;cursor:pointer}}
button:hover{{border-color:#4a4a52}}button.warn{{color:#ff8a6a}}
.days{{width:48px;background:#0f0f11;border:1px solid #2e2e34;border-radius:6px;color:var(--text);padding:3px 5px;font:inherit;font-size:10.5px}}
form.search{{display:flex;gap:6px;margin-bottom:10px}}
form.search input{{background:#0f0f11;border:1px solid #2e2e34;border-radius:7px;color:var(--text);padding:6px 9px;font:inherit;font-size:12px;width:240px}}
a{{color:var(--accent)}}
</style></head><body>
<header><h1>Снежок · админка</h1><div class=stats>
<div class=stat><b>{len(DB['users'])}</b><span>пользователей</span></div>
<div class=stat><b>{active}</b><span>активных</span></div>
<div class=stat><b>{blocked}</b><span>заблокировано</span></div>
<div class=stat><b>{len(paid)}</b><span>оплат</span></div>
<div class=stat><b>{revenue} ₽</b><span>выручка</span></div>
</div></header>
<main>
<section class=card><h2>Пользователи</h2>
<form class=search method=get action=/admin><input name=q value="{esc(query)}" placeholder="ID, @username или имя"><button>Найти</button></form>
<table><thead><tr><th>ID</th><th>Пользователь</th><th>Тариф</th><th>До</th><th>Статус</th><th>Реф.</th><th>Ключ</th><th>Действия</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan=8 class=muted>Ничего не найдено</td></tr>'}</tbody></table>
</section>
<section class=card><h2>Последние заказы</h2>
<table><thead><tr><th>Заказ</th><th>TG ID</th><th>Тариф</th><th>Сумма</th><th>Статус</th><th>Создан</th></tr></thead>
<tbody>{order_rows or '<tr><td colspan=6 class=muted>Заказов нет</td></tr>'}</tbody></table>
</section>
</main></body></html>"""


def admin_action(params: dict, cookie: str) -> str:
    if not secrets.compare_digest(params.get("csrf", ""), csrf_for(cookie)):
        return "bad csrf"
    uid = str(params.get("user_id", ""))
    action = params.get("action", "")
    with LOCK:
        user = DB["users"].get(uid)
        if not user:
            return "no user"
        if action == "block":
            user["blocked"] = True
            if user.get("keyJti") and user["keyJti"] not in DB["revoked"]:
                DB["revoked"].append(user["keyJti"])
            user["subUntil"] = min(user.get("subUntil", 0), now())
        elif action == "unblock":
            user["blocked"] = False
        elif action == "grant":
            days = max(1, min(3650, int(params.get("days") or 30)))
            grant(user, days * 86400, user.get("plan") or "month")
        elif action == "reissue":
            issue_key(user)
        elif action == "revoke":
            if user.get("keyJti") and user["keyJti"] not in DB["revoked"]:
                DB["revoked"].append(user["keyJti"])
            user["subUntil"] = min(user.get("subUntil", 0), now())
        save_db()
    target = user["id"]
    if action == "block":
        send(target, "Доступ к боту ограничен администратором.")
    elif action == "grant":
        send(target, f"Администратор начислил {days} дн. подписки.\nПодписка до: <b>{fmt_ts(user['subUntil'])}</b>\n"
                     f"Ключ:\n<code>{esc(user.get('key'))}</code>")
    elif action == "unblock":
        send(target, "Доступ к боту восстановлен.")
    return "ok"


class Handler(BaseHTTPRequestHandler):
    server_version = "SnezhokBot/1.0"

    def log_message(self, fmt, *args):
        return

    # ---------- GET ----------
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/health":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path.startswith("/pay/"):
            parts = [p for p in path.split("/") if p]
            order_id = parts[1] if len(parts) > 1 else ""
            order = DB["orders"].get(order_id)
            if not order:
                return html_response(self, 404, page("Заказ не найден", "<p>Проверьте ссылку.</p>"))
            if len(parts) > 2 and parts[2] == "confirm":
                result = deliver(order_id, "mock")
                if result.get("ok"):
                    return html_response(self, 200, page("Оплачено", "<p>Ключ отправлен в Telegram. Вернитесь в бота.</p>"))
                return html_response(self, 400, page("Ошибка", f"<p>{esc(result.get('error'))}</p>"))
            plan = PLANS.get(order["plan"], {"title": order["plan"]})
            return html_response(self, 200, page(
                f"Оплата заказа {order_id}",
                f"<p>{esc(plan['title'])} — {order['amount']} ₽</p>"
                f"<a class='btn' href='/pay/{order_id}/confirm'>Оплатить</a>"))

        if path == "/admin":
            if not admin_authorized(self):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="Snezhok admin"')
                self.end_headers()
                return
            cookie = admin_cookie(self)
            new_cookie = False
            if not cookie:
                cookie = secrets.token_urlsafe(18)
                new_cookie = True
            query = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
            headers = {}
            if new_cookie:
                headers["Set-Cookie"] = f"sz_admin={cookie}; HttpOnly; SameSite=Strict; Path=/"
            return html_response(self, 200, admin_page(query, csrf_for(cookie)), headers)

        html_response(self, 404, page("Не найдено", "<p>Страница не существует.</p>"))

    # ---------- POST ----------
    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        raw = read_body(self)

        if path == "/rollypay/callback":
            if ROLLY_SECRET:
                signature = self.headers.get("X-RollyPay-Signature") or self.headers.get("X-Signature") or ""
                expected = hmac.new(ROLLY_SECRET.encode(), raw, hashlib.sha256).hexdigest()
                expected_b64 = base64.b64encode(expected.encode()).decode()
                if signature not in (expected, expected_b64):
                    return json_response(self, 401, {"ok": False, "error": "bad signature"})
            try:
                data = json.loads(raw)
            except Exception:
                return json_response(self, 400, {"ok": False, "error": "bad json"})
            order_id = data.get("order_id") or data.get("orderId") or data.get("order")
            status = str(data.get("status") or data.get("state") or "").lower()
            if not order_id:
                return json_response(self, 400, {"ok": False, "error": "no order"})
            if status not in ("paid", "success", "succeeded", "completed", "1"):
                return json_response(self, 200, {"ok": True, "ignored": True})
            result = deliver(order_id, "rollypay")
            return json_response(self, 200 if result.get("ok") else 404, result)

        if path == "/api/activate":
            try:
                body = json.loads(raw)
            except Exception:
                return json_response(self, 400, {"ok": False, "error": "bad json"})
            payload = parse_key(body.get("key"))
            if not payload:
                return json_response(self, 403, {"ok": False, "error": "invalid_key"})
            if payload.get("exp", 0) < now():
                return json_response(self, 403, {"ok": False, "error": "expired"})
            if payload.get("jti") in DB["revoked"]:
                return json_response(self, 403, {"ok": False, "error": "revoked"})
            user = DB["users"].get(str(payload.get("tg")))
            if user and user.get("blocked"):
                return json_response(self, 403, {"ok": False, "error": "revoked"})
            device = str(body.get("device") or "")
            if not device:
                return json_response(self, 400, {"ok": False, "error": "no_device"})
            with LOCK:
                bound = DB["devices"].get(payload["jti"])
                if bound and bound.get("device") != device:
                    return json_response(self, 409, {"ok": False, "error": "device_mismatch"})
                if not bound:
                    DB["devices"][payload["jti"]] = {"device": device, "at": now()}
                    save_db()
            token = issue_token({"jti": payload["jti"], "dev": device, "exp": payload["exp"]})
            return json_response(self, 200, {"ok": True, "exp": payload["exp"], "token": token})

        if path == "/api/profile":
            try:
                body = json.loads(raw)
            except Exception:
                return json_response(self, 400, {"ok": False, "error": "bad json"})
            payload = parse_key(body.get("key"))
            if not payload:
                return json_response(self, 403, {"ok": False, "error": "invalid_key"})
            user = DB["users"].get(str(payload.get("tg")))
            if not user:
                return json_response(self, 404, {"ok": False, "error": "not_found"})
            if user.get("blocked"):
                return json_response(self, 403, {"ok": False, "error": "revoked"})
            avatar = get_avatar(user)
            return json_response(self, 200, {
                "ok": True,
                "id": user["id"],
                "username": user.get("username", ""),
                "name": user.get("name", ""),
                "plan": user.get("plan") or "",
                "expires": user.get("subUntil", 0),
                "activated": user.get("firstActivated") or payload.get("iat", 0),
                "photo": avatar,
            })

        if path == "/api/check":
            try:
                body = json.loads(raw)
            except Exception:
                return json_response(self, 400, {"ok": False, "error": "bad json"})
            payload = parse_key(body.get("key"))
            if not payload:
                return json_response(self, 403, {"ok": False, "error": "invalid_key"})
            if payload.get("exp", 0) < now():
                return json_response(self, 403, {"ok": False, "error": "expired"})
            if payload.get("jti") in DB["revoked"]:
                return json_response(self, 403, {"ok": False, "error": "revoked"})
            user = DB["users"].get(str(payload.get("tg")))
            if user and user.get("blocked"):
                return json_response(self, 403, {"ok": False, "error": "revoked"})
            bound = DB["devices"].get(payload["jti"])
            if bound and bound.get("device") != str(body.get("device") or ""):
                return json_response(self, 409, {"ok": False, "error": "device_mismatch"})
            return json_response(self, 200, {"ok": True, "exp": payload["exp"]})

        if path == "/admin/action":
            if not admin_authorized(self):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="Snezhok admin"')
                self.end_headers()
                return
            params = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode()).items()}
            result = admin_action(params, admin_cookie(self))
            if result != "ok":
                return html_response(self, 400, page("Ошибка", f"<p>{esc(result)}</p>"))
            self.send_response(303)
            self.send_header("Location", "/admin")
            self.end_headers()
            return

        json_response(self, 404, {"ok": False, "error": "not_found"})


# ---------------------------------------------------------------- запуск

def main() -> None:
    print("Снежок · сервер лицензий")
    print(f"  API:       {PUBLIC_URL}  (оплата: {PAYMENT_MODE})")
    print(f"  Админка:   {PUBLIC_URL}/admin  (логин: {ADMIN_LOGIN})")
    if not ADMIN_PASSWORD:
        print("  ! ADMIN_PASSWORD не задан — админка отключена")
    result = tg("getMe")
    if not result.get("ok"):
        print("Не удалось подключиться к Telegram. Проверьте TELEGRAM_BOT_TOKEN.")
        print(result.get("description", result))
        sys.exit(1)
    global BOT_USERNAME
    BOT_USERNAME = BOT_USERNAME or result["result"].get("username", "")
    print(f"  Бот:       @{BOT_USERNAME}")
    threading.Thread(target=poll, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено")


if __name__ == "__main__":
    main()
