"""
X-AIM APK Auth — single surface (fix build).
No Firebase. No mscc. POST /api/apk/login for the client.
Admin: ADMIN_KEY session or X-API-Key header.
Lazy Mongo reconnect so Vercel cold starts recover after env is set.
"""
from __future__ import annotations

import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta
from typing import Any, Optional

from flask import Flask, jsonify, request
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv()

# ── embedded defaults (override with env if set) ──
_DEFAULT_MONGO_URI = "mongodb+srv://jihadhossen767_db_user:Jihad%40123@verifybot.2gunmlv.mongodb.net/VerifyBot?retryWrites=true&w=majority&appName=masumcomputer"
_DEFAULT_DB_NAME = "VerifyBot"
_DEFAULT_ADMIN_KEY = "1122"

MONGO_URI = (os.getenv("MONGO_URI") or _DEFAULT_MONGO_URI).strip()
DB_NAME = (os.getenv("DB_NAME") or _DEFAULT_DB_NAME).strip() or _DEFAULT_DB_NAME
ADMIN_KEY = (os.getenv("ADMIN_KEY") or _DEFAULT_ADMIN_KEY).strip()
PORT = int(os.getenv("PORT", "8002"))
ENV = os.getenv("ENV", "production")

app = Flask(__name__, static_folder='static', static_url_path='/static')

_client: Optional[MongoClient] = None
_db = None
_mongo_error: Optional[str] = None
_mongo_lock = threading.Lock()

apk_users_col = None
sessions_col = None
settings_col = None
login_log_col = None


def _connect_mongo(force: bool = False) -> bool:
    """Connect or reconnect. Returns True if db is usable."""
    global _client, _db, _mongo_error
    global apk_users_col, sessions_col, settings_col, login_log_col

    with _mongo_lock:
        if _db is not None and not force:
            try:
                _client.admin.command("ping")
                return True
            except Exception as e:
                _mongo_error = str(e)
                _db = None

        if not MONGO_URI:
            _mongo_error = "MONGO_URI env is empty — set it in Vercel Environment Variables"
            _db = None
            apk_users_col = sessions_col = settings_col = login_log_col = None
            return False

        try:
            _client = MongoClient(
                MONGO_URI,
                serverSelectionTimeoutMS=8000,
                connectTimeoutMS=8000,
            )
            _client.admin.command("ping")
            _db = _client[DB_NAME]
            apk_users_col = _db["apk_users"]
            sessions_col = _db["sessions"]
            settings_col = _db["settings"]
            login_log_col = _db["apk_login_log"]
            try:
                apk_users_col.create_index("username", unique=True)
                sessions_col.create_index("token", unique=True)
            except Exception:
                pass
            _mongo_error = None
            print("[*] Mongo connected:", DB_NAME)
            return True
        except Exception as e:
            _mongo_error = str(e)
            _db = None
            apk_users_col = sessions_col = settings_col = login_log_col = None
            print("[!] Mongo init failed:", e)
            return False


# connect once at import (Vercel cold start)
_connect_mongo()


def require_db():
    if _db is None:
        _connect_mongo(force=True)
    return _db is not None


# ── helpers ──────────────────────────────────────────────────────

_login_attempts: dict[str, list[float]] = {}
_login_lock = threading.Lock()


def get_client_ip() -> str:
    return (
        request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
        .split(",")[0]
        .strip()
    )


def check_rate_limit(ip: str, max_attempts: int = 30, window: int = 60) -> bool:
    now = time.time()
    with _login_lock:
        attempts = [t for t in _login_attempts.get(ip, []) if now - t < window]
        if len(attempts) >= max_attempts:
            return False
        attempts.append(now)
        _login_attempts[ip] = attempts
    return True


def _settings_bool(key: str, default: bool = False) -> bool:
    if not require_db() or settings_col is None:
        return default
    doc = settings_col.find_one({"_id": key})
    if not doc:
        settings_col.insert_one({"_id": key, "enabled": default})
        return default
    return bool(doc.get("enabled", default))


def get_free_mode() -> bool:
    return _settings_bool("free_mode", False)


def get_maintenance() -> bool:
    return _settings_bool("maintenance", False)


def set_setting(key: str, enabled: bool) -> None:
    if not require_db() or settings_col is None:
        return
    settings_col.update_one(
        {"_id": key}, {"$set": {"enabled": bool(enabled)}}, upsert=True
    )


def create_session(username: str, role: str, ttl_seconds: int = 8 * 3600) -> str:
    token = secrets.token_hex(32)
    sessions_col.insert_one(
        {
            "token": token,
            "username": username,
            "role": role,
            "created_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(seconds=ttl_seconds),
        }
    )
    return token


def verify_session(token: Optional[str], required_role: Optional[str] = None):
    if not token or not require_db() or sessions_col is None:
        return None
    doc = sessions_col.find_one(
        {"token": token, "expires_at": {"$gt": datetime.utcnow()}}
    )
    if not doc:
        return None
    if required_role and doc.get("role") != required_role:
        return None
    return doc


def delete_session(token: Optional[str]) -> None:
    if token and sessions_col is not None:
        sessions_col.delete_one({"token": token})



def _json_body() -> dict:
    """Never raise 415 on GET/empty body."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return {}
    try:
        return request.get_json(silent=True) or {}
    except Exception:
        return {}

def verify_api_key() -> bool:
    key = (
        request.headers.get("X-API-Key")
        or request.headers.get("x-api-key")
        or _json_body().get("admin_key")
        or request.args.get("admin_key")
        or ""
    )
    return bool(key) and key == ADMIN_KEY


def require_admin() -> tuple[bool, Any]:
    data = _json_body()
    token = data.get("session_token") or request.args.get("session_token", "")
    sess = verify_session(token)
    if sess and sess.get("role") == "main_admin":
        return True, sess
    if verify_api_key():
        return True, {"role": "api_key"}
    return False, None


def _apk_user_public(doc: dict) -> Optional[dict]:
    if not doc:
        return None
    exp = doc.get("expire")
    if isinstance(exp, datetime):
        exp = exp.strftime("%Y-%m-%d %H:%M:%S UTC")
    return {
        "username": doc.get("username"),
        "status": doc.get("status", "true"),
        "access": doc.get("access", "∞"),
        "expire": exp,
        "key": doc.get("key") or doc.get("username"),
        "note": doc.get("note", ""),
        "hwid_lock": bool(doc.get("hwid_lock", False)),
        "hwid": doc.get("hwid") or "",
        "days": doc.get("days"),
        "created_at": (
            doc["created_at"].strftime("%Y-%m-%d %H:%M:%S")
            if doc.get("created_at")
            else None
        ),
    }


def _parse_expire(doc: dict) -> tuple[bool, str]:
    expire = doc.get("expire")
    if expire is None:
        return True, "9999999999999"
    if isinstance(expire, datetime):
        if expire < datetime.utcnow():
            return False, expire.strftime("%Y-%m-%d %H:%M:%S UTC")
        return True, expire.strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        exp_n = float(expire)
        if 1e12 < exp_n < 1e15:
            if exp_n < time.time() * 1000:
                return False, str(expire)
            return True, str(expire)
        return True, str(expire)
    except (TypeError, ValueError):
        return True, str(expire)


def _db_error_payload():
    return jsonify(
        {
            "ok": False,
            "status": "error",
            "reason": "DB",
            "error": "database unavailable",
            "hint": _mongo_error
            or "Set MONGO_URI in Vercel env and redeploy",
        }
    ), 503


@app.after_request
def add_headers(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Server"] = "ApkAuth"
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-API-Key"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response


# ── root + health (no more naked 404 confusion) ─────────────────

@app.route("/", methods=["GET"])
def root():
    # browser → admin UI; curl/json clients → status payload
    accept = (request.headers.get("Accept") or "").lower()
    if "text/html" in accept and "application/json" not in accept.split(",")[0]:
        return app.send_static_file("index.html")
    mongo_ok = require_db()
    return jsonify(
        {
            "service": "apk-auth",
            "ok": True,
            "mongo": mongo_ok,
            "mongo_error": None if mongo_ok else _mongo_error,
            "endpoints": {
                "login": "POST /api/apk/login",
                "ping": "GET /api/ping",
                "status": "GET /api/status",
                "admin_verify": "POST /admin/verify",
                "users_add": "POST /api/apk/users/add",
                "panel": "GET /  (browser)",
            },
            "env": ENV,
        }
    ), 200


@app.route("/panel", methods=["GET"])
def panel():
    return app.send_static_file("index.html")


@app.route("/api/ping", methods=["GET"])
def ping():
    return jsonify({"ok": True, "service": "apk-auth", "env": ENV}), 200


@app.route("/api/status", methods=["GET"])
def status():
    mongo_ok = require_db()
    return jsonify(
        {
            "ok": True,
            "free_mode": get_free_mode() if mongo_ok else False,
            "maintenance": get_maintenance() if mongo_ok else False,
            "mongo": mongo_ok,
            "mongo_error": None if mongo_ok else _mongo_error,
        }
    ), 200


@app.route("/api/reconnect", methods=["POST"])
def reconnect():
    """Force mongo reconnect — admin only (or open for ops)."""
    ok_admin, _ = require_admin()
    if not ok_admin:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    ok = _connect_mongo(force=True)
    return jsonify(
        {
            "status": "success" if ok else "error",
            "mongo": ok,
            "mongo_error": _mongo_error,
        }
    ), 200 if ok else 503


# ── admin session ────────────────────────────────────────────────

@app.route("/admin/verify", methods=["POST", "OPTIONS"])
def admin_verify():
    if request.method == "OPTIONS":
        return ("", 204)
    ip = get_client_ip()
    if not check_rate_limit(ip, max_attempts=15, window=60):
        return jsonify({"status": "error", "message": "Too many attempts"}), 429
    data = _json_body()
    if data.get("admin_key") != ADMIN_KEY:
        return jsonify({"status": "error", "message": "Invalid admin key"}), 403
    if not require_db():
        return _db_error_payload()
    token = create_session("main_admin", "main_admin")
    return jsonify(
        {"status": "success", "role": "main_admin", "session_token": token}
    ), 200


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    data = _json_body()
    delete_session(data.get("session_token", ""))
    return jsonify({"status": "success"}), 200


@app.route("/admin/toggle_free_mode", methods=["POST", "OPTIONS"])
def toggle_free_mode():
    if request.method == "OPTIONS":
        return ("", 204)
    ok, _ = require_admin()
    if not ok:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    if not require_db():
        return _db_error_payload()
    data = _json_body()
    if "enabled" in data:
        new_state = bool(data["enabled"])
    else:
        new_state = not get_free_mode()
    set_setting("free_mode", new_state)
    return jsonify({"status": "success", "free_mode": new_state}), 200


@app.route("/admin/toggle_maintenance", methods=["POST", "OPTIONS"])
def toggle_maintenance():
    if request.method == "OPTIONS":
        return ("", 204)
    ok, _ = require_admin()
    if not ok:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    if not require_db():
        return _db_error_payload()
    data = _json_body()
    if "enabled" in data:
        new_state = bool(data["enabled"])
    else:
        new_state = not get_maintenance()
    set_setting("maintenance", new_state)
    return jsonify({"status": "success", "maintenance": new_state}), 200


# ── APK login ────────────────────────────────────────────────────

@app.route("/api/apk/login", methods=["POST", "OPTIONS"])
def apk_login():
    if request.method == "OPTIONS":
        return ("", 204)

    if not require_db() or apk_users_col is None or sessions_col is None:
        return _db_error_payload()

    ip = get_client_ip()
    if not check_rate_limit(ip, max_attempts=30, window=60):
        return jsonify(
            {"ok": False, "status": "error", "reason": "RATE", "error": "Too many attempts"}
        ), 429

    if get_maintenance():
        return jsonify(
            {
                "ok": False,
                "status": "error",
                "reason": "MAINTENANCE",
                "error": "Server under maintenance",
            }
        ), 503

    data = _json_body()
    username = (
        data.get("username")
        or data.get("user")
        or data.get("Usuário")
        or data.get("Usuario")
        or ""
    ).strip()
    password = (
        data.get("password")
        or data.get("pass")
        or data.get("senha")
        or data.get("Senha")
        or ""
    ).strip()

    if not username or not password:
        return jsonify(
            {
                "ok": False,
                "status": "error",
                "reason": "EMPTY",
                "error": "username and password required",
            }
        ), 400

    if get_free_mode():
        tok = secrets.token_hex(16)
        return jsonify(
            {
                "ok": True,
                "status": "success",
                "reason": "OK",
                "username": username,
                "key": username,
                "status_user": "true",
                "access": "∞",
                "expire": "2099-12-31 23:59:59 UTC",
                "remaining_days": 9999,
                "hwid_lock": False,
                "token": tok,
                "free_mode": True,
            }
        ), 200

    doc = apk_users_col.find_one(
        {"username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}}
    )
    if not doc:
        return jsonify(
            {
                "ok": False,
                "status": "error",
                "reason": "USER_OR_PASS",
                "error": "bad credentials",
            }
        ), 401

    stored = str(doc.get("password", ""))
    if stored != password and stored.upper() != password.upper():
        return jsonify(
            {
                "ok": False,
                "status": "error",
                "reason": "USER_OR_PASS",
                "error": "bad credentials",
            }
        ), 401

    status = str(doc.get("status", "true")).lower()
    if status in ("false", "0", "disabled", "no"):
        return jsonify(
            {
                "ok": False,
                "status": "error",
                "reason": "DISABLED",
                "error": "user disabled",
            }
        ), 403

    not_expired, expire_str = _parse_expire(doc)
    if not not_expired:
        return jsonify(
            {"ok": False, "status": "error", "reason": "EXPIRED", "error": "expired"}
        ), 403

    hwid_client = (
        data.get("hwid") or data.get("device") or data.get("device_id") or ""
    ).strip()
    hwid_lock = bool(doc.get("hwid_lock", False))
    bound = (doc.get("hwid") or "").strip()

    if hwid_lock:
        if not bound:
            if not hwid_client:
                return jsonify(
                    {
                        "ok": False,
                        "status": "error",
                        "reason": "HWID_REQUIRED",
                        "error": "hwid required",
                    }
                ), 400
            apk_users_col.update_one(
                {"_id": doc["_id"]},
                {"$set": {"hwid": hwid_client, "activated_at": datetime.utcnow()}},
            )
            bound = hwid_client
        elif hwid_client and bound != hwid_client:
            return jsonify(
                {
                    "ok": False,
                    "status": "error",
                    "reason": "HWID_MISMATCH",
                    "error": "device not authorized",
                }
            ), 403

    token = secrets.token_hex(16)
    sessions_col.insert_one(
        {
            "token": token,
            "username": doc.get("username"),
            "role": "apk_user",
            "created_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(hours=24),
        }
    )

    remaining_days = None
    if isinstance(doc.get("expire"), datetime):
        remaining_days = max((doc["expire"] - datetime.utcnow()).days, 0)

    try:
        if login_log_col is not None:
            login_log_col.insert_one(
                {
                    "username": doc.get("username"),
                    "hwid": hwid_client or bound,
                    "ip": ip,
                    "version": data.get("version") or "apk",
                    "logged_at": datetime.utcnow(),
                }
            )
    except Exception:
        pass

    return jsonify(
        {
            "ok": True,
            "status": "success",
            "reason": "OK",
            "username": doc.get("username"),
            "key": doc.get("key") or doc.get("username"),
            "status_user": doc.get("status", "true"),
            "access": doc.get("access", "∞"),
            "expire": expire_str,
            "remaining_days": remaining_days,
            "hwid_lock": hwid_lock,
            "token": token,
        }
    ), 200


# ── APK user admin ───────────────────────────────────────────────

@app.route("/api/apk/users", methods=["GET", "OPTIONS"])
def apk_users_list():
    if request.method == "OPTIONS":
        return ("", 204)
    ok, _ = require_admin()
    if not ok:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    if not require_db():
        return _db_error_payload()
    rows = list(
        apk_users_col.find({}, {"_id": 0, "password": 0}).sort("created_at", -1)
    )
    for r in rows:
        if r.get("created_at") and isinstance(r["created_at"], datetime):
            r["created_at"] = r["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        if isinstance(r.get("expire"), datetime):
            r["expire"] = r["expire"].strftime("%Y-%m-%d %H:%M:%S UTC")
    return jsonify({"status": "success", "total": len(rows), "users": rows}), 200


@app.route("/api/apk/users/add", methods=["POST", "OPTIONS"])
def apk_users_add():
    if request.method == "OPTIONS":
        return ("", 204)
    ok, _ = require_admin()
    if not ok:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    if not require_db():
        return _db_error_payload()

    data = _json_body()
    username = (data.get("username") or "").strip()
    password = str(data.get("password") or "")
    if not username or not password:
        return jsonify(
            {"status": "error", "message": "username and password required"}
        ), 400

    if apk_users_col.find_one(
        {"username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}}
    ):
        return jsonify({"status": "error", "message": "user exists"}), 409

    days = data.get("days")
    expire = data.get("expire")
    days_val = None
    if days is not None and expire is None:
        try:
            days_val = int(days)
            expire = datetime.utcnow() + timedelta(days=days_val)
        except (TypeError, ValueError):
            expire = "9999999999999"
    if expire is None:
        expire = "9999999999999"

    doc = {
        "username": username,
        "password": password,
        "status": str(data.get("status", "true")),
        "access": str(data.get("access", "∞")),
        "expire": expire,
        "days": days_val,
        "key": str(data.get("key") or username),
        "note": str(data.get("note") or ""),
        "hwid_lock": bool(data.get("hwid_lock", False)),
        "hwid": "",
        "created_at": datetime.utcnow(),
    }
    apk_users_col.insert_one(doc)
    return jsonify({"status": "success", "user": _apk_user_public(doc)}), 200


@app.route("/api/apk/users/set", methods=["POST", "OPTIONS"])
def apk_users_set():
    if request.method == "OPTIONS":
        return ("", 204)
    ok, _ = require_admin()
    if not ok:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    if not require_db():
        return _db_error_payload()

    data = _json_body()
    username = (data.get("username") or "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400

    doc = apk_users_col.find_one(
        {"username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}}
    )
    if not doc:
        return jsonify({"status": "error", "message": "user not found"}), 404

    updates: dict[str, Any] = {}
    if "password" in data and data["password"] is not None:
        updates["password"] = str(data["password"])
    if "status" in data:
        updates["status"] = str(data["status"])
    if "access" in data:
        updates["access"] = str(data["access"])
    if "note" in data:
        updates["note"] = str(data["note"])
    if "hwid_lock" in data:
        updates["hwid_lock"] = bool(data["hwid_lock"])
    if "days" in data and data["days"] is not None:
        try:
            d = int(data["days"])
            updates["days"] = d
            updates["expire"] = datetime.utcnow() + timedelta(days=d)
        except (TypeError, ValueError):
            pass
    if "expire" in data and data["expire"] is not None:
        updates["expire"] = data["expire"]

    if not updates:
        return jsonify({"status": "error", "message": "nothing to update"}), 400

    apk_users_col.update_one({"_id": doc["_id"]}, {"$set": updates})
    doc.update(updates)
    return jsonify({"status": "success", "user": _apk_user_public(doc)}), 200


@app.route("/api/apk/users/reset-hwid", methods=["POST", "OPTIONS"])
def apk_users_reset_hwid():
    if request.method == "OPTIONS":
        return ("", 204)
    ok, _ = require_admin()
    if not ok:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    if not require_db():
        return _db_error_payload()
    data = _json_body()
    username = (data.get("username") or "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    result = apk_users_col.update_one(
        {"username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}},
        {"$set": {"hwid": "", "activated_at": None}},
    )
    if result.matched_count == 0:
        return jsonify({"status": "error", "message": "user not found"}), 404
    return jsonify({"status": "success", "message": "hwid cleared"}), 200


@app.route("/api/apk/users/delete", methods=["POST", "OPTIONS"])
def apk_users_delete():
    if request.method == "OPTIONS":
        return ("", 204)
    ok, _ = require_admin()
    if not ok:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    if not require_db():
        return _db_error_payload()
    data = _json_body()
    username = (data.get("username") or "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    result = apk_users_col.delete_one(
        {"username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}}
    )
    if result.deleted_count == 0:
        return jsonify({"status": "error", "message": "user not found"}), 404
    return jsonify({"status": "success", "message": "deleted"}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=(ENV != "production"))
