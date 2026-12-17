import os
from pathlib import Path
import io
import uuid
import secrets
import threading
import time
import urllib.request
import json
import base64
import requests
from datetime import datetime, timedelta, timezone

BD_TZ = timezone(timedelta(hours=6))

def to_bd_str(dt):
    """Convert a naive UTC datetime to 'YYYY-MM-DD HH:MM:SS' in BD time."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(BD_TZ).strftime("%Y-%m-%d %I:%M:%S %p")
from flask import Flask, request, jsonify, render_template
from pymongo import MongoClient
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

load_dotenv()

# Deployment configuration (kept in app.py as requested).
MONGO_URI = 'mongodb+srv://jihadhossen767_db_user:Jihad%40123@verifybot.2gunmlv.mongodb.net/VerifyBot?retryWrites=true&w=majority&appName=masumcomputer'
DB_NAME = 'VerifyBot'
ADMIN_KEY = '1122'
DLL_LICENSE_ENABLED = False

app = Flask(__name__, static_folder='static', static_url_path='')

# ── DLL License Blueprint ──
DLL_LICENSE_ENABLED = False
if DLL_LICENSE_ENABLED:
    from license import license_bp
    app.register_blueprint(license_bp)
    print("[*] DLL License routes enabled")
else:
    print("[*] DLL License routes disabled")

# ---------- MongoDB ----------
_mongo_uri = MONGO_URI
try:
    client = MongoClient(_mongo_uri, serverSelectionTimeoutMS=8000) if _mongo_uri else MongoClient(serverSelectionTimeoutMS=8000)
    db = client[DB_NAME]
except Exception as _e:
    print("[!] Mongo init warning:", _e)
    client = None
    db = None

class _LazyCol:
    def __init__(self, name):
        self._name = name
    def __getattr__(self, item):
        if db is None:
            raise RuntimeError("MongoDB not configured (set MONGO_URI env)")
        return getattr(db[self._name], item)

licenses_col = _LazyCol("licenses") if db is not None else db["licenses"] if db is not None else None
# real collections when db ok
if db is not None:
    licenses_col = db["licenses"]
    users_col = db["users"]
    subadmins_col = db["subadmins"]
    server_keys_col = db["server_keys"]
    sessions_col = db["sessions"]
    antidebug_col = db["antidebug_reports"]
    sid_approvals_col = db["sid_approvals"]
    settings_col = db["settings"]
    apk_users_col = db["apk_users"]
else:
    licenses_col = users_col = subadmins_col = server_keys_col = None
    sessions_col = antidebug_col = sid_approvals_col = settings_col = apk_users_col = None

ADMIN_KEY = ADMIN_KEY
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")

# ---------- অটো অ্যাপ্রুভ সেটিংস ----------
def get_auto_approve():
    doc = settings_col.find_one({"_id": "auto_approve"})
    if not doc:
        settings_col.insert_one({"_id": "auto_approve", "enabled": False})
        return False
    return doc.get("enabled", False)

def set_auto_approve(state):
    settings_col.update_one({"_id": "auto_approve"}, {"$set": {"enabled": state}}, upsert=True)

def get_auto_approve_duration():
    doc = settings_col.find_one({"_id": "auto_approve_duration"})
    if not doc:
        return 30
    return doc.get("days", 30)

def set_auto_approve_duration(days):
    settings_col.update_one({"_id": "auto_approve_duration"}, {"$set": {"days": days}}, upsert=True)

# ---------- SERVER STATUS সেটিংস (free_mode / maintenance / version) ----------
def get_free_mode():
    doc = settings_col.find_one({"_id": "free_mode"})
    if not doc:
        settings_col.insert_one({"_id": "free_mode", "enabled": False})
        return False
    return doc.get("enabled", False)

def set_free_mode(state):
    settings_col.update_one({"_id": "free_mode"}, {"$set": {"enabled": bool(state)}}, upsert=True)

def get_maintenance():
    doc = settings_col.find_one({"_id": "maintenance"})
    if not doc:
        settings_col.insert_one({"_id": "maintenance", "enabled": False})
        return False
    return doc.get("enabled", False)

def set_maintenance(state):
    settings_col.update_one({"_id": "maintenance"}, {"$set": {"enabled": bool(state)}}, upsert=True)

def get_server_version():
    doc = settings_col.find_one({"_id": "server_version"})
    if not doc:
        settings_col.insert_one({"_id": "server_version", "value": "1.0.0"})
        return "1.0.0"
    return doc.get("value", "1.0.0")

def set_server_version(value):
    settings_col.update_one({"_id": "server_version"}, {"$set": {"value": str(value)}}, upsert=True)

# ---------- API KEY SYSTEM ----------
def generate_api_key(prefix="key"):
    return f"{prefix}_{secrets.token_urlsafe(32)}"

def get_main_admin_api_key():
    """Main admin এর persistent API key। না থাকলে অটো জেনারেট করে।"""
    doc = settings_col.find_one({"_id": "main_admin_api_key"})
    if not doc:
        new_key = generate_api_key("madm")
        settings_col.update_one({"_id": "main_admin_api_key"}, {"$set": {"value": new_key}}, upsert=True)
        return new_key
    return doc.get("value")

def regenerate_main_admin_api_key():
    new_key = generate_api_key("madm")
    settings_col.update_one({"_id": "main_admin_api_key"}, {"$set": {"value": new_key}}, upsert=True)
    return new_key

def get_subadmin_api_key(username):
    """Subadmin এর api_key ফেরত দেয়, না থাকলে (পুরনো একাউন্ট হলে) অটো জেনারেট করে সেভ করে দেয়।"""
    sa = subadmins_col.find_one({"username": username})
    if not sa:
        return None
    if not sa.get("api_key"):
        new_key = generate_api_key("sub")
        subadmins_col.update_one({"username": username}, {"$set": {"api_key": new_key}})
        return new_key
    return sa["api_key"]

def regenerate_subadmin_api_key(username):
    new_key = generate_api_key("sub")
    subadmins_col.update_one({"username": username}, {"$set": {"api_key": new_key}})
    return new_key

def verify_api_key():
    """
    Request থেকে API key বের করে (Header: X-API-Key, অথবা query/body এর api_key)।
    Return করে {"role": "main_admin"/"sub_admin", "username": ...} অথবা None (invalid হলে)।
    """
    api_key = request.headers.get("X-API-Key", "").strip()
    if not api_key:
        api_key = request.args.get("api_key", "").strip()
    if not api_key and request.is_json:
        body = request.get_json(silent=True) or {}
        api_key = (body.get("api_key") or "").strip()
    if not api_key:
        return None
    if api_key == get_main_admin_api_key():
        return {"role": "main_admin", "username": "main_admin"}
    sa = subadmins_col.find_one({"api_key": api_key, "active": True})
    if sa:
        sa_expires = sa.get("expires_at")
        if sa_expires and sa_expires < datetime.utcnow():
            return None
        return {"role": "sub_admin", "username": sa["username"]}
    return None

# ---------- EXE VERSION / EXE BINDING ----------
def get_exe_global_version():
    doc = settings_col.find_one({"_id": "exe_global_version"})
    return doc.get("value") if doc else None

def set_exe_global_version(value):
    settings_col.update_one({"_id": "exe_global_version"}, {"$set": {"value": str(value) if value else None}}, upsert=True)

# ---------- RSA KEY ----------
def load_or_generate_rsa_key():
    doc = server_keys_col.find_one({"_id": "rsa_private_key"})
    if doc:
        private_key = serialization.load_pem_private_key(
            doc["pem"].encode('utf-8'), password=None, backend=default_backend()
        )
        print("[*] RSA key loaded from MongoDB.")
        return private_key
    else:
        private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048, backend=default_backend()
        )
        pem_str = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')
        server_keys_col.insert_one({
            "_id": "rsa_private_key", "pem": pem_str, "created_at": datetime.utcnow()
        })
        print("[*] RSA key generated and saved to MongoDB.")
        return private_key

try:
    SERVER_PRIVATE_KEY = load_or_generate_rsa_key()
    SERVER_PUBLIC_KEY = SERVER_PRIVATE_KEY.public_key()
    PEM_PUBLIC = SERVER_PUBLIC_KEY.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
except Exception as _rsa_e:
    print("[!] RSA init deferred/failed:", _rsa_e)
    SERVER_PRIVATE_KEY = None
    SERVER_PUBLIC_KEY = None
    PEM_PUBLIC = ""

def sign_data_rsa(data_string):
    signature = SERVER_PRIVATE_KEY.sign(
        data_string.encode('utf-8'), padding.PKCS1v15(), hashes.SHA256()
    )
    return base64.b64encode(signature).decode('utf-8')

# ---------- SESSION HELPERS ----------
def create_session(username, role, ttl_seconds=None):
    token = secrets.token_hex(32)
    if ttl_seconds is None:
        if role in ("main_admin", "sub_admin"):
            ttl_seconds = 8 * 3600
        else:
            ttl_seconds = 10
    sessions_col.insert_one({
        "token": token,
        "username": username,
        "role": role,
        "created_at": datetime.utcnow(),
        "expires_at": datetime.utcnow() + timedelta(seconds=ttl_seconds)
    })
    return token

def verify_session(token, required_role=None):
    if not token:
        return None
    doc = sessions_col.find_one({"token": token, "expires_at": {"$gt": datetime.utcnow()}})
    if not doc:
        return None
    if required_role and doc.get("role") != required_role:
        return None
    if doc.get("role") == "sub_admin":
        # sub-admin account নিজেই expire করে গেলে (main admin এর সেট করা মেয়াদ শেষ হলে)
        # session valid থাকলেও আর কাজ করতে দেওয়া হবে না।
        sa = subadmins_col.find_one({"username": doc["username"]})
        if not sa or not sa.get("active", True):
            return None
        sa_expires = sa.get("expires_at")
        if sa_expires and sa_expires < datetime.utcnow():
            return None
    return doc

def delete_session(token):
    sessions_col.delete_one({"token": token})

# ---------- RATE LIMITING ----------
_login_attempts = {}
_login_lock = threading.Lock()

def check_rate_limit(ip, max_attempts=20, window=1):
    now = time.time()
    with _login_lock:
        attempts = _login_attempts.get(ip, [])
        attempts = [t for t in attempts if now - t < window]
        if len(attempts) >= max_attempts:
            return False
        attempts.append(now)
        _login_attempts[ip] = attempts
    return True

def get_client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()

# ---------- SECURITY HEADERS ----------
@app.after_request
def add_security_headers(response):
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Server'] = 'LicenseServer'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response

@app.route('/index.html')
def index_html():
    return index()

@app.route('/')
def index():
    candidates = [
        Path(__file__).resolve().parent / 'static' / 'index.html',
        Path(__file__).resolve().parent / 'index.html',
    ]
    for c in candidates:
        if c.is_file():
            return c.read_text(encoding='utf-8'), 200, {'Content-Type': 'text/html; charset=utf-8'}
    try:
        return app.send_static_file('index.html')
    except Exception as e:
        return jsonify({'status': 'error', 'message': 'index.html missing', 'detail': str(e)}), 404


def generate_license_key():
    raw = str(uuid.uuid4()).replace("-", "").upper()
    return f"{raw[:6]}-{raw[6:12]}-{raw[12:18]}-{raw[18:24]}"

# ════════════════════════════════════════════════════════════════
# SID APPROVAL SYSTEM
# ════════════════════════════════════════════════════════════════

@app.route('/api/ping', methods=['GET'])
def api_ping():
    return jsonify({"ok": True, "service": "aimz", "mongo": bool(_mongo_uri)}), 200

@app.route('/api/status', methods=['GET'])
def api_status():
    return jsonify({
        "free_mode": get_free_mode(),
        "maintenance": get_maintenance(),
        "server_time": int(time.time() * 1000),
        "version": get_server_version()
    }), 200

@app.route('/api/check', methods=['GET', 'POST'])
def check_sid():
    sid = request.values.get("sid", "").strip()
    if not sid:
        return jsonify({"status": "error", "message": "sid required"}), 400

    # ---- Maintenance mode gate ----
    if get_maintenance():
        print(f"[DENIED] maintenance mode ON sid={sid}")
        return jsonify({"status": "denied", "message": "Server under maintenance", "sid": sid}), 200

    # ---- Free mode gate: auto approve everything ----
    if get_free_mode():
        print(f"[GRANTED] free_mode ON sid={sid} auto approved")
        return jsonify({
            "status": "success",
            "message": "Authorized (Free Mode)",
            "sid": sid,
            "remaining_days": 999,
            "expires_at": "2099-12-31 23:59:59 UTC"
        }), 200

    doc = sid_approvals_col.find_one({"sid": sid})

    if not doc:
        auto_approve = get_auto_approve()
        if auto_approve:
            duration_days = get_auto_approve_duration()
            expires_at = datetime.utcnow() + timedelta(days=duration_days)
            sid_approvals_col.insert_one({
                "sid": sid,
                "status": "approved",
                "created_at": datetime.utcnow(),
                "approved_at": datetime.utcnow(),
                "expires_at": expires_at,
                "duration_days": duration_days,
                "requested_ip": get_client_ip(),
                "auto_approved": True
            })
            return jsonify({
                "status": "success",
                "message": "Authorized",
                "sid": sid,
                "remaining_days": duration_days,
                "expires_at": expires_at.strftime("%Y-%m-%d %H:%M:%S UTC")
            }), 200
        else:
            sid_approvals_col.insert_one({
                "sid": sid,
                "status": "pending",
                "created_at": datetime.utcnow(),
                "approved_at": None,
                "expires_at": None,
                "requested_ip": get_client_ip(),
                "auto_approved": False
            })
            return jsonify({
                "status": "pending",
                "message": "SID submitted for approval. Please wait.",
                "sid": sid
            }), 403

    status = doc.get("status")
    if status == "approved":
        expires_at = doc.get("expires_at")
        if expires_at and expires_at < datetime.utcnow():
            sid_approvals_col.delete_one({"sid": sid})
            return jsonify({
                "status": "denied",
                "message": "SID expired",
                "sid": sid
            }), 403
        if expires_at:
            remaining_days = max((expires_at - datetime.utcnow()).days, 0)
            expires_at_str = expires_at.strftime("%Y-%m-%d %H:%M:%S UTC")
        else:
            remaining_days = 999
            expires_at_str = "2099-12-31 23:59:59 UTC"
        return jsonify({
            "status": "success",
            "message": "Authorized",
            "sid": sid,
            "remaining_days": remaining_days,
            "expires_at": expires_at_str
        }), 200
    elif status == "pending":
        return jsonify({
            "status": "pending",
            "message": "SID pending approval",
            "sid": sid
        }), 403
    else:
        return jsonify({
            "status": "denied",
            "message": "SID rejected",
            "sid": sid
        }), 403

@app.route('/request_approval', methods=['POST'])
def request_approval():
    sid = request.form.get("sid", "").strip()
    if not sid:
        return "SID required", 400
    existing = sid_approvals_col.find_one({"sid": sid})
    if existing:
        status = existing.get("status")
        if status == "approved":
            return f"SID {sid} already approved.", 200
        elif status == "pending":
            return f"SID {sid} already pending approval.", 200
        elif status == "rejected":
            sid_approvals_col.delete_one({"sid": sid})
        else:
            sid_approvals_col.delete_one({"sid": sid})
    auto_approve = get_auto_approve()
    if auto_approve:
        duration_days = get_auto_approve_duration()
        sid_approvals_col.insert_one({
            "sid": sid,
            "status": "approved",
            "created_at": datetime.utcnow(),
            "approved_at": datetime.utcnow(),
            "expires_at": datetime.utcnow() + timedelta(days=duration_days),
            "duration_days": duration_days,
            "requested_ip": get_client_ip(),
            "auto_approved": True
        })
        return f"SID {sid} auto-approved successfully! Valid for {duration_days} days.", 200
    else:
        sid_approvals_col.insert_one({
            "sid": sid,
            "status": "pending",
            "created_at": datetime.utcnow(),
            "approved_at": None,
            "expires_at": None,
            "requested_ip": get_client_ip(),
            "auto_approved": False
        })
        return f"SID {sid} submitted for approval. Wait for admin to approve.", 200

@app.route('/admin/toggle_auto_approve', methods=['POST'])
def toggle_auto_approve():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    new_state = data.get("enabled", False)
    if new_state:
        duration_days = data.get("duration_days")
        if duration_days is None:
            return jsonify({"status": "error", "message": "duration_days required to enable auto approve"}), 400
        try:
            duration_days = int(duration_days)
        except (ValueError, TypeError):
            return jsonify({"status": "error", "message": "duration_days must be a number"}), 400
        if duration_days < 1:
            return jsonify({"status": "error", "message": "duration_days must be at least 1"}), 400
        set_auto_approve_duration(duration_days)
    set_auto_approve(new_state)
    return jsonify({"status": "success", "auto_approve": new_state, "duration_days": get_auto_approve_duration()}), 200

@app.route('/admin/auto_approve_status', methods=['GET'])
def auto_approve_status():
    token = request.args.get("session_token", "")
    sess = verify_session(token, "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    return jsonify({"status": "success", "auto_approve": get_auto_approve(), "duration_days": get_auto_approve_duration()}), 200

@app.route('/admin/toggle_free_mode', methods=['POST'])
def toggle_free_mode():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    new_state = bool(data.get("enabled", False))
    set_free_mode(new_state)
    return jsonify({"status": "success", "free_mode": new_state}), 200

@app.route('/admin/toggle_maintenance', methods=['POST'])
def toggle_maintenance():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    new_state = bool(data.get("enabled", False))
    set_maintenance(new_state)
    return jsonify({"status": "success", "maintenance": new_state}), 200

@app.route('/admin/set_version', methods=['POST'])
def set_version_route():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    version = str(data.get("version", "")).strip()
    if not version:
        return jsonify({"status": "error", "message": "version required"}), 400
    set_server_version(version)
    return jsonify({"status": "success", "version": version}), 200

@app.route('/admin/server_status_settings', methods=['GET'])
def admin_server_status_settings():
    token = request.args.get("session_token", "")
    sess = verify_session(token)
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    return jsonify({
        "status": "success",
        "free_mode": get_free_mode(),
        "maintenance": get_maintenance(),
        "version": get_server_version()
    }), 200

@app.route('/admin/pending_sids', methods=['GET'])
def admin_pending_sids():
    token = request.args.get("session_token", "")
    sess = verify_session(token)
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    pending = list(sid_approvals_col.find({"status": "pending"}, {"_id": 0}))
    for doc in pending:
        doc["created_at"] = to_bd_str(doc.get("created_at", datetime.utcnow()))
    return jsonify({"status": "success", "pending": pending}), 200

@app.route('/admin/approve_sid', methods=['POST'])
def admin_approve_sid():
    data = request.json or {}
    sess = verify_session(data.get("session_token"))
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    sid = data.get("sid", "").strip()
    action = data.get("action", "").strip()
    if not sid or action not in ["approve", "reject"]:
        return jsonify({"status": "error", "message": "sid and action required"}), 400

    update_fields = {"approved_at": datetime.utcnow(), "approved_by": sess["username"]}

    if action == "approve":
        duration_days = data.get("duration_days")
        if duration_days is None:
            return jsonify({"status": "error", "message": "duration_days required to approve a SID"}), 400
        try:
            duration_days = int(duration_days)
        except (ValueError, TypeError):
            return jsonify({"status": "error", "message": "duration_days must be a number"}), 400
        if duration_days < 1:
            return jsonify({"status": "error", "message": "duration_days must be at least 1"}), 400
        update_fields["status"] = "approved"
        update_fields["expires_at"] = datetime.utcnow() + timedelta(days=duration_days)
        update_fields["duration_days"] = duration_days
        update_fields["created_by"] = sess["username"]
    else:
        update_fields["status"] = "rejected"
        update_fields["expires_at"] = None

    sid_approvals_col.update_one(
        {"sid": sid},
        {
            "$set": update_fields,
            "$setOnInsert": {
                "created_at": datetime.utcnow(),
                "requested_ip": get_client_ip(),
                "auto_approved": False
            }
        },
        upsert=True
    )
    return jsonify({
        "status": "success",
        "message": f"SID {sid} {action}ed",
        "sid": sid
    }), 200

@app.route('/admin/all_sids', methods=['GET'])
def admin_all_sids():
    token = request.args.get("session_token", "")
    sess = verify_session(token)
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    sid_filter = {}
    if sess.get("role") == "sub_admin":
        sid_filter = {"created_by": sess["username"]}
    all_sids = list(sid_approvals_col.find(sid_filter, {"_id": 0}).sort("created_at", -1))
    for doc in all_sids:
        doc["created_at"] = to_bd_str(doc.get("created_at", datetime.utcnow()))
        if doc.get("approved_at"):
            doc["approved_at"] = to_bd_str(doc["approved_at"])
        if doc.get("expires_at"):
            now = datetime.utcnow()
            remaining = (doc["expires_at"] - now).days
            doc["remaining_days"] = max(remaining, 0)
            doc["expires_at"] = to_bd_str(doc["expires_at"])
        else:
            doc["remaining_days"] = None
            doc["expires_at"] = None
    return jsonify({"status": "success", "sids": all_sids}), 200

@app.route('/admin/delete_sid', methods=['POST'])
def admin_delete_sid():
    data = request.json or {}
    sess = verify_session(data.get("session_token"))
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    sid = data.get("sid", "").strip()
    if not sid:
        return jsonify({"status": "error", "message": "sid required"}), 400
    delete_filter = {"sid": sid}
    if sess.get("role") == "sub_admin":
        delete_filter["created_by"] = sess["username"]
    result = sid_approvals_col.delete_one(delete_filter)
    if result.deleted_count == 0:
        return jsonify({"status": "error", "message": "SID not found or not authorized to delete this SID"}), 404
    return jsonify({"status": "success", "message": f"SID {sid} deleted"}), 200

@app.route('/admin/auto_approved_sids', methods=['GET'])
def admin_auto_approved_sids():
    token = request.args.get("session_token", "")
    sess = verify_session(token, "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    docs = list(sid_approvals_col.find({"auto_approved": True}, {"_id": 0}).sort("created_at", -1))
    for doc in docs:
        doc["created_at"] = to_bd_str(doc.get("created_at", datetime.utcnow()))
        if doc.get("expires_at"):
            now = datetime.utcnow()
            remaining = (doc["expires_at"] - now).days
            doc["remaining_days"] = max(remaining, 0)
            doc["expires_at"] = to_bd_str(doc["expires_at"])
        else:
            doc["remaining_days"] = None
            doc["expires_at"] = None
    return jsonify({"status": "success", "sids": docs}), 200

@app.route('/admin/delete_all_auto_approved', methods=['POST'])
def admin_delete_all_auto_approved():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    result = sid_approvals_col.delete_many({"auto_approved": True})
    return jsonify({"status": "success", "message": f"{result.deleted_count} auto-approved SIDs deleted",
                    "deleted_count": result.deleted_count}), 200

# ════════════════════════════════════════════════════════════════
# TOKEN VALIDATION
# ════════════════════════════════════════════════════════════════

@app.route('/api/validate_token', methods=['POST'])
def validate_token():
    data = request.json or {}
    token = data.get("token")
    hwid = data.get("hwid")
    session_token = data.get("session_token")
    if not token or not hwid:
        return jsonify({"status": "denied"}), 400

    if session_token:
        sess = verify_session(session_token)
        if not sess:
            return jsonify({"status": "denied", "reason": "session expired or invalid"}), 403

    try:
        payload = jwt.decode(token, SERVER_PUBLIC_KEY, algorithms=["RS256"])
    except jwt.ExpiredSignatureError:
        return jsonify({"status": "denied", "reason": "token expired"}), 403
    except jwt.InvalidTokenError:
        return jsonify({"status": "denied", "reason": "invalid token"}), 403

    if payload.get("hwid") != hwid:
        return jsonify({"status": "denied", "reason": "hwid mismatch"}), 403

    return jsonify({"status": "ok"}), 200

# ════════════════════════════════════════════════════════════════
# ANTI-DEBUG REPORT
# ════════════════════════════════════════════════════════════════

@app.route('/api/antidebug_report', methods=['POST'])
def antidebug_report():
    data = request.json or {}
    hwid = data.get("hwid", "unknown")
    username = data.get("username", "unknown")
    machine_name = data.get("machine_name", "unknown")
    reason = data.get("reason", "unknown")
    timestamp_str = data.get("timestamp", datetime.utcnow().isoformat())
    screenshot_b64 = data.get("screenshot", "")
    ip = get_client_ip()

    if not screenshot_b64:
        return jsonify({"status": "error", "message": "No screenshot"}), 400

    try:
        antidebug_col.insert_one({
            "hwid": hwid,
            "username": username,
            "machine_name": machine_name,
            "ip": ip,
            "reason": reason,
            "timestamp": datetime.utcnow(),
            "screenshot_base64": screenshot_b64
        })
    except Exception as e:
        print(f"[!] MongoDB save failed: {e}")

    discord_error = None
    if not DISCORD_WEBHOOK_URL:
        discord_error = "DISCORD_WEBHOOK_URL not set"
        print("[!] DISCORD_WEBHOOK_URL is empty/not set on server")
    else:
        try:
            shot = screenshot_b64
            if shot.strip().startswith("data:") and "," in shot:
                shot = shot.split(",", 1)[1]  # strip data:image/png;base64, prefix

            image_data = base64.b64decode(shot)
            temp_filename = f"antidebug_{hwid[:8]}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.png"

            payload = {
                "content": f"🚨 **AntiDebug Detected!**\n"
                           f"**PC User:** {username}\n"
                           f"**Machine:** {machine_name}\n"
                           f"**IP:** {ip}\n"
                           f"**HWID:** {hwid}\n"
                           f"**Reason:** {reason}\n"
                           f"**Time:** {timestamp_str}"
            }
            files = {"file": (temp_filename, io.BytesIO(image_data), "image/png")}
            response = requests.post(DISCORD_WEBHOOK_URL, data=payload, files=files, timeout=15)
            response.raise_for_status()
            print("[*] AntiDebug report sent to Discord.")
        except Exception as e:
            discord_error = str(e)
            print(f"[!] Discord send failed: {e}")

    return jsonify({"status": "success", "discord_error": discord_error}), 200


@app.route('/api/antidebug_report_meta', methods=['POST'])
def antidebug_report_meta():
    """
    হালকা metadata-only endpoint — Cloudflare Worker এখান থেকে কল করে,
    screenshot ছাড়া শুধু MongoDB তে log রাখার জন্য (Vercel এর 4.5MB body
    limit এড়াতে Worker নিজেই screenshot সহ Discord এ সরাসরি পাঠায়)।
    """
    data = request.json or {}
    hwid = data.get("hwid", "unknown")
    username = data.get("username", "unknown")
    machine_name = data.get("machine_name", "unknown")
    reason = data.get("reason", "unknown")
    timestamp_str = data.get("timestamp", datetime.utcnow().isoformat())
    ip = get_client_ip()

    try:
        antidebug_col.insert_one({
            "hwid": hwid,
            "username": username,
            "machine_name": machine_name,
            "ip": ip,
            "reason": reason,
            "timestamp": datetime.utcnow(),
            "timestamp_reported": timestamp_str,
            "screenshot_base64": None  # Discord এ সরাসরি গেছে, DB তে রাখা হচ্ছে না
        })
    except Exception as e:
        print(f"[!] MongoDB save failed (meta): {e}")
        return jsonify({"status": "error", "message": str(e)}), 500

    return jsonify({"status": "success"}), 200

# ════════════════════════════════════════════════════════════════
# MAIN ADMIN ROUTES
# ════════════════════════════════════════════════════════════════

@app.route('/admin/verify', methods=['POST'])
def admin_verify():
    ip = get_client_ip()
    if not check_rate_limit(ip):
        return jsonify({"status": "error", "message": "Too many attempts"}), 429
    data = request.json or {}
    if data.get("admin_key") != ADMIN_KEY:
        return jsonify({"status": "error", "message": "Invalid admin key"}), 403
    token = create_session("main_admin", "main_admin")
    return jsonify({"status": "success", "role": "main_admin", "session_token": token}), 200

@app.route('/admin/logout', methods=['POST'])
def admin_logout():
    data = request.json or {}
    delete_session(data.get("session_token", ""))
    return jsonify({"status": "success"}), 200

@app.route('/admin/api-key', methods=['GET'])
def admin_get_api_key():
    token = request.args.get("session_token", "")
    sess = verify_session(token, "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    return jsonify({"status": "success", "api_key": get_main_admin_api_key()}), 200

@app.route('/admin/api-key/regenerate', methods=['POST'])
def admin_regenerate_api_key():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    new_key = regenerate_main_admin_api_key()
    return jsonify({"status": "success", "api_key": new_key,
                     "message": "নতুন API key জেনারেট হয়েছে। পুরোনো key আর কাজ করবে না।"}), 200

@app.route('/admin/create', methods=['POST'])
def create_license():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    days = int(data.get("days", 30))
    note = data.get("note", "")
    hwid_lock = bool(data.get("hwid_lock", True))
    key = generate_license_key()
    licenses_col.insert_one({
        "key": key, "days": days, "note": note,
        "created_at": datetime.utcnow(), "expires_at": None,
        "activated": False, "hwid": None, "hwid_lock": hwid_lock,
        "activated_at": None, "created_by": "main_admin"
    })
    return jsonify({"status": "success", "license_key": key, "days": days,
                    "expires_at": f"Starts after first use ({days} days)",
                    "note": note, "hwid_lock": hwid_lock}), 200

@app.route('/admin/list', methods=['GET'])
def list_licenses():
    token = request.args.get("session_token", "")
    sess = verify_session(token, "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    all_licenses = list(licenses_col.find({"is_public": {"$ne": True}}, {"_id": 0}))
    for lic in all_licenses:
        lic["created_at"] = lic["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        if lic.get("expires_at"):
            lic["expires_at"] = lic["expires_at"].strftime("%Y-%m-%d %H:%M:%S")
            lic["expired"] = lic["expires_at"] < datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        else:
            lic["expires_at"] = f"Pending ({lic.get('days', '?')} days after first use)"
            lic["expired"] = False
        if lic.get("activated_at"):
            lic["activated_at"] = lic["activated_at"].strftime("%Y-%m-%d %H:%M:%S")
    return jsonify({"status": "success", "total": len(all_licenses), "licenses": all_licenses}), 200

@app.route('/admin/revoke', methods=['POST'])
def revoke_license():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    key = data.get("key", "").strip().upper()
    result = licenses_col.delete_one({"key": key})
    if result.deleted_count == 0:
        return jsonify({"status": "error", "message": "License not found"}), 404
    return jsonify({"status": "success", "message": f"License {key} revoked"}), 200

@app.route('/admin/reset-hwid', methods=['POST'])
def reset_hwid():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    key = data.get("key", "").strip().upper()
    result = licenses_col.update_one({"key": key}, {"$set": {
        "activated": False, "hwid": None, "activated_at": None
    }})
    if result.matched_count == 0:
        return jsonify({"status": "error", "message": "License not found"}), 404
    return jsonify({"status": "success", "message": f"HWID reset for {key}"}), 200

@app.route('/admin/create-subadmin', methods=['POST'])
def create_subadmin():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()
    note = data.get("note", "").strip()
    if not username or not password:
        return jsonify({"status": "error", "message": "Username and password required"}), 400
    if subadmins_col.find_one({"username": username}):
        return jsonify({"status": "error", "message": "Username already exists"}), 409

    # max_licenses: কতগুলো ইউজার/লাইসেন্স key এই reseller তৈরি করতে পারবে।
    # -1 বা খালি রাখলে = Unlimited। 0 বা পজিটিভ সংখ্যা দিলে সেটাই hard limit।
    raw_limit = data.get("max_licenses", -1)
    try:
        max_licenses = int(raw_limit)
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "max_licenses must be a number"}), 400
    if max_licenses < -1:
        return jsonify({"status": "error", "message": "max_licenses must be -1 (unlimited) or >= 0"}), 400

    # max_days: subadmin কতদিনের (days) license/user সর্বোচ্চ তৈরি করতে পারবে।
    # -1 বা খালি রাখলে = Unlimited (cap নাই)।
    raw_max_days = data.get("max_days", -1)
    try:
        max_days = int(raw_max_days) if raw_max_days not in (None, "") else -1
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "max_days must be a number"}), 400
    if max_days < -1 or max_days == 0:
        return jsonify({"status": "error", "message": "max_days must be -1 (unlimited) or >= 1"}), 400

    # can_toggle_hwid_lock: False হলে subadmin HWID lock অফ করতে পারবে না (সবসময় locked থাকবে)।
    can_toggle_hwid_lock = bool(data.get("can_toggle_hwid_lock", True))

    # can_set_days: False হলে subadmin নিজে days বাছাই করতে পারবে না, default_days ব্যবহার হবে।
    can_set_days = bool(data.get("can_set_days", True))

    raw_default_days = data.get("default_days", 30)
    try:
        default_days = int(raw_default_days)
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "default_days must be a number"}), 400
    if default_days < 1:
        return jsonify({"status": "error", "message": "default_days must be >= 1"}), 400
    if max_days != -1 and default_days > max_days:
        return jsonify({"status": "error", "message": "default_days cannot exceed max_days"}), 400

    # subadmin_days: এই sub-admin একাউন্টটাই কতদিন valid থাকবে (license এর মতোই মেয়াদ)।
    # -1 বা খালি রাখলে = কখনো expire করবে না।
    raw_subadmin_days = data.get("subadmin_days", -1)
    try:
        subadmin_days = int(raw_subadmin_days) if raw_subadmin_days not in (None, "") else -1
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "subadmin_days must be a number"}), 400
    if subadmin_days < -1 or subadmin_days == 0:
        return jsonify({"status": "error", "message": "subadmin_days must be -1 (never expire) or >= 1"}), 400
    expires_at = None if subadmin_days == -1 else datetime.utcnow() + timedelta(days=subadmin_days)

    subadmins_col.insert_one({
        "username": username,
        "password": generate_password_hash(password),
        "note": note,
        "created_at": datetime.utcnow(),
        "active": True,
        "max_licenses": max_licenses,
        "max_days": max_days,
        "can_toggle_hwid_lock": can_toggle_hwid_lock,
        "can_set_days": can_set_days,
        "default_days": default_days,
        "expires_at": expires_at,
        "api_key": generate_api_key("sub"),
        "exe_version": None,
        "exe_expired": False
    })
    return jsonify({"status": "success", "message": f"Sub-admin '{username}' created",
                     "max_licenses": max_licenses, "max_days": max_days,
                     "can_toggle_hwid_lock": can_toggle_hwid_lock,
                     "can_set_days": can_set_days, "default_days": default_days,
                     "expires_at": expires_at.strftime("%Y-%m-%d %H:%M:%S") if expires_at else "Never"}), 200

@app.route('/admin/update-subadmin-limit', methods=['POST'])
def update_subadmin_limit():
    """Main admin যেকোনো সময় কোনো reseller/sub-admin এর license creation limit বদলাতে পারবে।"""
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = data.get("username", "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    raw_limit = data.get("max_licenses")
    if raw_limit is None:
        return jsonify({"status": "error", "message": "max_licenses required"}), 400
    try:
        max_licenses = int(raw_limit)
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "max_licenses must be a number"}), 400
    if max_licenses < -1:
        return jsonify({"status": "error", "message": "max_licenses must be -1 (unlimited) or >= 0"}), 400
    result = subadmins_col.update_one({"username": username}, {"$set": {"max_licenses": max_licenses}})
    if result.matched_count == 0:
        return jsonify({"status": "error", "message": "Sub-admin not found"}), 404
    return jsonify({"status": "success", "message": f"Limit for '{username}' updated",
                     "max_licenses": max_licenses}), 200

@app.route('/admin/update-subadmin-permissions', methods=['POST'])
def update_subadmin_permissions():
    """Main admin subadmin এর জন্য এই permission গুলো সেট করতে পারবে:
       - max_days: license এর days এর সর্বোচ্চ সীমা (-1 = unlimited)
       - can_toggle_hwid_lock: subadmin কি HWID lock অফ করতে পারবে
       - can_set_days: subadmin কি নিজে days বাছাই করতে পারবে (না হলে default_days ব্যবহার হবে)
       - default_days: can_set_days বন্ধ থাকলে ব্যবহৃত fixed days
       শুধু যেসব field রিকোয়েস্টে দেওয়া থাকবে সেগুলোই আপডেট হবে।"""
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = data.get("username", "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    sa = subadmins_col.find_one({"username": username})
    if not sa:
        return jsonify({"status": "error", "message": "Sub-admin not found"}), 404

    update_fields = {}

    if "max_days" in data:
        raw_max_days = data.get("max_days")
        try:
            max_days = int(raw_max_days) if raw_max_days not in (None, "") else -1
        except (ValueError, TypeError):
            return jsonify({"status": "error", "message": "max_days must be a number"}), 400
        if max_days < -1 or max_days == 0:
            return jsonify({"status": "error", "message": "max_days must be -1 (unlimited) or >= 1"}), 400
        update_fields["max_days"] = max_days

    if "can_toggle_hwid_lock" in data:
        update_fields["can_toggle_hwid_lock"] = bool(data.get("can_toggle_hwid_lock"))

    if "can_set_days" in data:
        update_fields["can_set_days"] = bool(data.get("can_set_days"))

    if "default_days" in data:
        raw_default_days = data.get("default_days")
        try:
            default_days = int(raw_default_days)
        except (ValueError, TypeError):
            return jsonify({"status": "error", "message": "default_days must be a number"}), 400
        if default_days < 1:
            return jsonify({"status": "error", "message": "default_days must be >= 1"}), 400
        update_fields["default_days"] = default_days

    if not update_fields:
        return jsonify({"status": "error", "message": "No valid fields to update"}), 400

    # consistency check: final max_days vs final default_days
    final_max_days = update_fields.get("max_days", sa.get("max_days", -1))
    final_default_days = update_fields.get("default_days", sa.get("default_days", 30))
    if final_max_days != -1 and final_default_days > final_max_days:
        return jsonify({"status": "error", "message": "default_days cannot exceed max_days"}), 400

    subadmins_col.update_one({"username": username}, {"$set": update_fields})
    updated = subadmins_col.find_one({"username": username}, {"_id": 0, "password": 0})
    return jsonify({"status": "success", "message": f"Permissions for '{username}' updated",
                     "max_days": updated.get("max_days", -1),
                     "can_toggle_hwid_lock": updated.get("can_toggle_hwid_lock", True),
                     "can_set_days": updated.get("can_set_days", True),
                     "default_days": updated.get("default_days", 30)}), 200

@app.route('/admin/update-subadmin-expiry', methods=['POST'])
def update_subadmin_expiry():
    """Main admin sub-admin একাউন্টের নিজের মেয়াদ (validity) সেট/renew করতে পারবে —
       ঠিক license validity সেট করার মতোই। subadmin_days = এখন থেকে কতদিন account সচল থাকবে।
       -1 দিলে account আর কখনো expire করবে না।"""
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = data.get("username", "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    sa = subadmins_col.find_one({"username": username})
    if not sa:
        return jsonify({"status": "error", "message": "Sub-admin not found"}), 404
    raw_days = data.get("subadmin_days", -1)
    try:
        subadmin_days = int(raw_days) if raw_days not in (None, "") else -1
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "subadmin_days must be a number"}), 400
    if subadmin_days < -1 or subadmin_days == 0:
        return jsonify({"status": "error", "message": "subadmin_days must be -1 (never expire) or >= 1"}), 400
    expires_at = None if subadmin_days == -1 else datetime.utcnow() + timedelta(days=subadmin_days)
    subadmins_col.update_one({"username": username}, {"$set": {"expires_at": expires_at}})
    return jsonify({"status": "success", "message": f"Account validity updated for '{username}'",
                     "expires_at": expires_at.strftime("%Y-%m-%d %H:%M:%S") if expires_at else "Never"}), 200

@app.route('/admin/update-subadmin-exe', methods=['POST'])
def update_subadmin_exe():
    """
    Main admin এই সাবঅ্যাডমিনের EXE নিয়ন্ত্রণ করতে পারবে:
    - exe_version: এই সাবঅ্যাডমিনের EXE এর জন্য required version (null রাখলে check হবে না)
    - exe_expired: True করলে এই সাবঅ্যাডমিনের EXE সাথে সাথে login/use বন্ধ হয়ে যাবে (EXE_EXPIRED error)
    """
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = data.get("username", "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    sa = subadmins_col.find_one({"username": username})
    if not sa:
        return jsonify({"status": "error", "message": "Sub-admin not found"}), 404

    update_fields = {}
    if "exe_version" in data:
        v = data.get("exe_version")
        update_fields["exe_version"] = str(v).strip() if v not in (None, "") else None
    if "exe_expired" in data:
        update_fields["exe_expired"] = bool(data.get("exe_expired"))
    if not update_fields:
        return jsonify({"status": "error", "message": "No valid fields to update"}), 400

    subadmins_col.update_one({"username": username}, {"$set": update_fields})
    updated = subadmins_col.find_one({"username": username}, {"_id": 0, "password": 0})
    return jsonify({"status": "success", "message": f"EXE settings for '{username}' updated",
                     "exe_version": updated.get("exe_version"),
                     "exe_expired": updated.get("exe_expired", False)}), 200

@app.route('/admin/regenerate-subadmin-api-key', methods=['POST'])
def admin_regenerate_subadmin_api_key():
    """Main admin চাইলে যেকোনো subadmin এর API key জোরপূর্বক regenerate করে দিতে পারবে।"""
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = data.get("username", "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    sa = subadmins_col.find_one({"username": username})
    if not sa:
        return jsonify({"status": "error", "message": "Sub-admin not found"}), 404
    new_key = regenerate_subadmin_api_key(username)
    return jsonify({"status": "success", "api_key": new_key,
                     "message": f"'{username}' এর নতুন API key জেনারেট হয়েছে"}), 200

@app.route('/admin/list-subadmins', methods=['GET'])
def list_subadmins():
    token = request.args.get("session_token", "")
    sess = verify_session(token, "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    all_subs = list(subadmins_col.find({}, {"_id": 0, "password": 0}))
    for sa in all_subs:
        sa["created_at"] = sa["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        sa["license_count"] = licenses_col.count_documents({"created_by": sa["username"]})
        sa["max_licenses"] = sa.get("max_licenses", -1)
        sa["remaining"] = "Unlimited" if sa["max_licenses"] == -1 else max(0, sa["max_licenses"] - sa["license_count"])
        sa["max_days"] = sa.get("max_days", -1)
        sa["can_toggle_hwid_lock"] = sa.get("can_toggle_hwid_lock", True)
        sa["can_set_days"] = sa.get("can_set_days", True)
        sa["default_days"] = sa.get("default_days", 30)
        sa["api_key"] = sa.get("api_key") or get_subadmin_api_key(sa["username"])
        sa["exe_version"] = sa.get("exe_version")
        sa["exe_expired"] = sa.get("exe_expired", False)
        sa_expires = sa.get("expires_at")
        if sa_expires:
            sa["expires_at"] = sa_expires.strftime("%Y-%m-%d %H:%M:%S")
            sa["account_expired"] = sa_expires < datetime.utcnow()
        else:
            sa["expires_at"] = "Never"
            sa["account_expired"] = False
    return jsonify({"status": "success", "subadmins": all_subs}), 200

@app.route('/admin/delete-subadmin', methods=['POST'])
def delete_subadmin():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = data.get("username", "").strip()
    result = subadmins_col.delete_one({"username": username})
    if result.deleted_count == 0:
        return jsonify({"status": "error", "message": "Sub-admin not found"}), 404
    sessions_col.delete_many({"username": username})
    return jsonify({"status": "success", "message": f"Sub-admin '{username}' deleted"}), 200

@app.route('/admin/all-licenses', methods=['GET'])
def all_licenses_overview():
    token = request.args.get("session_token", "")
    sess = verify_session(token, "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    pipeline = [{"$group": {
        "_id": "$created_by",
        "count": {"$sum": 1},
        "active": {"$sum": {"$cond": [{"$gt": ["$expires_at", datetime.utcnow()]}, 1, 0]}}
    }}]
    summary = list(licenses_col.aggregate(pipeline))
    return jsonify({"status": "success", "summary": summary}), 200

@app.route('/admin/create-custom', methods=['POST'])
def admin_create_custom():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    creator = sess["username"]
    custom_key = data.get("custom_key", "").strip()
    days = int(data.get("days", 30))
    hwid_lock = bool(data.get("hwid_lock", True))
    note = data.get("note", "")
    if not custom_key:
        return jsonify({"status": "error", "message": "custom_key required"}), 400
    if licenses_col.find_one({"key": custom_key}):
        return jsonify({"status": "error", "message": "Key already exists"}), 409
    licenses_col.insert_one({
        "key": custom_key, "days": days, "note": note,
        "created_at": datetime.utcnow(), "expires_at": None,
        "activated": False, "hwid": None, "hwid_lock": hwid_lock,
        "activated_at": None, "created_by": creator, "is_custom": True
    })
    return jsonify({"status": "success", "license_key": custom_key, "days": days,
                    "expires_at": f"Starts after first use ({days} days)",
                    "hwid_lock": hwid_lock}), 200

@app.route('/admin/bulk-create', methods=['POST'])
def admin_bulk_create():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    count = int(data.get("count", 10))
    days = int(data.get("days", 30))
    hwid_lock = bool(data.get("hwid_lock", True))
    note = data.get("note", "")
    if count < 1 or count > 500:
        return jsonify({"status": "error", "message": "Count must be 1-500"}), 400
    now = datetime.utcnow()
    docs = []
    keys = []
    for _ in range(count):
        key = generate_license_key()
        keys.append(key)
        docs.append({
            "key": key, "days": days, "note": note, "created_at": now,
            "expires_at": None, "activated": False, "hwid": None,
            "hwid_lock": hwid_lock, "activated_at": None,
            "created_by": "main_admin", "is_public": True
        })
    licenses_col.insert_many(docs, ordered=False)
    return jsonify({"status": "success", "count": count, "keys": keys,
                    "expires_at": f"Starts after first use ({days} days)",
                    "hwid_lock": hwid_lock}), 200

@app.route('/admin/public-list', methods=['GET'])
def public_list():
    token = request.args.get("session_token", "")
    sess = verify_session(token, "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    pub_licenses = list(licenses_col.find({"is_public": True}, {"_id": 0}))
    for lic in pub_licenses:
        lic["created_at"] = lic["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        if lic.get("expires_at"):
            lic["expires_at"] = lic["expires_at"].strftime("%Y-%m-%d %H:%M:%S")
            lic["expired"] = lic["expires_at"] < datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        else:
            lic["expires_at"] = f"Pending ({lic.get('days','?')}d after use)"
            lic["expired"] = False
        if lic.get("activated_at"):
            lic["activated_at"] = lic["activated_at"].strftime("%Y-%m-%d %H:%M:%S")
    return jsonify({"status": "success", "total": len(pub_licenses), "licenses": pub_licenses}), 200

@app.route('/admin/public-delete-all', methods=['POST'])
def public_delete_all():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "main_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    result = licenses_col.delete_many({"is_public": True})
    return jsonify({"status": "success", "message": f"{result.deleted_count} public keys deleted"}), 200

@app.route('/admin/user-stats', methods=['GET'])
def user_stats():
    token = request.args.get("session_token", "")
    key = request.args.get("key", "").strip().upper()
    sess = verify_session(token)
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    if not key:
        return jsonify({"status": "error", "message": "key required"}), 400
    if sess["role"] == "sub_admin":
        lic_check = licenses_col.find_one({"key": key, "created_by": sess["username"]})
        if not lic_check:
            return jsonify({"status": "error", "message": "Not your license"}), 403
    logins = list(users_col.find({"license_key": key}, {"_id": 0}).sort("logged_at", -1).limit(100))
    for entry in logins:
        entry["logged_at"] = entry["logged_at"].strftime("%Y-%m-%d %H:%M:%S UTC")
    return jsonify({"status": "success", "license_key": key,
                    "total_logins": users_col.count_documents({"license_key": key}),
                    "logins": logins}), 200

# ════════════════════════════════════════════════════════════════
# SUB-ADMIN ROUTES
# ════════════════════════════════════════════════════════════════

@app.route('/subadmin/login', methods=['POST'])
def subadmin_login():
    ip = get_client_ip()
    if not check_rate_limit(ip):
        return jsonify({"status": "error", "message": "Too many attempts"}), 429
    data = request.json or {}
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()
    sa = subadmins_col.find_one({"username": username, "active": True})
    if not sa or not check_password_hash(sa["password"], password):
        return jsonify({"status": "error", "message": "Invalid credentials"}), 403
    sa_expires = sa.get("expires_at")
    if sa_expires and sa_expires < datetime.utcnow():
        return jsonify({"status": "error", "message": "Your sub-admin account has expired. Contact main admin."}), 403
    token = create_session(username, "sub_admin")
    return jsonify({"status": "success", "role": "sub_admin",
                    "username": username, "session_token": token}), 200

@app.route('/subadmin/logout', methods=['POST'])
def subadmin_logout():
    data = request.json or {}
    delete_session(data.get("session_token", ""))
    return jsonify({"status": "success"}), 200

@app.route('/subadmin/api-key', methods=['GET'])
def subadmin_get_api_key():
    token = request.args.get("session_token", "")
    sess = verify_session(token, "sub_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    return jsonify({"status": "success", "api_key": get_subadmin_api_key(sess["username"])}), 200

@app.route('/subadmin/api-key/regenerate', methods=['POST'])
def subadmin_regenerate_api_key():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "sub_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    new_key = regenerate_subadmin_api_key(sess["username"])
    return jsonify({"status": "success", "api_key": new_key,
                     "message": "নতুন API key জেনারেট হয়েছে। পুরোনো key আর কাজ করবে না।"}), 200

def check_subadmin_limit(username):
    """
    Reseller (sub-admin) এর license/user creation limit চেক করে।
    Returns None যদি অনুমতি থাকে, নাহলে (message, http_code) tuple রিটার্ন করে।
    """
    sa = subadmins_col.find_one({"username": username})
    if not sa:
        return ("Sub-admin not found", 404)
    max_licenses = sa.get("max_licenses", -1)
    if max_licenses == -1:
        return None  # unlimited
    current_count = licenses_col.count_documents({"created_by": username})
    if current_count >= max_licenses:
        return (f"License creation limit reached ({current_count}/{max_licenses}). Contact main admin to increase your limit.", 403)
    return None

def resolve_subadmin_days(sa, requested_days):
    """
    Main admin এর সেট করা permission অনুযায়ী subadmin এর license days ঠিক করে।
    Returns (days, error_message). error_message None হলে days ব্যবহারযোগ্য।
    """
    can_set_days = sa.get("can_set_days", True)
    default_days = sa.get("default_days", 30)
    if not can_set_days:
        # subadmin কে days বাছাই করার অনুমতি নেই, main admin এর fixed default_days ব্যবহার হবে
        return default_days, None
    max_days = sa.get("max_days", -1)
    if requested_days is None or requested_days < 1:
        return None, "days must be a positive number"
    if max_days != -1 and requested_days > max_days:
        return None, f"Max allowed days for you is {max_days} (set by main admin)"
    return requested_days, None

def resolve_subadmin_hwid_lock(sa, requested_lock):
    """
    Main admin permission না দিলে HWID lock সবসময় ON (locked) থাকবে, subadmin অফ করতে পারবে না।
    """
    if not sa.get("can_toggle_hwid_lock", True):
        return True
    return requested_lock

@app.route('/subadmin/create', methods=['POST'])
def subadmin_create_license():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "sub_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = sess["username"]
    limit_err = check_subadmin_limit(username)
    if limit_err:
        return jsonify({"status": "error", "message": limit_err[0]}), limit_err[1]
    sa = subadmins_col.find_one({"username": username}) or {}
    try:
        requested_days = int(data.get("days", 30))
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "days must be a number"}), 400
    days, day_err = resolve_subadmin_days(sa, requested_days)
    if day_err:
        return jsonify({"status": "error", "message": day_err}), 400
    note = data.get("note", "")
    hwid_lock = resolve_subadmin_hwid_lock(sa, bool(data.get("hwid_lock", True)))
    key = generate_license_key()
    licenses_col.insert_one({
        "key": key, "days": days, "note": note,
        "created_at": datetime.utcnow(), "expires_at": None,
        "activated": False, "hwid": None, "hwid_lock": hwid_lock,
        "activated_at": None, "created_by": username
    })
    return jsonify({"status": "success", "license_key": key, "days": days,
                    "expires_at": f"Starts after first use ({days} days)",
                    "note": note, "hwid_lock": hwid_lock}), 200

@app.route('/subadmin/create-custom', methods=['POST'])
def subadmin_create_custom():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "sub_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = sess["username"]
    limit_err = check_subadmin_limit(username)
    if limit_err:
        return jsonify({"status": "error", "message": limit_err[0]}), limit_err[1]
    sa = subadmins_col.find_one({"username": username}) or {}
    custom_key = data.get("custom_key", "").strip()
    try:
        requested_days = int(data.get("days", 30))
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "days must be a number"}), 400
    days, day_err = resolve_subadmin_days(sa, requested_days)
    if day_err:
        return jsonify({"status": "error", "message": day_err}), 400
    hwid_lock = resolve_subadmin_hwid_lock(sa, bool(data.get("hwid_lock", True)))
    note = data.get("note", "")
    if not custom_key:
        return jsonify({"status": "error", "message": "custom_key required"}), 400
    if licenses_col.find_one({"key": custom_key}):
        return jsonify({"status": "error", "message": "Key already exists"}), 409
    licenses_col.insert_one({
        "key": custom_key, "days": days, "note": note,
        "created_at": datetime.utcnow(), "expires_at": None,
        "activated": False, "hwid": None, "hwid_lock": hwid_lock,
        "activated_at": None, "created_by": username, "is_custom": True
    })
    return jsonify({"status": "success", "license_key": custom_key, "days": days,
                    "expires_at": f"Starts after first use ({days} days)",
                    "note": note, "hwid_lock": hwid_lock}), 200

@app.route('/subadmin/list', methods=['GET'])
def subadmin_list_licenses():
    token = request.args.get("session_token", "")
    sess = verify_session(token, "sub_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = sess["username"]
    my_licenses = list(licenses_col.find({"created_by": username}, {"_id": 0}))
    for lic in my_licenses:
        lic["created_at"] = lic["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        if lic.get("expires_at"):
            lic["expires_at"] = lic["expires_at"].strftime("%Y-%m-%d %H:%M:%S")
            lic["expired"] = lic["expires_at"] < datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        else:
            lic["expires_at"] = f"Pending ({lic.get('days', '?')} days after first use)"
            lic["expired"] = False
        if lic.get("activated_at"):
            lic["activated_at"] = lic["activated_at"].strftime("%Y-%m-%d %H:%M:%S")
    sa = subadmins_col.find_one({"username": username}) or {}
    max_licenses = sa.get("max_licenses", -1)
    remaining = "Unlimited" if max_licenses == -1 else max(0, max_licenses - len(my_licenses))
    sa_expires = sa.get("expires_at")
    account_expires_at = sa_expires.strftime("%Y-%m-%d %H:%M:%S") if sa_expires else "Never"
    account_days_left = max(0, (sa_expires - datetime.utcnow()).days) if sa_expires else None
    return jsonify({"status": "success", "total": len(my_licenses), "licenses": my_licenses,
                     "max_licenses": max_licenses, "remaining": remaining,
                     "max_days": sa.get("max_days", -1),
                     "can_toggle_hwid_lock": sa.get("can_toggle_hwid_lock", True),
                     "can_set_days": sa.get("can_set_days", True),
                     "default_days": sa.get("default_days", 30),
                     "account_expires_at": account_expires_at,
                     "account_days_left": account_days_left}), 200

@app.route('/subadmin/revoke', methods=['POST'])
def subadmin_revoke():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "sub_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = sess["username"]
    key = data.get("key", "").strip().upper()
    result = licenses_col.delete_one({"key": key, "created_by": username})
    if result.deleted_count == 0:
        return jsonify({"status": "error", "message": "License not found or not yours"}), 404
    return jsonify({"status": "success", "message": f"License {key} revoked"}), 200

@app.route('/subadmin/reset-hwid', methods=['POST'])
def subadmin_reset_hwid():
    data = request.json or {}
    sess = verify_session(data.get("session_token"), "sub_admin")
    if not sess:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = sess["username"]
    key = data.get("key", "").strip().upper()
    result = licenses_col.update_one(
        {"key": key, "created_by": username},
        {"$set": {"activated": False, "hwid": None, "activated_at": None}}
    )
    if result.matched_count == 0:
        return jsonify({"status": "error", "message": "License not found or not yours"}), 404
    return jsonify({"status": "success", "message": f"HWID reset for {key}"}), 200

# ════════════════════════════════════════════════════════════════
# PUBLIC API (X-API-Key দিয়ে অথেন্টিকেট, নিজের ওয়েবসাইট/অ্যাপ থেকে কল করার জন্য)
# একজন যা প্যানেলে করতে পারে, ঠিক সেই একই permission API দিয়েও এপ্লাই হয়।
# ════════════════════════════════════════════════════════════════

def _api_auth_or_403():
    """API key verify করে; ব্যর্থ হলে (None, error_response) রিটার্ন করে।"""
    auth = verify_api_key()
    if not auth:
        return None, (jsonify({"status": "error", "message": "Invalid or missing API key"}), 401)
    return auth, None

@app.route('/api/v1/me', methods=['GET'])
def api_v1_me():
    auth, err = _api_auth_or_403()
    if err:
        return err
    if auth["role"] == "main_admin":
        return jsonify({"status": "success", "role": "main_admin", "username": "main_admin",
                         "unlimited": True}), 200
    sa = subadmins_col.find_one({"username": auth["username"]}, {"_id": 0, "password": 0, "api_key": 0})
    total = licenses_col.count_documents({"created_by": auth["username"]})
    max_licenses = sa.get("max_licenses", -1)
    return jsonify({"status": "success", "role": "sub_admin", "username": auth["username"],
                     "max_licenses": max_licenses,
                     "remaining": "Unlimited" if max_licenses == -1 else max(0, max_licenses - total),
                     "max_days": sa.get("max_days", -1),
                     "can_toggle_hwid_lock": sa.get("can_toggle_hwid_lock", True),
                     "can_set_days": sa.get("can_set_days", True),
                     "default_days": sa.get("default_days", 30)}), 200

@app.route('/api/v1/licenses', methods=['POST'])
def api_v1_create_license():
    auth, err = _api_auth_or_403()
    if err:
        return err
    data = request.json or {}
    note = data.get("note", "")
    if auth["role"] == "main_admin":
        days = int(data.get("days", 30))
        hwid_lock = bool(data.get("hwid_lock", True))
        creator = "main_admin"
    else:
        limit_err = check_subadmin_limit(auth["username"])
        if limit_err:
            return jsonify({"status": "error", "message": limit_err[0]}), limit_err[1]
        sa = subadmins_col.find_one({"username": auth["username"]}) or {}
        try:
            requested_days = int(data.get("days", 30))
        except (ValueError, TypeError):
            return jsonify({"status": "error", "message": "days must be a number"}), 400
        days, day_err = resolve_subadmin_days(sa, requested_days)
        if day_err:
            return jsonify({"status": "error", "message": day_err}), 400
        hwid_lock = resolve_subadmin_hwid_lock(sa, bool(data.get("hwid_lock", True)))
        creator = auth["username"]
    key = generate_license_key()
    licenses_col.insert_one({
        "key": key, "days": days, "note": note,
        "created_at": datetime.utcnow(), "expires_at": None,
        "activated": False, "hwid": None, "hwid_lock": hwid_lock,
        "activated_at": None, "created_by": creator
    })
    return jsonify({"status": "success", "license_key": key, "days": days,
                     "expires_at": f"Starts after first use ({days} days)",
                     "note": note, "hwid_lock": hwid_lock}), 200

@app.route('/api/v1/licenses/custom', methods=['POST'])
def api_v1_create_custom():
    auth, err = _api_auth_or_403()
    if err:
        return err
    data = request.json or {}
    custom_key = data.get("custom_key", "").strip()
    if not custom_key:
        return jsonify({"status": "error", "message": "custom_key required"}), 400
    if licenses_col.find_one({"key": custom_key}):
        return jsonify({"status": "error", "message": "Key already exists"}), 409
    note = data.get("note", "")
    if auth["role"] == "main_admin":
        days = int(data.get("days", 30))
        hwid_lock = bool(data.get("hwid_lock", True))
        creator = "main_admin"
    else:
        limit_err = check_subadmin_limit(auth["username"])
        if limit_err:
            return jsonify({"status": "error", "message": limit_err[0]}), limit_err[1]
        sa = subadmins_col.find_one({"username": auth["username"]}) or {}
        try:
            requested_days = int(data.get("days", 30))
        except (ValueError, TypeError):
            return jsonify({"status": "error", "message": "days must be a number"}), 400
        days, day_err = resolve_subadmin_days(sa, requested_days)
        if day_err:
            return jsonify({"status": "error", "message": day_err}), 400
        hwid_lock = resolve_subadmin_hwid_lock(sa, bool(data.get("hwid_lock", True)))
        creator = auth["username"]
    licenses_col.insert_one({
        "key": custom_key, "days": days, "note": note,
        "created_at": datetime.utcnow(), "expires_at": None,
        "activated": False, "hwid": None, "hwid_lock": hwid_lock,
        "activated_at": None, "created_by": creator, "is_custom": True
    })
    return jsonify({"status": "success", "license_key": custom_key, "days": days,
                     "expires_at": f"Starts after first use ({days} days)",
                     "note": note, "hwid_lock": hwid_lock}), 200

@app.route('/api/v1/licenses/bulk', methods=['POST'])
def api_v1_bulk_create():
    auth, err = _api_auth_or_403()
    if err:
        return err
    data = request.json or {}
    try:
        count = int(data.get("count", 10))
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "count must be a number"}), 400
    if count < 1 or count > 500:
        return jsonify({"status": "error", "message": "Count must be 1-500"}), 400
    note = data.get("note", "")
    if auth["role"] == "main_admin":
        days = int(data.get("days", 30))
        hwid_lock = bool(data.get("hwid_lock", True))
        creator = "main_admin"
    else:
        sa = subadmins_col.find_one({"username": auth["username"]}) or {}
        max_licenses = sa.get("max_licenses", -1)
        if max_licenses != -1:
            current_count = licenses_col.count_documents({"created_by": auth["username"]})
            if current_count + count > max_licenses:
                return jsonify({"status": "error",
                                "message": f"Bulk count exceeds your remaining limit ({max(0, max_licenses - current_count)} left)"}), 403
        try:
            requested_days = int(data.get("days", 30))
        except (ValueError, TypeError):
            return jsonify({"status": "error", "message": "days must be a number"}), 400
        days, day_err = resolve_subadmin_days(sa, requested_days)
        if day_err:
            return jsonify({"status": "error", "message": day_err}), 400
        hwid_lock = resolve_subadmin_hwid_lock(sa, bool(data.get("hwid_lock", True)))
        creator = auth["username"]
    now = datetime.utcnow()
    docs, keys = [], []
    for _ in range(count):
        key = generate_license_key()
        keys.append(key)
        docs.append({
            "key": key, "days": days, "note": note, "created_at": now,
            "expires_at": None, "activated": False, "hwid": None,
            "hwid_lock": hwid_lock, "activated_at": None, "created_by": creator
        })
    licenses_col.insert_many(docs, ordered=False)
    return jsonify({"status": "success", "count": count, "keys": keys,
                     "expires_at": f"Starts after first use ({days} days)", "hwid_lock": hwid_lock}), 200

@app.route('/api/v1/licenses', methods=['GET'])
def api_v1_list_licenses():
    auth, err = _api_auth_or_403()
    if err:
        return err
    query = {"is_public": {"$ne": True}} if auth["role"] == "main_admin" else {"created_by": auth["username"]}
    all_licenses = list(licenses_col.find(query, {"_id": 0}))
    for lic in all_licenses:
        lic["created_at"] = lic["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        if lic.get("expires_at"):
            lic["expires_at"] = lic["expires_at"].strftime("%Y-%m-%d %H:%M:%S")
            lic["expired"] = lic["expires_at"] < datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        else:
            lic["expires_at"] = f"Pending ({lic.get('days', '?')} days after first use)"
            lic["expired"] = False
        if lic.get("activated_at"):
            lic["activated_at"] = lic["activated_at"].strftime("%Y-%m-%d %H:%M:%S")
    return jsonify({"status": "success", "total": len(all_licenses), "licenses": all_licenses}), 200

@app.route('/api/v1/licenses/revoke', methods=['POST'])
def api_v1_revoke():
    auth, err = _api_auth_or_403()
    if err:
        return err
    data = request.json or {}
    key = data.get("key", "").strip().upper()
    query = {"key": key} if auth["role"] == "main_admin" else {"key": key, "created_by": auth["username"]}
    result = licenses_col.delete_one(query)
    if result.deleted_count == 0:
        return jsonify({"status": "error", "message": "License not found or not yours"}), 404
    return jsonify({"status": "success", "message": f"License {key} revoked"}), 200

@app.route('/api/v1/licenses/reset-hwid', methods=['POST'])
def api_v1_reset_hwid():
    auth, err = _api_auth_or_403()
    if err:
        return err
    data = request.json or {}
    key = data.get("key", "").strip().upper()
    query = {"key": key} if auth["role"] == "main_admin" else {"key": key, "created_by": auth["username"]}
    result = licenses_col.update_one(query, {"$set": {"activated": False, "hwid": None, "activated_at": None}})
    if result.matched_count == 0:
        return jsonify({"status": "error", "message": "License not found or not yours"}), 404
    return jsonify({"status": "success", "message": f"HWID reset for {key}"}), 200

@app.route('/api/v1/licenses/stats', methods=['GET'])
def api_v1_stats():
    auth, err = _api_auth_or_403()
    if err:
        return err
    key = request.args.get("key", "").strip().upper()
    if not key:
        return jsonify({"status": "error", "message": "key required"}), 400
    if auth["role"] == "sub_admin":
        lic_check = licenses_col.find_one({"key": key, "created_by": auth["username"]})
        if not lic_check:
            return jsonify({"status": "error", "message": "Not your license"}), 403
    logins = list(users_col.find({"license_key": key}, {"_id": 0}).sort("logged_at", -1).limit(100))
    for entry in logins:
        entry["logged_at"] = entry["logged_at"].strftime("%Y-%m-%d %H:%M:%S UTC")
    return jsonify({"status": "success", "license_key": key,
                     "total_logins": users_col.count_documents({"license_key": key}),
                     "logins": logins}), 200



# ════════════════════════════════════════════════════════════════
# APK AUTH (X-AIM style username + password — keeps EXE/launcher auth intact)
# Base: https://optimizer.mscc.workers.dev
# POST /api/apk/login  {"username":"...","password":"..."}
# Admin manage via panel session or X-API-Key
# ════════════════════════════════════════════════════════════════

def _apk_user_public(doc):
    if not doc:
        return None
    exp = doc.get("expire")
    if isinstance(exp, datetime):
        exp = exp.strftime("%Y-%m-%d %H:%M:%S")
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
        "created_at": doc.get("created_at").strftime("%Y-%m-%d %H:%M:%S") if doc.get("created_at") else None,
    }

@app.route('/api/apk/login', methods=['POST', 'OPTIONS'])
def apk_login():
    if request.method == 'OPTIONS':
        resp = app.make_response(('', 204))
        resp.headers['Access-Control-Allow-Origin'] = '*'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type'
        resp.headers['Access-Control-Allow-Methods'] = 'POST, OPTIONS'
        return resp

    ip = get_client_ip()
    if not check_rate_limit(ip, max_attempts=30, window=60):
        return jsonify({"ok": False, "status": "error", "reason": "RATE", "error": "Too many attempts"}), 429

    if get_maintenance():
        return jsonify({"ok": False, "status": "error", "reason": "MAINTENANCE", "error": "Server under maintenance"}), 503

    data = request.json or {}
    username = (data.get("username") or data.get("user") or data.get("Usuário") or "").strip()
    password = (data.get("password") or data.get("pass") or data.get("senha") or data.get("Senha") or "").strip()
    if not username or not password:
        return jsonify({"ok": False, "status": "error", "reason": "EMPTY", "error": "username and password required"}), 400

    # Free mode: accept any non-empty credentials for APK testing
    if get_free_mode():
        return jsonify({
            "ok": True,
            "status": "success",
            "reason": "OK",
            "username": username,
            "key": username,
            "access": "∞",
            "expire": "2099-12-31 23:59:59",
            "token": secrets.token_hex(16),
            "free_mode": True,
        }), 200

    # Case-insensitive username match (X-AIM style)
    import re
    doc = apk_users_col.find_one({
        "username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}
    })
    if not doc or str(doc.get("password", "")) != password:
        # also try upper-equal password path like original app (password stored plain for APK simplicity)
        if not doc:
            return jsonify({"ok": False, "status": "error", "reason": "USER_OR_PASS", "error": "bad credentials"}), 401
        if str(doc.get("password", "")).upper() != password.upper():
            return jsonify({"ok": False, "status": "error", "reason": "USER_OR_PASS", "error": "bad credentials"}), 401

    status = str(doc.get("status", "true")).lower()
    if status in ("false", "0", "disabled", "no"):
        return jsonify({"ok": False, "status": "error", "reason": "DISABLED", "error": "user disabled"}), 403

    expire = doc.get("expire")
    if expire is not None:
        try:
            if isinstance(expire, datetime):
                if expire < datetime.utcnow():
                    return jsonify({"ok": False, "status": "error", "reason": "EXPIRED", "error": "expired"}), 403
                expire_str = expire.strftime("%Y-%m-%d %H:%M:%S UTC")
            else:
                # numeric epoch ms or huge far-future number
                exp_n = float(expire)
                if 1e12 < exp_n < 1e15 and exp_n < time.time() * 1000:
                    return jsonify({"ok": False, "status": "error", "reason": "EXPIRED", "error": "expired"}), 403
                expire_str = str(expire)
        except (TypeError, ValueError):
            expire_str = str(expire)
    else:
        expire_str = "9999999999999"

    hwid_client = (data.get("hwid") or data.get("device") or data.get("device_id") or "").strip()
    hwid_lock = bool(doc.get("hwid_lock", False))
    bound = (doc.get("hwid") or "").strip()

    if hwid_lock:
        if not bound:
            if not hwid_client:
                return jsonify({"ok": False, "status": "error", "reason": "HWID_REQUIRED", "error": "hwid required"}), 400
            apk_users_col.update_one({"_id": doc["_id"]}, {"$set": {"hwid": hwid_client, "activated_at": datetime.utcnow()}})
            bound = hwid_client
        elif hwid_client and bound != hwid_client:
            return jsonify({"ok": False, "status": "error", "reason": "HWID_MISMATCH", "error": "device not authorized"}), 403

    token = secrets.token_hex(16)
    sessions_col.insert_one({
        "token": token,
        "username": doc.get("username"),
        "role": "apk_user",
        "created_at": datetime.utcnow(),
        "expires_at": datetime.utcnow() + timedelta(hours=24),
    })
    users_col.insert_one({
        "license_key": doc.get("key") or doc.get("username"),
        "hwid": hwid_client or bound,
        "ip": ip,
        "version": data.get("version") or "apk",
        "logged_at": datetime.utcnow(),
        "source": "apk",
    })

    # remaining days if expire is datetime
    remaining_days = None
    if isinstance(doc.get("expire"), datetime):
        remaining_days = max((doc["expire"] - datetime.utcnow()).days, 0)

    return jsonify({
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
    }), 200


@app.route('/api/apk/users', methods=['GET'])
def apk_users_list():
    """List APK users — main/sub admin session or API key."""
    token = request.args.get("session_token", "")
    sess = verify_session(token)
    auth = None
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        auth = verify_api_key()
        if not auth:
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
    rows = list(apk_users_col.find({}, {"_id": 0, "password": 0}).sort("created_at", -1))
    for r in rows:
        if r.get("created_at"):
            r["created_at"] = r["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        if isinstance(r.get("expire"), datetime):
            r["expire"] = r["expire"].strftime("%Y-%m-%d %H:%M:%S")
    return jsonify({"status": "success", "total": len(rows), "users": rows}), 200


@app.route('/api/apk/users/add', methods=['POST'])
def apk_users_add():
    data = request.json or {}
    token = data.get("session_token", "")
    sess = verify_session(token)
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        auth = verify_api_key()
        if not auth:
            return jsonify({"status": "error", "message": "Unauthorized"}), 403

    username = (data.get("username") or "").strip()
    password = str(data.get("password") or "")
    if not username or not password:
        return jsonify({"status": "error", "message": "username and password required"}), 400

    import re
    if apk_users_col.find_one({"username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}}):
        return jsonify({"status": "error", "message": "user exists"}), 409

    days = data.get("days")
    expire = data.get("expire")
    if days is not None and expire is None:
        try:
            expire = datetime.utcnow() + timedelta(days=int(days))
        except (TypeError, ValueError):
            expire = "9999999999999"
    if expire is None:
        expire = "9999999999999"

    hwid_lock = bool(data.get("hwid_lock", False))
    days_val = None
    try:
        if data.get("days") is not None:
            days_val = int(data.get("days"))
    except (TypeError, ValueError):
        days_val = None

    doc = {
        "username": username,
        "password": password,  # plain for APK parity with Firebase Senha field
        "status": str(data.get("status", "true")),
        "access": str(data.get("access", "∞")),
        "expire": expire,
        "days": days_val,
        "key": str(data.get("key") or username),
        "note": str(data.get("note") or ""),
        "hwid_lock": hwid_lock,
        "hwid": None,
        "created_at": datetime.utcnow(),
        "created_by": (sess or {}).get("username") or (auth or {}).get("username") or "admin",
    }
    apk_users_col.insert_one(doc)
    return jsonify({"status": "success", "user": _apk_user_public(doc)}), 200


@app.route('/api/apk/users/set', methods=['POST'])
def apk_users_set():
    data = request.json or {}
    token = data.get("session_token", "")
    sess = verify_session(token)
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        auth = verify_api_key()
        if not auth:
            return jsonify({"status": "error", "message": "Unauthorized"}), 403

    username = (data.get("username") or "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    import re
    doc = apk_users_col.find_one({"username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}})
    if not doc:
        return jsonify({"status": "error", "message": "user not found"}), 404

    updates = {}
    for field in ("password", "status", "access", "key", "note"):
        if field in data and data[field] is not None:
            updates[field] = str(data[field])
    if "hwid_lock" in data:
        updates["hwid_lock"] = bool(data.get("hwid_lock"))
    if data.get("reset_hwid"):
        updates["hwid"] = None
        updates["activated_at"] = None
    if "days" in data and data["days"] is not None:
        try:
            d = int(data["days"])
            updates["days"] = d
            updates["expire"] = datetime.utcnow() + timedelta(days=d)
        except (TypeError, ValueError):
            pass
    elif "expire" in data and data["expire"] is not None:
        updates["expire"] = data["expire"]

    if not updates:
        return jsonify({"status": "error", "message": "nothing to update"}), 400
    apk_users_col.update_one({"_id": doc["_id"]}, {"$set": updates})
    doc.update(updates)
    return jsonify({"status": "success", "user": _apk_user_public(doc)}), 200




@app.route('/api/apk/users/reset-hwid', methods=['POST'])
def apk_users_reset_hwid():
    data = request.json or {}
    token = data.get("session_token", "")
    sess = verify_session(token)
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        auth = verify_api_key()
        if not auth:
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = (data.get("username") or "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    import re
    result = apk_users_col.update_one(
        {"username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}},
        {"$set": {"hwid": None, "activated_at": None}}
    )
    if result.matched_count == 0:
        return jsonify({"status": "error", "message": "user not found"}), 404
    return jsonify({"status": "success", "message": f"hwid reset for {username}"}), 200

@app.route('/api/apk/users/delete', methods=['POST'])
def apk_users_delete():
    data = request.json or {}
    token = data.get("session_token", "")
    sess = verify_session(token)
    if not sess or sess.get("role") not in ("main_admin", "sub_admin"):
        auth = verify_api_key()
        if not auth:
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
    username = (data.get("username") or "").strip()
    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400
    import re
    result = apk_users_col.delete_one({"username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}})
    if result.deleted_count == 0:
        return jsonify({"status": "error", "message": "user not found"}), 404
    return jsonify({"status": "success", "message": f"deleted {username}"}), 200


# ════════════════════════════════════════════════════════════════
# EXE AUTH (username+password দিয়ে EXE লগইন — EXE তে শুধু ইউজারনেম "সেট" থাকে,
# আলাদা কোনো API key hardcode করা লাগে না। ভার্সন mismatch/expire হলে ব্লক হয়ে যায়।)
# ════════════════════════════════════════════════════════════════

@app.route('/api/exe/auth', methods=['POST'])
def exe_auth():
    ip = get_client_ip()
    if not check_rate_limit(ip):
        return jsonify({"status": "error", "message": "Too many attempts"}), 429
    data = request.json or {}
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()
    version = data.get("version", "").strip()
    if not username or not password:
        return jsonify({"status": "error", "message": "username and password required"}), 400

    # main admin এর নিজের EXE (ADMIN_KEY কে password হিসেবে ব্যবহার করে, username = "main_admin")
    if username == "main_admin":
        if password != ADMIN_KEY:
            return jsonify({"status": "error", "message": "Invalid credentials"}), 403
        global_version = get_exe_global_version()
        if global_version and version != global_version:
            return jsonify({"status": "error", "message": "VERSION_EXPIRED"}), 403
        return jsonify({"status": "success", "role": "main_admin", "username": "main_admin",
                         "api_key": get_main_admin_api_key()}), 200

    sa = subadmins_col.find_one({"username": username, "active": True})
    if not sa or not check_password_hash(sa["password"], password):
        return jsonify({"status": "error", "message": "Invalid credentials"}), 403
    sa_expires = sa.get("expires_at")
    if sa_expires and sa_expires < datetime.utcnow():
        return jsonify({"status": "error", "message": "Your sub-admin account has expired. Contact main admin."}), 403
    if sa.get("exe_expired"):
        return jsonify({"status": "error", "message": "EXE_EXPIRED"}), 403
    required_version = sa.get("exe_version")
    if required_version and version != required_version:
        return jsonify({"status": "error", "message": "VERSION_EXPIRED"}), 403

    return jsonify({"status": "success", "role": "sub_admin", "username": username,
                     "api_key": get_subadmin_api_key(username)}), 200


# =================================================================================================
# NEW ROUTE: EXE VERSION CHECK (ONLY USERNAME, NO PASSWORD REQUIRED)
# =================================================================================================
@app.route('/api/exe/version_check', methods=['POST'])
def exe_version_check():
    data = request.json or {}
    username = data.get("username", "").strip()
    version = data.get("version", "").strip()

    if not username:
        return jsonify({"status": "error", "message": "username required"}), 400

    sa = subadmins_col.find_one({"username": username, "active": True})
    if not sa:
        return jsonify({"status": "error", "message": "Sub-admin not found"}), 404

    # Check subadmin account expiry
    sa_expires = sa.get("expires_at")
    if sa_expires and sa_expires < datetime.utcnow():
        return jsonify({"status": "error", "message": "Account expired"}), 403

    # Check EXE_EXPIRED flag
    if sa.get("exe_expired"):
        return jsonify({"status": "error", "message": "EXE_EXPIRED"}), 403

    # Check VERSION_EXPIRED
    required_version = sa.get("exe_version")
    if required_version and version != required_version:
        return jsonify({"status": "error", "message": "VERSION_EXPIRED"}), 403

    return jsonify({"status": "success"}), 200
# =================================================================================================


# ════════════════════════════════════════════════════════════════
# LAUNCHER AUTH
# ════════════════════════════════════════════════════════════════

REQUIRED_VERSION = "2.0"

@app.route('/api/launcher_auth', methods=['POST'])
def launcher_auth():
    data = request.json or {}
    version = data.get("version", "").strip()
    if version != REQUIRED_VERSION:
        return jsonify({"status": "error", "message": "VERSION_EXPIRED"}), 403

    key = data.get("key", "").strip().upper()
    hwid = data.get("hwid", "").strip()
    client_nonce = data.get("nonce", "").strip()
    client_timestamp = data.get("timestamp", 0)

    if not key or not hwid or not client_nonce:
        return jsonify({"status": "error", "message": "key, hwid and nonce required"}), 400

    server_now = int(datetime.utcnow().timestamp())
    if abs(server_now - int(client_timestamp)) > 300:
        return jsonify({"status": "error", "message": "Request timestamp expired"}), 403

    license = licenses_col.find_one({"key": key})
    if not license:
        return jsonify({"status": "error", "message": "Invalid license key"}), 404

    hwid_lock = license.get("hwid_lock", True)
    if hwid_lock:
        if not license.get("activated"):
            activated_at = datetime.utcnow()
            expires_at = activated_at + timedelta(days=license["days"])
            licenses_col.update_one({"key": key}, {"$set": {
                "activated": True, "hwid": hwid,
                "activated_at": activated_at, "expires_at": expires_at
            }})
            license["expires_at"] = expires_at
        elif license.get("hwid") != hwid:
            return jsonify({"status": "error", "message": "HWID mismatch - unauthorized device"}), 403
    else:
        if not license.get("activated"):
            activated_at = datetime.utcnow()
            expires_at = activated_at + timedelta(days=license["days"])
            licenses_col.update_one({"key": key}, {"$set": {
                "activated": True, "activated_at": activated_at, "expires_at": expires_at
            }})
            license["expires_at"] = expires_at

    if not license.get("expires_at"):
        return jsonify({"status": "error", "message": "License error"}), 500
    if license["expires_at"] < datetime.utcnow():
        return jsonify({"status": "error", "message": "License expired"}), 403

    client_ip = get_client_ip()
    users_col.insert_one({
        "license_key": key, "hwid": hwid, "ip": client_ip,
        "version": version, "logged_at": datetime.utcnow()
    })

    session_token = create_session("launcher_user", "user")

    jwt_payload = {
        "license_key": key, "hwid": hwid, "nonce": client_nonce,
        "exp": datetime.utcnow() + timedelta(hours=24)
    }
    encoded_jwt = jwt.encode(jwt_payload, SERVER_PRIVATE_KEY, algorithm="RS256")

    response_data = {
        "status": "success",
        "message": "Authorized",
        "token": encoded_jwt,
        "session_token": session_token,
        "expires_at": license["expires_at"].strftime("%Y-%m-%d %H:%M:%S UTC"),
        "nonce": client_nonce,
        "server_timestamp": server_now
    }
    payload_str = json.dumps(response_data, separators=(',', ':'), sort_keys=True)
    signature = sign_data_rsa(payload_str)
    return jsonify({"payload_str": payload_str, "signature": signature}), 200

# ════════════════════════════════════════════════════════════════
# BACKGROUND TASKS
# ════════════════════════════════════════════════════════════════

def cleanup_expired_sessions():
    while True:
        time.sleep(300)  # ৫ মিনিটে একবার
        try:
            result = sessions_col.delete_many({"expires_at": {"$lt": datetime.utcnow()}})
            if result.deleted_count > 0:
                print(f"[*] Cleaned {result.deleted_count} expired sessions")
        except Exception as e:
            print(f"[!] Session cleanup error: {e}")

threading.Thread(target=cleanup_expired_sessions, daemon=True).start()

def cleanup_expired_sids():
    while True:
        time.sleep(300)  # ৫ মিনিটে একবার
        try:
            result = sid_approvals_col.delete_many({
                "status": "approved",
                "expires_at": {"$ne": None, "$lt": datetime.utcnow()}
            })
            if result.deleted_count > 0:
                print(f"[*] Cleaned {result.deleted_count} expired SIDs")
        except Exception as e:
            print(f"[!] SID cleanup error: {e}")

threading.Thread(target=cleanup_expired_sids, daemon=True).start()

def cleanup_pending_sids():
    while True:
        time.sleep(30)  # ৩০ সেকেন্ড পর পর চেক করবে
        try:
            cutoff = datetime.utcnow() - timedelta(minutes=5)
            result = sid_approvals_col.delete_many({
                "status": "pending",
                "created_at": {"$lt": cutoff}
            })
            if result.deleted_count > 0:
                print(f"[*] Cleaned {result.deleted_count} stale pending SID requests (5min timeout)")
        except Exception as e:
            print(f"[!] Pending SID cleanup error: {e}")

threading.Thread(target=cleanup_pending_sids, daemon=True).start()

def self_ping():
    while True:
        time.sleep(180)
        try:
            url = os.environ.get("RENDER_EXTERNAL_URL", "http://127.0.0.1:8002")
            urllib.request.urlopen(url)
        except Exception:
            pass

threading.Thread(target=self_ping, daemon=True).start()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8002))
    app.run(host='0.0.0.0', port=port, debug=False)
