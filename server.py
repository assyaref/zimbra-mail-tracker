"""
ZimGuard (formerly Zimbra Mail Tracker) — Standalone Python Server with Persistent DB & Background Log Sync
Zero external dependencies. Runs via standard library.
"""

import os
import io
import csv
import ssl
import sys
import json
import time
import base64
import hashlib
import re
import secrets
import socket
import threading
import traceback
import mimetypes
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import config
from parser import parse_log_content, stream_parse_log
import db
import store_meta
import mail_limits
import firewall
import zimbra_version

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_TLS_ENABLED = False
CONF_PATH = os.getenv("ZMT_CONFIG", "/etc/zimbra-mail-tracker/config.json")

# ── Runtime Config ────────────────────────────────────────────────────────────
_runtime_cfg = {
    "host": config.HOST,
    "port": int(os.getenv("ZMT_PORT", 9444 if os.path.exists(CONF_PATH) else config.PORT)),
    "log_dir": config.LOG_DIR,
    "cert": "",
    "key": "",
    "username": "",
    "password_hash": "",
    "auto_load_interval": 30,
}

if os.path.isfile(CONF_PATH):
    try:
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            _runtime_cfg.update(json.load(f))
    except Exception as e:
        print(f"[WARN] Failed to load {CONF_PATH}: {e}")

# Inisialisasi Database SQLite
db.init_db()

# ── ZMT Doctor report channel ────────────────────────────────────────────────
_DOCTOR_DIR = os.path.dirname(CONF_PATH)
_DOCTOR_TOKEN_PATH = os.getenv("ZMT_DOCTOR_TOKEN_FILE", os.path.join(_DOCTOR_DIR, "doctor.token"))
_DOCTOR_REPORT_PATH = os.getenv("ZMT_DOCTOR_REPORT_FILE", os.path.join(_DOCTOR_DIR, "doctor-report.json"))

def _load_or_create_doctor_token():
    try:
        os.makedirs(_DOCTOR_DIR, exist_ok=True)
        if os.path.isfile(_DOCTOR_TOKEN_PATH):
            with open(_DOCTOR_TOKEN_PATH, "r", encoding="utf-8") as token_file:
                token = token_file.read().strip()
            if token:
                return token
        token = secrets.token_urlsafe(48)
        fd = os.open(_DOCTOR_TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as token_file:
            token_file.write(token + "\n")
        return token
    except OSError as exc:
        print(f"[WARN] ZMT Doctor token unavailable: {exc}")
        return ""

_DOCTOR_TOKEN = _load_or_create_doctor_token()

def _read_doctor_report():
    try:
        with open(_DOCTOR_REPORT_PATH, "r", encoding="utf-8") as report_file:
            return json.load(report_file)
    except (OSError, ValueError):
        return None

def _save_doctor_report(report):
    os.makedirs(os.path.dirname(_DOCTOR_REPORT_PATH), exist_ok=True)
    temp_path = _DOCTOR_REPORT_PATH + ".tmp"
    with open(temp_path, "w", encoding="utf-8") as report_file:
        json.dump(report, report_file, ensure_ascii=False)
    os.chmod(temp_path, 0o600)
    os.replace(temp_path, _DOCTOR_REPORT_PATH)


# ── Sessions ──────────────────────────────────────────────────────────────────
SESSION_TTL = int(os.getenv("ZMT_SESSION_TTL", 12 * 3600))
_sessions = {}            # token -> expiry epoch
_sessions_lock = threading.Lock()

def _create_session():
    token = secrets.token_hex(32)
    now = time.time()
    with _sessions_lock:
        for t, exp in list(_sessions.items()):
            if exp < now:
                del _sessions[t]
        _sessions[token] = now + SESSION_TTL
    return token

def _valid_session(token):
    with _sessions_lock:
        exp = _sessions.get(token)
        if exp is None:
            return False
        if exp < time.time():
            del _sessions[token]
            return False
        return True

def _drop_session(token):
    with _sessions_lock:
        _sessions.pop(token, None)

# ── Password hashing (PBKDF2; hash SHA-256 lama tetap diterima & di-upgrade) ──
PBKDF2_ITER = 260000

def _hash_password(pwd):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), salt, PBKDF2_ITER)
    return f"pbkdf2_sha256${PBKDF2_ITER}${salt.hex()}${dk.hex()}"

def _verify_password(pwd, stored):
    if not stored:
        return False
    if stored.startswith("pbkdf2_sha256$"):
        try:
            _, iters, salt_hex, hash_hex = stored.split("$", 3)
            dk = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), bytes.fromhex(salt_hex), int(iters))
            return secrets.compare_digest(dk.hex(), hash_hex)
        except (ValueError, TypeError):
            return False
    return secrets.compare_digest(hashlib.sha256(pwd.encode("utf-8")).hexdigest(), stored)

def _upgrade_password_hash(pwd):
    """Ganti hash SHA-256 tanpa salt menjadi PBKDF2 setelah login sukses."""
    if _runtime_cfg.get("password_hash", "").startswith("pbkdf2_sha256$") or not os.path.isfile(CONF_PATH):
        return
    try:
        with open(CONF_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["password_hash"] = _hash_password(pwd)
        tmp = CONF_PATH + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, CONF_PATH)
        _runtime_cfg["password_hash"] = data["password_hash"]
        print("[INFO] password_hash upgraded to PBKDF2")
    except Exception as exc:
        print(f"[WARN] password hash upgrade failed: {exc}")

# ── Login rate limit ──────────────────────────────────────────────────────────
_LOGIN_WINDOW = 900
_LOGIN_MAX_FAIL = 10
_login_fail = {}
_login_lock = threading.Lock()

def _login_blocked(ip):
    now = time.time()
    with _login_lock:
        hits = [t for t in _login_fail.get(ip, []) if now - t < _LOGIN_WINDOW]
        _login_fail[ip] = hits
        return len(hits) >= _LOGIN_MAX_FAIL

def _login_failed(ip):
    with _login_lock:
        _login_fail.setdefault(ip, []).append(time.time())

MAX_BODY = 100 * 1024 * 1024

# ── Background Worker: Log Synchronizer ───────────────────────────────────────
_sync_status = {"running": False, "last_sync": "Never", "files_processed": 0, "total_records": 0,
                "last_error": "", "last_duration_s": 0, "last_enrichment": {}}

LOG_PREFIXES = ("zimbra.log", "maillog", "mail.log")

def _list_log_files(log_dir):
    files = []
    for fname in os.listdir(log_dir):
        if fname.startswith(LOG_PREFIXES):
            full_p = os.path.join(log_dir, fname)
            if os.path.isfile(full_p):
                files.append(full_p)
    # Urutkan dari file lama ke file baru agar file hasil rotasi diproses lebih dulu
    files.sort(key=lambda x: os.path.getmtime(x))
    return files

def sync_logs_once(log_dir):
    """Satu siklus sinkronisasi semua log. Return (files_processed, records_touched)."""
    conn = db.get_db()
    processed = 0
    touched = 0
    try:
        for fpath in _list_log_files(log_dir):
            try:
                st = os.stat(fpath)
                is_gz = fpath.endswith(".gz")
                if is_gz:
                    row = conn.execute("SELECT last_mtime FROM file_offsets WHERE filepath = ?", (fpath,)).fetchone()
                    if row and row["last_mtime"] == st.st_mtime:
                        continue
                    start = 0
                else:
                    start = db.get_offset(conn, fpath, st.st_ino, st.st_size)
                    if start == st.st_size:
                        db.set_offset(conn, fpath, start, st.st_mtime, st.st_ino)
                        conn.commit()
                        continue

                sink = {}
                new_pos = start
                for batch, pos in stream_parse_log(fpath, start_offset=start, meta_sink=sink):
                    if batch:
                        touched += db.insert_records(batch)
                    new_pos = pos
                db.upsert_queue_meta(sink)
                db.insert_security_events(sink.get("events"))
                db.set_offset(conn, fpath, 0 if is_gz else new_pos, st.st_mtime, st.st_ino)
                conn.commit()
                processed += 1
            except Exception as e:
                _sync_status["last_error"] = f"{os.path.basename(fpath)}: {e}"
                print(f"[ERR] sync {fpath}: {e}")
                traceback.print_exc()
    finally:
        conn.close()
    _sync_status["last_enrichment"] = {k: v for k, v in db.enrich_from_meta().items() if v}
    return processed, touched

_sync_wakeup = threading.Event()
_last_manual_sync = [0.0]

def _background_log_sync():
    """Background thread yang membaca dan mengimpor SEMUA log mail secara terus menerus."""
    time.sleep(2)  # Delay start
    while True:
        try:
            log_dir = _runtime_cfg.get("log_dir", "/var/log")
            if os.path.isdir(log_dir):
                _sync_status["running"] = True
                t0 = time.time()
                processed, touched = sync_logs_once(log_dir)
                _sync_status["files_processed"] = processed
                _sync_status["total_records"] = touched
                _sync_status["last_duration_s"] = round(time.time() - t0, 2)
                _sync_status["last_sync"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                if datetime.now().minute == 0:
                    db.prune_security_events(int(_runtime_cfg.get("security_event_retention_days", 90)))
        except Exception as e:
            _sync_status["last_error"] = str(e)
            print(f"[ERR] Background log sync: {e}")
            traceback.print_exc()
        finally:
            _sync_status["running"] = False

        interval = int(_runtime_cfg.get("auto_load_interval", 30))
        _sync_wakeup.wait(timeout=max(10, interval))
        _sync_wakeup.clear()

# ── Background Worker: Zimbra store metadata (To/Cc/lampiran) ────────────────
_store_status = {"last_scan": "Never", "files": 0, "messages": 0, "subjects_filled": 0, "last_error": ""}
STORE_SCAN_INTERVAL = int(_runtime_cfg.get("store_scan_interval", 600))

def _background_store_scan():
    """Baca header/MIME blob baru (read-only) secara berkala dengan prioritas rendah."""
    try:
        os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 19)
    except Exception:
        pass
    time.sleep(20)
    while True:
        try:
            store = _runtime_cfg.get("zimbra_store", store_meta.STORE)
            if os.path.isdir(store):
                since = float(db.kv_get("store_scan_since", time.time() - 2 * 86400))
                meta, st = store_meta.scan(since - 600, store=store)
                db.upsert_message_meta(meta)
                filled = db.fill_subjects_from_meta()
                db.kv_set("store_scan_since", st["newest_mtime"])
                _store_status.update(last_scan=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                     files=st["files"], messages=len(meta), subjects_filled=filled,
                                     last_error="" if not st["errors"] else f"{st['errors']} blob error(s)")
        except Exception as e:
            _store_status["last_error"] = str(e)
            print(f"[ERR] store scan: {e}")
            traceback.print_exc()
        time.sleep(max(60, STORE_SCAN_INTERVAL))

# ── Batas ukuran pesan/lampiran Zimbra (read-only, cache) ─────────────────────
_limits_cache = {"data": None, "ts": 0.0}
_limits_lock = threading.Lock()
LIMITS_TTL = 1800

def _refresh_limits(force=False):
    with _limits_lock:
        if not force and _limits_cache["data"] and time.time() - _limits_cache["ts"] < LIMITS_TTL:
            return _limits_cache["data"]
        if force and _limits_cache["data"] and time.time() - _limits_cache["ts"] < 60:
            return _limits_cache["data"]   # batasi refresh manual: maks 1x per menit
        try:
            data = mail_limits.read_limits()
        except Exception as e:
            data = {"errors": [str(e)], "fetched_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
        _limits_cache.update(data=data, ts=time.time())
        return data

_limits_apply_lock = threading.Lock()

def _limits_editable():
    """Edit diizinkan hanya bila dashboard memakai login (password) dan tidak dimatikan di config."""
    return bool(_runtime_cfg.get("username") and _runtime_cfg.get("password_hash")
                and _runtime_cfg.get("allow_limit_changes", True))

def _background_limits():
    time.sleep(5)
    while True:
        try:
            _refresh_limits(force=False)
        except Exception as e:
            print(f"[ERR] limits refresh: {e}")
        time.sleep(LIMITS_TTL)

# ── Versi Zimbra (cache 6 jam; cek manual maks 1x per menit) ──────────────────
_zv_cache = {"data": None, "ts": 0.0}
_zv_lock = threading.Lock()
ZV_TTL = 6 * 3600


def _zimbra_version(force=False):
    with _zv_lock:
        age = time.time() - _zv_cache["ts"]
        if _zv_cache["data"] and (age < 60 or (not force and age < ZV_TTL)):
            return _zv_cache["data"], False
        data = zimbra_version.check(online=bool(_runtime_cfg.get("version_check_online", True)))
        _zv_cache.update(data=data, ts=time.time())
        return data, True


def _background_zimbra_version():
    time.sleep(15)
    while True:
        try:
            _zimbra_version(force=False)
        except Exception as e:
            print(f"[ERR] zimbra version check: {e}")
        time.sleep(ZV_TTL)


# ── UFW / Fail2ban ──────────────────────────────────────────────────────────
_fw_lock = threading.Lock()


def _fw_revert_at():
    out = {}
    for s in firewall.SERVICES:
        try:
            v = float(db.kv_get(f"fw_reenable_{s}", 0) or 0)
        except (TypeError, ValueError):
            v = 0
        if v:
            out[s] = v
    return out


def _fw_required_ports():
    return sorted({22, int(_runtime_cfg.get("port", 9444))})


def _ban_whitelist():
    """Config `ban_whitelist` (IP/CIDR) plus this host's own addresses."""
    wl = list(_runtime_cfg.get("ban_whitelist") or [])
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            wl.append(info[4][0])
    except OSError:
        pass
    return wl


def _ban_state():
    jail_pref = _runtime_cfg.get("ban_jail", "")
    return {"options": firewall.ban_options(jail_pref), "banned": firewall.banned_ips()}


def _background_fw_watchdog():
    """Cadangan timer systemd: nyalakan lagi layanan yang lewat batas waktu nonaktifnya."""
    time.sleep(20)
    while True:
        try:
            for svc, at in _fw_revert_at().items():
                if time.time() < at + 30:
                    continue
                st = firewall.status()
                with _fw_lock:
                    if st[svc].get("active") is False:
                        ok, log_lines = firewall.enable(svc, _fw_required_ports())
                        db.add_firewall_audit("watchdog", "", svc, "enable", None, ok, log_lines)
                        print(f"[WARN] firewall watchdog re-enabled {svc}: ok={ok}")
                    db.kv_set(f"fw_reenable_{svc}", 0)
        except Exception as e:
            print(f"[ERR] firewall watchdog: {e}")
        time.sleep(30)


# Start Worker Thread (dapat dimatikan untuk tool offline/pengujian)
if os.getenv("ZMT_NO_SYNC", "") != "1":
    sync_thread = threading.Thread(target=_background_log_sync, daemon=True)
    sync_thread.start()
    if _runtime_cfg.get("store_scan", True):
        threading.Thread(target=_background_store_scan, daemon=True).start()
    threading.Thread(target=_background_limits, daemon=True).start()
    threading.Thread(target=_background_fw_watchdog, daemon=True).start()
    threading.Thread(target=_background_zimbra_version, daemon=True).start()


class TrackerHandler(BaseHTTPRequestHandler):
    server_version = "ZimGuard"
    sys_version = ""
    timeout = 60

    def log_message(self, format, *args):
        pass

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if _TLS_ENABLED:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        super().end_headers()

    def _session_cookie(self, token):
        secure = "; Secure" if _TLS_ENABLED else ""
        return f"zmt_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}{secure}"

    def _cookie_token(self):
        for part in self.headers.get("Cookie", "").split(";"):
            part = part.strip()
            if part.startswith("zmt_session="):
                return part.split("=", 1)[1]
        return ""

    def _check_auth(self) -> bool:
        expected_user = _runtime_cfg.get("username", "")
        expected_hash = _runtime_cfg.get("password_hash", "")
        if not expected_user or not expected_hash:
            return True

        token = self._cookie_token()
        if token and _valid_session(token):
            return True

        auth_hdr = self.headers.get("Authorization", "")
        if auth_hdr.startswith("Basic "):
            ip = self.client_address[0]
            if _login_blocked(ip):
                return False
            try:
                decoded = base64.b64decode(auth_hdr[6:]).decode("utf-8")
                user, pwd = decoded.split(":", 1)
                if secrets.compare_digest(user, expected_user) and _verify_password(pwd, expected_hash):
                    return True
                _login_failed(ip)
            except Exception:
                _login_failed(ip)
        return False

    def _send_json(self, obj, status=200, extra_headers=None):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, data: bytes, content_type: str, status=200, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        def qget(key, default=""):
            vals = qs.get(key)
            return vals[0] if vals else default

        # Static assets
        if path.startswith("/static/"):
            rel = path.lstrip("/").replace("/", os.sep)
            full_path = os.path.abspath(os.path.join(BASE_DIR, rel))
            static_root = os.path.abspath(os.path.join(BASE_DIR, "static"))
            if not full_path.startswith(static_root) or not os.path.isfile(full_path):
                self._send_json({"error": "Not found"}, 404)
                return
            ctype, _ = mimetypes.guess_type(full_path)
            with open(full_path, "rb") as f:
                self._send_bytes(f.read(), ctype or "application/octet-stream")
            return

        # Login page
        if path == "/login" or path == "/login.html":
            tpl_path = os.path.join(BASE_DIR, "templates", "login.html")
            with open(tpl_path, "r", encoding="utf-8") as f:
                html = f.read()
            self._send_bytes(html.encode("utf-8"), "text/html; charset=utf-8")
            return

        # Logout
        if path == "/logout":
            _drop_session(self._cookie_token())
            self.send_response(302)
            self.send_header("Set-Cookie", "zmt_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
            self.send_header("Location", "/login")
            self.end_headers()
            return

        # Auth check
        if not self._check_auth():
            if path.startswith("/api/"):
                self._send_json({"error": "Unauthorized"}, 401)
            else:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
            return

        # Index page
        if path == "/" or path == "/index.html":
            tpl_path = os.path.join(BASE_DIR, "templates", "index.html")
            with open(tpl_path, "r", encoding="utf-8") as f:
                html = f.read()
            replacements = {
                "{{ config.APP_NAME }}": config.APP_NAME,
                "{{ config.APP_SUBTITLE }}": config.APP_SUBTITLE,
                "{{ config.CLASSIFICATION }}": config.CLASSIFICATION,
                "{{ config.APP_VERSION }}": config.APP_VERSION,
                "{{ config.AGENCY_CODE }}": config.AGENCY_CODE,
            }
            for k, v in replacements.items():
                html = html.replace(k, v)
            self._send_bytes(html.encode("utf-8"), "text/html; charset=utf-8")
            return

        # Session
        if path == "/api/session":
            version_file = os.path.join(BASE_DIR, "VERSION")
            ver = open(version_file).read().strip() if os.path.isfile(version_file) else config.APP_VERSION
            self._send_json({"status": "online", "version": ver, "sync": _sync_status, "store_scan": _store_status})
            return

        # Latest VPS diagnostic report (dashboard session required).
        if path == "/api/doctor/latest":
            self._send_json({"report": _read_doctor_report()})
            return

        # Vitals
        if path == "/api/vitals":
            vitals = {"cpu": 15.0, "ram_used": "6.2G", "ram_total": "16.0G", "ram_pct": 38,
                      "disk_free": "116G", "disk_pct": 45, "swap_used": "0.1G", "swap_total": "8.0G", "swap_pct": 2}
            try:
                if os.path.exists("/proc/loadavg"):
                    with open("/proc/loadavg") as f:
                        vitals["cpu"] = round(float(f.read().split()[0]) * 10, 1)
                if os.path.exists("/proc/meminfo"):
                    mem = {}
                    with open("/proc/meminfo") as f:
                        for l in f:
                            p = l.split(":")
                            if len(p) == 2:
                                mem[p[0].strip()] = int(p[1].split()[0])
                    total = mem.get("MemTotal", 1)
                    free = mem.get("MemAvailable", mem.get("MemFree", 0))
                    used = total - free
                    vitals["ram_used"] = f"{used/1048576:.1f}G"
                    vitals["ram_total"] = f"{total/1048576:.1f}G"
                    vitals["ram_pct"] = int((used / total) * 100)
                    sw_total = mem.get("SwapTotal", 1)
                    sw_free = mem.get("SwapFree", 0)
                    sw_used = max(0, sw_total - sw_free)
                    vitals["swap_used"] = f"{sw_used/1048576:.1f}G"
                    vitals["swap_total"] = f"{sw_total/1048576:.1f}G"
                    vitals["swap_pct"] = int((sw_used / max(1, sw_total)) * 100)
                st = os.statvfs("/")
                free_gb = (st.f_bavail * st.f_frsize) / (1024**3)
                total_gb = (st.f_blocks * st.f_frsize) / (1024**3)
                vitals["disk_free"] = f"{free_gb:.1f}G free"
                vitals["disk_pct"] = int(((total_gb - free_gb) / max(1, total_gb)) * 100)
            except Exception:
                pass
            self._send_json(vitals)
            return

        # Statistik
        if path == "/api/stats":
            try:
                days = int(qget("days", "30"))
            except ValueError:
                days = 30
            self._send_json(db.stats_overview(days))
            return

        # Alerts (dihitung dari data; tidak mengirim notifikasi)
        if path == "/api/alerts":
            lim = (_limits_cache.get("data") or {}).get("effective_message_limit")
            data = db.compute_alerts(_runtime_cfg.get("alert_thresholds"), _sync_status, lim)
            data["sync"] = _sync_status
            data["store_scan"] = _store_status
            self._send_json(data)
            return

        # Batas ukuran pesan & lampiran (read-only)
        if path == "/api/zimbra-version":
            if qget("cached") == "1":
                self._send_json({"version": _zv_cache["data"], "fresh": False})
                return
            data, fresh = _zimbra_version(force=qget("refresh") == "1")
            self._send_json({"version": data, "fresh": fresh})
            return

        if path == "/api/firewall":
            st = firewall.status(_fw_revert_at())
            self._send_json({"status": st, "editable": _limits_editable(),
                             "audit": db.list_firewall_audit(8), "bans": _ban_state()})
            return

        if path == "/api/limits":
            data = _refresh_limits(force=qget("refresh") == "1") or {}
            try:
                usage = db.limits_usage(data.get("effective_message_limit"))
            except Exception as e:
                usage = {"error": str(e)}
            self._send_json({"limits": data, "usage": usage,
                             "editable": _limits_editable(), "audit": db.list_limits_audit(8)})
            return

        # Message detail: header To/Cc, lampiran, semua penerima envelope
        if path == "/api/message":
            mid = qget("message_id").strip()[:998]
            qid = qget("queue_id").strip()[:64]
            if not mid and not qid:
                self._send_json({"error": "message_id or queue_id required"}, 400)
                return
            self._send_json(db.get_message_detail(mid, qid))
            return

        # Logs query from SQLite
        if path == "/api/logs":
            q = qget("q").strip()
            status_f = qget("status").lower()
            main_class_f = qget("main_class").lower()
            domain_f = qget("auth_domain").lower()
            date_from = qget("date_from")
            date_to = qget("date_to")
            sort_by = qget("sort", "timestamp")
            sort_dir = qget("dir", "desc")

            try:
                page = max(1, int(qget("page", "1")))
                per_page = min(500, max(1, int(qget("per_page", "50"))))
            except ValueError:
                page, per_page = 1, 50

            rows, total, stats = db.query_emails(
                q=q, status=status_f, main_class=main_class_f, auth_domain=domain_f,
                date_from=date_from, date_to=date_to, sort_col=sort_by, sort_dir=sort_dir,
                page=page, per_page=per_page,
                include_internal=qget("include_internal") in ("1", "true", "yes"),
            )

            total_pages = max(1, (total + per_page - 1) // per_page)
            self._send_json({
                "rows": rows,
                "total": total,
                "page": page,
                "per_page": per_page,
                "total_pages": total_pages,
                "stats": stats,
                "chart": db.traffic_by_day(7),
                "is_demo": total == 0,
            })
            return

        # Export CSV
        if path == "/api/export/csv":
            rows, _, _ = db.query_emails(
                q=qget("q").strip(), status=qget("status").lower(), main_class=qget("main_class").lower(),
                auth_domain=qget("auth_domain").lower(), date_from=qget("date_from"), date_to=qget("date_to"),
                sort_col=qget("sort", "timestamp"), sort_dir=qget("dir", "desc"),
                page=1, per_page=100000,
                include_internal=qget("include_internal") in ("1", "true", "yes"),
            )
            output = io.StringIO()
            cols = ["message_id", "timestamp", "auth_domain", "auth_username",
                    "identity", "sender", "recipient", "main_class", "subject",
                    "status", "relay", "reason", "size", "queue_id"]
            writer = csv.DictWriter(output, fieldnames=cols, extrasaction="ignore")
            writer.writeheader()
            for r in rows:
                writer.writerow(r)
            fname = f"zimbra_mail_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            self._send_bytes(
                output.getvalue().encode("utf-8"),
                "text/csv; charset=utf-8",
                extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'}
            )
            return

        self._send_json({"error": "Not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self._send_json({"error": "Request too large"}, 413)
            self.close_connection = True
            return
        if length > 65536 and path != "/api/upload":
            self._send_json({"error": "Request too large"}, 413)
            self.close_connection = True
            return
        body = self.rfile.read(length) if length > 0 else b""

        # Login
        if path == "/api/login":
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
            except Exception:
                data = {}
            user = data.get("username", "")
            pwd = data.get("password", "")
            expected_user = _runtime_cfg.get("username", "")
            expected_hash = _runtime_cfg.get("password_hash", "")

            if not expected_user or not expected_hash:
                token = _create_session()
                self._send_json({"success": True}, 200, extra_headers={"Set-Cookie": self._session_cookie(token)})
                return

            ip = self.client_address[0]
            if _login_blocked(ip):
                self._send_json({"success": False, "error": "TOO MANY FAILED ATTEMPTS, TRY LATER"}, 429)
                return
            if (isinstance(user, str) and isinstance(pwd, str)
                    and secrets.compare_digest(user, expected_user) and _verify_password(pwd, expected_hash)):
                _upgrade_password_hash(pwd)
                token = _create_session()
                self._send_json({"success": True}, 200, extra_headers={"Set-Cookie": self._session_cookie(token)})
            else:
                _login_failed(ip)
                print(f"[WARN] failed dashboard login from {ip}")
                self._send_json({"success": False, "error": "ACCESS DENIED: INVALID CREDENTIALS"}, 401)
            return

        # VPS diagnostic agent: authenticated with a dedicated root-only token.
        if path == "/api/doctor/report":
            supplied = self.headers.get("X-ZMT-Doctor-Token", "")
            if not _DOCTOR_TOKEN or not secrets.compare_digest(supplied, _DOCTOR_TOKEN):
                self._send_json({"error": "Invalid doctor token"}, 401)
                return
            if len(body) > 65536:
                self._send_json({"error": "Report too large"}, 413)
                return
            try:
                report = json.loads(body.decode("utf-8"))
                if not isinstance(report, dict) or not isinstance(report.get("checks"), list):
                    raise ValueError("Invalid report structure")
                report["checks"] = report["checks"][:40]
                report["hostname"] = str(report.get("hostname", ""))[:255]
                report["checked_at"] = str(report.get("checked_at", ""))[:64]
                report["overall"] = str(report.get("overall", "UNKNOWN"))[:16]
                for item in report["checks"]:
                    if isinstance(item, dict):
                        item["name"] = str(item.get("name", ""))[:100]
                        item["status"] = str(item.get("status", "UNKNOWN"))[:16]
                        item["detail"] = str(item.get("detail", ""))[:500]
                _save_doctor_report(report)
                self._send_json({"success": True, "checked_at": report["checked_at"]})
            except (ValueError, OSError) as exc:
                self._send_json({"error": f"Invalid report: {exc}"}, 400)
            return

        if not self._check_auth():
            self._send_json({"error": "Unauthorized"}, 401)
            return

        # Sinkronisasi log sekarang (membangunkan thread sync; dibatasi 1x/30 detik)
        if path == "/api/sync":
            if self.headers.get("X-ZMT-Request", "") != "sync":
                self._send_json({"error": "Permintaan ditolak (CSRF check)"}, 403)
                return
            now = time.time()
            if now - _last_manual_sync[0] < 30:
                self._send_json({"ok": False, "error": "Tunggu sebentar sebelum sync berikutnya", "sync": _sync_status}, 429)
                return
            _last_manual_sync[0] = now
            _sync_wakeup.set()
            self._send_json({"ok": True, "sync": _sync_status})
            return

        # Enable / disable sementara UFW dan Fail2ban (password wajib, audit)
        if path == "/api/firewall":
            ip = self.client_address[0]
            if not _limits_editable():
                self._send_json({"error": "Kontrol firewall dinonaktifkan (login dashboard tidak aktif)"}, 403)
                return
            origin = self.headers.get("Origin", "")
            host = self.headers.get("Host", "")
            if self.headers.get("X-ZMT-Request", "") != "firewall" or (origin and urlparse(origin).netloc != host):
                self._send_json({"error": "Permintaan ditolak (CSRF check)"}, 403)
                return
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                self._send_json({"error": "JSON tidak valid"}, 400)
                return
            svc, action = data.get("service"), data.get("action")
            if svc not in firewall.SERVICES or action not in ("enable", "disable"):
                self._send_json({"error": "service/action tidak valid"}, 400)
                return
            minutes = data.get("minutes")
            if action == "disable":
                if isinstance(minutes, bool) or minutes not in firewall.DURATIONS_MIN:
                    self._send_json({"error": "Pilih durasi 5, 15 atau 60 menit"}, 400)
                    return
                if data.get("confirm") != svc:
                    self._send_json({"error": f"Ketik '{svc}' untuk konfirmasi"}, 400)
                    return
            else:
                minutes = None
            if _login_blocked(ip):
                self._send_json({"error": "Terlalu banyak percobaan password, coba lagi nanti"}, 429)
                return
            pwd = data.get("password", "")
            if not isinstance(pwd, str) or not _verify_password(pwd, _runtime_cfg.get("password_hash", "")):
                _login_failed(ip)
                print(f"[WARN] firewall {action} {svc}: wrong password from {ip}")
                self._send_json({"error": "Password salah"}, 401)
                return
            if not _fw_lock.acquire(blocking=False):
                self._send_json({"error": "Perubahan lain sedang diproses"}, 409)
                return
            try:
                user = _runtime_cfg.get("username", "")
                try:
                    if action == "enable":
                        ok, log_lines = firewall.enable(svc, _fw_required_ports())
                        if ok:
                            db.kv_set(f"fw_reenable_{svc}", 0)
                    else:
                        ok, log_lines = firewall.disable(svc, minutes)
                        if ok:
                            db.kv_set(f"fw_reenable_{svc}", time.time() + minutes * 60)
                except firewall.FirewallError as e:
                    ok, log_lines = False, [str(e)]
                print(f"[INFO] firewall {action} {svc} ({minutes or '-'} min) by {user}@{ip}: ok={ok}")
                db.add_firewall_audit(user, ip, svc, action, minutes, ok, log_lines)
                self._send_json({"ok": ok, "log": log_lines, "status": firewall.status(_fw_revert_at()),
                                 "audit": db.list_firewall_audit(8)}, 200 if ok else 500)
            finally:
                _fw_lock.release()
            return

        # Blokir massal (password + konfirmasi jumlah, validasi & audit per IP)
        if path == "/api/ban-bulk":
            ip = self.client_address[0]
            if not _limits_editable():
                self._send_json({"error": "Blokir IP dinonaktifkan (login dashboard tidak aktif)"}, 403)
                return
            origin = self.headers.get("Origin", "")
            host = self.headers.get("Host", "")
            if self.headers.get("X-ZMT-Request", "") != "ban-bulk" or (origin and urlparse(origin).netloc != host):
                self._send_json({"error": "Permintaan ditolak (CSRF check)"}, 403)
                return
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(data, dict) or not isinstance(data.get("ips"), list):
                    raise ValueError
            except ValueError:
                self._send_json({"error": "JSON tidak valid"}, 400)
                return
            method = data.get("method")
            if method not in firewall.BAN_METHODS:
                self._send_json({"error": "metode harus fail2ban atau ufw"}, 400)
                return
            minutes = data.get("minutes")
            if method == "ufw" and (isinstance(minutes, bool) or minutes not in firewall.BAN_DURATIONS_MIN):
                self._send_json({"error": "Pilih durasi 1 jam, 24 jam, atau 7 hari"}, 400)
                return
            raw = []
            for x in data["ips"]:
                x = str(x).strip()
                if x and x not in raw:
                    raw.append(x)
            if not raw:
                self._send_json({"error": "Tidak ada IP yang dipilih"}, 400)
                return
            if len(raw) > firewall.BULK_BAN_MAX:
                self._send_json({"error": f"Maksimal {firewall.BULK_BAN_MAX} IP per aksi"}, 400)
                return
            if str(data.get("confirm", "")).strip() != str(len(raw)):
                self._send_json({"error": f"Ketik {len(raw)} untuk konfirmasi"}, 400)
                return
            if _login_blocked(ip):
                self._send_json({"error": "Terlalu banyak percobaan password, coba lagi nanti"}, 429)
                return
            pwd = data.get("password", "")
            if not isinstance(pwd, str) or not _verify_password(pwd, _runtime_cfg.get("password_hash", "")):
                _login_failed(ip)
                print(f"[WARN] bulk ban: wrong password from {ip}")
                self._send_json({"error": "Password salah"}, 401)
                return
            if not _fw_lock.acquire(blocking=False):
                self._send_json({"error": "Perubahan lain sedang diproses"}, 409)
                return
            try:
                user = _runtime_cfg.get("username", "")
                jail_pref = _runtime_cfg.get("ban_jail", "")
                whitelist = _ban_whitelist()
                current = firewall.banned_ips()
                f2b_jail = firewall.ban_options(jail_pref)["fail2ban"]["jail"] if method == "fail2ban" else None
                results, todo = {}, []
                for x in raw:
                    try:
                        target = firewall.validate_ban_target(x, ip, whitelist)
                    except firewall.FirewallError as e:
                        results[x] = {"ip": x, "ok": False, "refused": True, "msg": str(e)}
                        continue
                    src = "ufw" if method == "ufw" else f"fail2ban:{f2b_jail}"
                    if src in current.get(target, []):
                        results[x] = {"ip": target, "ok": True, "skipped": True, "msg": "sudah diblokir"}
                    elif target in todo:
                        results[x] = {"ip": target, "ok": True, "skipped": True, "msg": "duplikat"}
                    else:
                        todo.append(target)
                        results[x] = None
                jail = None
                try:
                    done, jail = firewall.ban_many(todo, method, minutes if method == "ufw" else None, jail_pref)
                except firewall.FirewallError as e:
                    done = [{"ip": t, "ok": False, "msg": str(e)} for t in todo]
                by_ip = {r["ip"]: r for r in done}
                for x in raw:
                    if results[x] is None:
                        t = firewall.validate_ban_target(x, ip, whitelist)
                        results[x] = by_ip.get(t, {"ip": t, "ok": False, "msg": "tidak diproses"})
                out = [results[x] for x in raw]
                svc = "fail2ban" if method == "fail2ban" else "ufw"
                for r in out:
                    if r.get("skipped") or r.get("refused"):
                        continue
                    db.add_firewall_audit(user, ip, svc, f"ban {r['ip']} (massal)", minutes if method == "ufw" else None,
                                          r["ok"], [r["msg"]])
                n_ok = sum(1 for r in out if r["ok"] and not r.get("skipped"))
                n_fail = sum(1 for r in out if not r["ok"] and not r.get("refused"))
                n_ref = sum(1 for r in out if r.get("refused"))
                print(f"[INFO] bulk ban via {method}{'/' + jail if jail else ''} by {user}@{ip}: "
                      f"{n_ok} ok, {n_fail} failed, {n_ref} refused")
                self._send_json({"ok": n_fail == 0 and n_ref == 0, "results": out, "banned": n_ok, "failed": n_fail,
                                 "refused": n_ref, "jail": jail, "bans": _ban_state(), "audit": db.list_firewall_audit(8)},
                                200 if n_fail == 0 and n_ref == 0 else 207)
            finally:
                _fw_lock.release()
            return

        # Buka blokir massal (password + konfirmasi jumlah, audit per IP)
        if path == "/api/unban-bulk":
            ip = self.client_address[0]
            if not _limits_editable():
                self._send_json({"error": "Buka blokir dinonaktifkan (login dashboard tidak aktif)"}, 403)
                return
            origin = self.headers.get("Origin", "")
            host = self.headers.get("Host", "")
            if self.headers.get("X-ZMT-Request", "") != "unban-bulk" or (origin and urlparse(origin).netloc != host):
                self._send_json({"error": "Permintaan ditolak (CSRF check)"}, 403)
                return
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(data, dict) or not isinstance(data.get("items"), list):
                    raise ValueError
            except ValueError:
                self._send_json({"error": "JSON tidak valid"}, 400)
                return
            items, seen = [], set()
            try:
                for it in data["items"]:
                    if not isinstance(it, dict):
                        raise firewall.FirewallError("item tidak valid")
                    method = it.get("method")
                    if method not in firewall.BAN_METHODS:
                        raise firewall.FirewallError("metode harus fail2ban atau ufw")
                    target = str(firewall.ipaddress.ip_address(str(it.get("ip", "")).strip()))
                    jail = str(it.get("jail") or "") if method == "fail2ban" else ""
                    if method == "fail2ban" and not re.fullmatch(r"[\w.-]+", jail):
                        raise firewall.FirewallError(f"jail tidak valid untuk {target}")
                    if (target, method, jail) not in seen:
                        seen.add((target, method, jail))
                        items.append((target, method, jail))
            except ValueError as e:
                self._send_json({"error": str(e) if isinstance(e, firewall.FirewallError) else "alamat IP tidak valid"}, 400)
                return
            if not items:
                self._send_json({"error": "Tidak ada IP yang dipilih"}, 400)
                return
            if len(items) > firewall.BULK_UNBAN_MAX:
                self._send_json({"error": f"Maksimal {firewall.BULK_UNBAN_MAX} IP per aksi"}, 400)
                return
            if str(data.get("confirm", "")).strip() != str(len(items)):
                self._send_json({"error": f"Ketik {len(items)} untuk konfirmasi"}, 400)
                return
            if _login_blocked(ip):
                self._send_json({"error": "Terlalu banyak percobaan password, coba lagi nanti"}, 429)
                return
            pwd = data.get("password", "")
            if not isinstance(pwd, str) or not _verify_password(pwd, _runtime_cfg.get("password_hash", "")):
                _login_failed(ip)
                print(f"[WARN] bulk unban: wrong password from {ip}")
                self._send_json({"error": "Password salah"}, 401)
                return
            if not _fw_lock.acquire(blocking=False):
                self._send_json({"error": "Perubahan lain sedang diproses"}, 409)
                return
            try:
                user = _runtime_cfg.get("username", "")
                current = firewall.banned_ips()
                todo, results = [], []
                for target, method, jail in items:
                    src = "ufw" if method == "ufw" else f"fail2ban:{jail}"
                    if src in current.get(target, []):
                        todo.append((target, method, jail))
                    else:
                        results.append({"ip": target, "method": method, "jail": jail, "ok": True,
                                         "skipped": True, "msg": "sudah tidak diblokir"})
                try:
                    results += firewall.unban_many(todo)
                except firewall.FirewallError as e:
                    results += [{"ip": t, "method": m, "jail": j, "ok": False, "msg": str(e)} for t, m, j in todo]
                for r in results:
                    if r.get("skipped"):
                        continue
                    db.add_firewall_audit(user, ip, r["method"], f"unban {r['ip']} (massal)", None, r["ok"], [r["msg"]])
                n_ok = sum(1 for r in results if r["ok"] and not r.get("skipped"))
                n_fail = sum(1 for r in results if not r["ok"])
                print(f"[INFO] bulk unban by {user}@{ip}: {n_ok} ok, {n_fail} failed, "
                      f"{len(results) - n_ok - n_fail} skipped")
                self._send_json({"ok": n_fail == 0, "results": results, "unbanned": n_ok, "failed": n_fail,
                                 "bans": _ban_state(), "audit": db.list_firewall_audit(8)}, 200 if n_fail == 0 else 207)
            finally:
                _fw_lock.release()
            return

        # Ban / unban satu IP (sesi login wajib, tanpa password ulang, audit)
        if path == "/api/ban":
            ip = self.client_address[0]
            if not _limits_editable():
                self._send_json({"error": "Blokir IP dinonaktifkan (login dashboard tidak aktif)"}, 403)
                return
            origin = self.headers.get("Origin", "")
            host = self.headers.get("Host", "")
            if self.headers.get("X-ZMT-Request", "") != "ban" or (origin and urlparse(origin).netloc != host):
                self._send_json({"error": "Permintaan ditolak (CSRF check)"}, 403)
                return
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                self._send_json({"error": "JSON tidak valid"}, 400)
                return
            action, method = data.get("action"), data.get("method")
            if action not in ("ban", "unban") or method not in firewall.BAN_METHODS:
                self._send_json({"error": "action/method tidak valid"}, 400)
                return
            minutes = data.get("minutes")
            if isinstance(minutes, bool) or not isinstance(minutes, (int, type(None))):
                minutes = None
            try:
                if action == "ban":
                    target = firewall.validate_ban_target(data.get("ip", ""), ip, _ban_whitelist())
                else:
                    target = str(firewall.ipaddress.ip_address(str(data.get("ip", "")).strip()))
            except (firewall.FirewallError, ValueError) as e:
                self._send_json({"error": str(e) if isinstance(e, firewall.FirewallError) else "alamat IP tidak valid"}, 400)
                return
            if not _fw_lock.acquire(blocking=False):
                self._send_json({"error": "Perubahan lain sedang diproses"}, 409)
                return
            try:
                user = _runtime_cfg.get("username", "")
                jail = None
                try:
                    if action == "ban":
                        ok, log_lines, jail = firewall.ban(target, method, minutes if method == "ufw" else None,
                                                           _runtime_cfg.get("ban_jail", ""))
                    else:
                        jail = data.get("jail", "") if method == "fail2ban" else None
                        ok, log_lines = firewall.unban(target, method, jail or "")
                except firewall.FirewallError as e:
                    ok, log_lines = False, [str(e)]
                svc = "fail2ban" if method == "fail2ban" else "ufw"
                print(f"[INFO] {action} {target} via {method}{'/' + jail if jail else ''} by {user}@{ip}: ok={ok}")
                db.add_firewall_audit(user, ip, svc, f"{action} {target}", minutes if method == "ufw" and action == "ban" else None,
                                      ok, log_lines)
                self._send_json({"ok": ok, "ip": target, "log": log_lines, "bans": _ban_state(),
                                 "audit": db.list_firewall_audit(8)}, 200 if ok else 500)
            finally:
                _fw_lock.release()
            return

        # Ubah batas ukuran pesan & lampiran (password wajib, audit)
        if path == "/api/limits":
            ip = self.client_address[0]
            if not _limits_editable():
                self._send_json({"error": "Perubahan batas dinonaktifkan (login dashboard tidak aktif atau allow_limit_changes=false)"}, 403)
                return
            # CSRF: wajib header kustom (tidak bisa dikirim lintas-situs tanpa CORS) dan Origin harus sama
            origin = self.headers.get("Origin", "")
            host = self.headers.get("Host", "")
            if self.headers.get("X-ZMT-Request", "") != "limits" or (origin and urlparse(origin).netloc != host):
                self._send_json({"error": "Permintaan ditolak (CSRF check)"}, 403)
                return
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                self._send_json({"error": "JSON tidak valid"}, 400)
                return
            if _login_blocked(ip):
                self._send_json({"error": "Terlalu banyak percobaan password, coba lagi nanti"}, 429)
                return
            pwd = data.get("password", "")
            if not isinstance(pwd, str) or not _verify_password(pwd, _runtime_cfg.get("password_hash", "")):
                _login_failed(ip)
                print(f"[WARN] limits change: wrong password from {ip}")
                self._send_json({"error": "Password salah"}, 401)
                return
            dry_run = bool(data.get("dry_run"))
            if not _limits_apply_lock.acquire(blocking=False):
                self._send_json({"error": "Perubahan lain sedang diproses"}, 409)
                return
            try:
                current = _refresh_limits(force=False) or {}
                if current.get("errors") and current.get("zimbra_mta_max_message_size") is None:
                    self._send_json({"error": "Nilai saat ini tidak terbaca dari Zimbra: " + "; ".join(current["errors"])}, 503)
                    return
                req = {k: data.get(k) for k in mail_limits.BOUNDS}
                try:
                    target, warnings = mail_limits.validate(req, current)
                except mail_limits.LimitError as e:
                    self._send_json({"error": str(e)}, 400)
                    return
                cmds, changes = mail_limits.build_commands(target, current)
                if dry_run or not cmds:
                    self._send_json({"dry_run": dry_run, "changes": changes, "warnings": warnings,
                                     "message": "Tidak ada perubahan" if not cmds else "Pratinjau"})
                    return
                user = _runtime_cfg.get("username", "")
                print(f"[INFO] limits change by {user}@{ip}: {changes}")
                ok, log_lines = mail_limits.apply_commands(cmds)
                db.add_limits_audit(user, ip, ok, changes, warnings, log_lines)
                _limits_cache["ts"] = 0
                fresh = _refresh_limits(force=False)
                self._send_json({"ok": ok, "changes": changes, "warnings": warnings, "log": log_lines,
                                 "limits": fresh}, 200 if ok else 500)
            finally:
                _limits_apply_lock.release()
            return

        # Upload manual log
        if path == "/api/upload":
            content_type = self.headers.get("Content-Type", "")
            if "boundary=" in content_type:
                boundary = content_type.split("boundary=")[1].strip().encode()
                parts = body.split(b"--" + boundary)
                for part in parts:
                    if b"filename=" in part:
                        header_end = part.find(b"\r\n\r\n")
                        payload = part[header_end + 4:].rstrip(b"\r\n")
                        text = payload.decode("utf-8", errors="ignore")
                        records = parse_log_content(text)
                        count = db.insert_records(records)
                        fn = ""
                        hdr = part[:header_end].decode("utf-8", "ignore")
                        if 'filename="' in hdr:
                            fn = hdr.split('filename="', 1)[1].split('"', 1)[0][:200]
                        self._send_json({"success": True, "count": count, "parsed": len(records), "filename": fn})
                        return
            self._send_json({"error": "Upload failed"}, 400)
            return

        self._send_json({"error": "Not found"}, 404)


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        # Handshake TLS gagal / klien putus: bukan error aplikasi.
        if isinstance(exc, (ssl.SSLError, ConnectionError, TimeoutError, OSError)):
            return
        super().handle_error(request, client_address)


def run_server():
    global _TLS_ENABLED
    host = _runtime_cfg.get("host", "0.0.0.0")
    port = int(_runtime_cfg.get("port", 9444))
    httpd = QuietThreadingHTTPServer((host, port), TrackerHandler)

    cert = _runtime_cfg.get("cert", "")
    key = _runtime_cfg.get("key", "")
    proto = "http"
    if cert and key and os.path.isfile(cert) and os.path.isfile(key):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cert, keyfile=key)
        # Handshake dilakukan di thread handler (bukan di loop accept) agar klien
        # lambat tidak memblokir server.
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
        proto = "https"
        _TLS_ENABLED = True

    print(f"[*] {config.APP_NAME} running at {proto}://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.server_close()

if __name__ == "__main__":
    run_server()
