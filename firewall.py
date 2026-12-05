"""
UFW and Fail2ban status / enable / temporary disable for the dashboard.

Safety model
  * Disable is always temporary: a transient systemd timer (independent of this
    process) turns the service back on after 5, 15 or 60 minutes. The tracker's
    own watchdog thread is a second safety net (see revert_due()).
  * UFW is only enabled when its saved rules still allow SSH and the dashboard
    port, so enabling can never lock the admin out.
  * Write actions run through `systemd-run --wait` because the tracker service
    itself has ProtectSystem=full (/etc read-only) and ufw writes /etc/ufw.
"""

import ipaddress
import re
import subprocess
import time

UFW = "/usr/sbin/ufw"
F2B = "/usr/bin/fail2ban-client"
SYSTEMCTL = "/bin/systemctl"
SYSTEMD_RUN = "/usr/bin/systemd-run"

SERVICES = ("ufw", "fail2ban")
DURATIONS_MIN = (5, 15, 60)
TIMER_UNIT = {"ufw": "zmt-reenable-ufw", "fail2ban": "zmt-reenable-fail2ban"}
ENABLE_CMD = {"ufw": [UFW, "--force", "enable"], "fail2ban": [SYSTEMCTL, "start", "fail2ban"]}
DISABLE_CMD = {"ufw": [UFW, "disable"], "fail2ban": [SYSTEMCTL, "stop", "fail2ban"]}


class FirewallError(ValueError):
    pass


def _run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def _run_outside_sandbox(cmd, timeout=60):
    return _run([SYSTEMD_RUN, "--wait", "--pipe", "--collect", "--quiet"] + cmd, timeout=timeout)


# ── Status ────────────────────────────────────────────────────────────────────

def _ufw_status():
    rc, out, err = _run([UFW, "status"])
    if rc != 0:
        return {"available": False, "active": None, "error": (err or out).strip()[:200]}
    active = bool(re.search(r"^Status:\s*active", out, re.M))
    rules = [l for l in out.splitlines() if re.search(r"\bALLOW|DENY|REJECT|LIMIT\b", l) and "(v6)" not in l]
    return {"available": True, "active": active, "rules": len(rules)}


def _f2b_status():
    rc, out, _ = _run([SYSTEMCTL, "is-active", "fail2ban"])
    state = out.strip() or "unknown"
    res = {"available": state != "unknown", "active": state == "active", "state": state, "jails": []}
    if state != "active":
        return res
    rc, out, err = _run([F2B, "status"])
    m = re.search(r"Jail list:\s*(.*)", out)
    for name in [j.strip() for j in (m.group(1).split(",") if m else []) if j.strip()]:
        if not re.fullmatch(r"[\w.-]+", name):
            continue
        _, jo, _ = _run([F2B, "status", name])
        cur = re.search(r"Currently banned:\s*(\d+)", jo)
        tot = re.search(r"Total banned:\s*(\d+)", jo)
        res["jails"].append({"name": name, "banned": int(cur.group(1)) if cur else 0,
                             "total": int(tot.group(1)) if tot else 0})
    return res


def _timer_active(service):
    rc, out, _ = _run([SYSTEMCTL, "is-active", TIMER_UNIT[service] + ".timer"])
    return out.strip() == "active"


def status(revert_at=None):
    """revert_at: {service: epoch} from the tracker's kv store (for the countdown)."""
    revert_at = revert_at or {}
    out = {"ufw": _ufw_status(), "fail2ban": _f2b_status(), "durations": list(DURATIONS_MIN),
           "checked_at": int(time.time())}
    for s in SERVICES:
        at = revert_at.get(s)
        out[s]["reenable_at"] = int(at) if at and not out[s].get("active") else None
        out[s]["timer"] = _timer_active(s) if not out[s].get("active") else False
    return out


# ── Lockout guard ─────────────────────────────────────────────────────────────

def ufw_allows_port(port, rules_text):
    """True if a saved `ufw allow` rule opens this TCP port (any source, or a plain port rule)."""
    for line in rules_text.splitlines():
        line = line.strip()
        if not line.startswith("ufw allow") or " on " in line:
            continue
        if re.search(rf"(?:allow|port)\s+{port}(?:/tcp)?(?:\s|$)", line):
            return True
        if re.search(rf"\bto any port {port}\b", line) and " from " not in line:
            return True
    return False


def check_ufw_rules(required_ports):
    rc, out, err = _run([UFW, "show", "added"])
    if rc != 0:
        raise FirewallError("Aturan UFW tidak bisa dibaca: " + (err or out).strip()[:200])
    missing = [p for p in required_ports if not ufw_allows_port(p, out)]
    if missing:
        raise FirewallError("UFW tidak diaktifkan: aturan untuk port " + ", ".join(map(str, missing)) +
                            " tidak ada, mengaktifkan UFW bisa mengunci akses admin.")


# ── Actions ───────────────────────────────────────────────────────────────────

def _stop_timer(service):
    unit = TIMER_UNIT[service]
    _run([SYSTEMCTL, "stop", unit + ".timer", unit + ".service"])
    _run([SYSTEMCTL, "reset-failed", unit + ".timer", unit + ".service"])


def enable(service, required_ports=()):
    if service not in SERVICES:
        raise FirewallError("layanan tidak dikenal")
    if service == "ufw":
        check_ufw_rules(required_ports)
    rc, out, err = _run_outside_sandbox(ENABLE_CMD[service])
    _stop_timer(service)
    text = (out + err).strip()[:300]
    return rc == 0, [f"{service} enable rc={rc}" + (f": {text}" if text else "")]


def disable(service, minutes):
    if service not in SERVICES:
        raise FirewallError("layanan tidak dikenal")
    if minutes not in DURATIONS_MIN:
        raise FirewallError("durasi harus salah satu dari " + "/".join(map(str, DURATIONS_MIN)) + " menit")
    # Safety timer first: if it can't be created, don't disable anything.
    _stop_timer(service)
    unit = TIMER_UNIT[service]
    rc, out, err = _run([SYSTEMD_RUN, "--unit=" + unit, f"--on-active={minutes * 60}",
                         "--timer-property=AccuracySec=1s", "--collect", "--quiet"] + ENABLE_CMD[service])
    if rc != 0:
        return False, [f"timer auto-enable gagal dibuat rc={rc}: {(out + err).strip()[:200]}",
                       f"{service} TIDAK dimatikan"]
    rc2, out2, err2 = _run_outside_sandbox(DISABLE_CMD[service])
    text = (out2 + err2).strip()[:300]
    log = [f"timer {unit}.timer: aktif lagi dalam {minutes} menit",
           f"{service} disable rc={rc2}" + (f": {text}" if text else "")]
    if rc2 != 0:
        _stop_timer(service)
    return rc2 == 0, log


# ── Ban / unban IP (one-click from the Alerts page) ───────────────────────────
#
#   * fail2ban: `fail2ban-client set <jail> banip <ip>`; the jail's own bantime
#     decides when it is lifted.
#   * ufw: `ufw prepend deny from <ip>` plus a transient systemd timer that
#     deletes the rule again after the chosen duration (never permanent).
#   * Private / loopback / reserved addresses, the admin's own IP and the
#     configured whitelist can never be banned.

BAN_METHODS = ("fail2ban", "ufw")
BAN_DURATIONS_MIN = (60, 1440, 10080)   # 1 jam, 24 jam, 7 hari (hanya UFW)
_PREFERRED_JAILS = ("postfix-sasl", "zimbra-smtp", "postfix", "zimbra", "sasl")


def _unban_unit(ip):
    return "zmt-unban-" + re.sub(r"[^0-9A-Fa-f]", "-", ip)


def validate_ban_target(ip, requester_ip="", whitelist=()):
    """Return the normalized IP string, or raise FirewallError."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        raise FirewallError("alamat IP tidak valid")
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
            or addr.is_reserved or addr.is_unspecified):
        raise FirewallError(f"{addr} adalah alamat lokal/privat/reserved, tidak diblokir")
    try:
        req = ipaddress.ip_address(str(requester_ip).strip()) if requester_ip else None
        if req is not None and req.version == 6 and req.ipv4_mapped:
            req = req.ipv4_mapped
    except ValueError:
        req = None
    if req is not None and req == addr:
        raise FirewallError("tidak bisa memblokir IP Anda sendiri")
    for entry in whitelist or ():
        try:
            net = ipaddress.ip_network(str(entry).strip(), strict=False)
        except ValueError:
            continue
        if addr in net:
            raise FirewallError(f"{addr} ada di whitelist ({entry})")
    return str(addr)


def pick_jail(jails, preferred=""):
    """Choose the fail2ban jail used for manual bans."""
    names = [j["name"] if isinstance(j, dict) else j for j in (jails or [])]
    if preferred:
        return preferred if preferred in names else None
    for p in _PREFERRED_JAILS:
        for n in names:
            if n == p:
                return n
    for p in _PREFERRED_JAILS:
        for n in names:
            if p in n:
                return n
    return names[0] if names else None


def _f2b_banned(jail):
    rc, out, _ = _run([F2B, "status", jail])
    m = re.search(r"Banned IP list:\s*(.*)", out)
    return set(m.group(1).split()) if rc == 0 and m else set()


def _ufw_denied():
    rc, out, _ = _run([UFW, "show", "added"])
    if rc != 0:
        return set()
    return set(re.findall(r"^ufw (?:prepend |insert \d+ )?deny from (\S+)\s*$", out, re.M))


def banned_ips():
    """{ip: [methods]} for IPs currently blocked by fail2ban (any jail) or a ufw deny rule."""
    out = {}
    f2b = _f2b_status()
    if f2b.get("active"):
        for j in f2b.get("jails", []):
            for ip in _f2b_banned(j["name"]):
                out.setdefault(ip, []).append("fail2ban:" + j["name"])
    for ip in _ufw_denied():
        out.setdefault(ip, []).append("ufw")
    return out


def ban_options(jail_pref=""):
    """Which ban methods can be used right now."""
    f2b, ufw = _f2b_status(), _ufw_status()
    jail = pick_jail(f2b.get("jails"), jail_pref) if f2b.get("active") else None
    return {"fail2ban": {"available": bool(jail), "jail": jail},
            "ufw": {"available": bool(ufw.get("active")), "durations": list(BAN_DURATIONS_MIN)},
            "default": "fail2ban" if jail else ("ufw" if ufw.get("active") else None)}


def ban(ip, method, minutes=None, jail_pref=""):
    if method not in BAN_METHODS:
        raise FirewallError("metode harus fail2ban atau ufw")
    if method == "fail2ban":
        f2b = _f2b_status()
        if not f2b.get("active"):
            raise FirewallError("Fail2ban tidak aktif")
        jail = pick_jail(f2b.get("jails"), jail_pref)
        if not jail:
            raise FirewallError("Tidak ada jail Fail2ban untuk dipakai")
        rc, out, err = _run([F2B, "set", jail, "banip", ip])
        text = (out + err).strip()[:200]
        return rc == 0, [f"fail2ban {jail} banip {ip} rc={rc}" + (f": {text}" if text else "")], jail
    if minutes not in BAN_DURATIONS_MIN:
        raise FirewallError("durasi harus 1 jam, 24 jam, atau 7 hari")
    if not _ufw_status().get("active"):
        raise FirewallError("UFW tidak aktif, aturan deny tidak akan berlaku")
    # Safety timer first: never leave a ban without an expiry.
    unit = _unban_unit(ip)
    _run([SYSTEMCTL, "stop", unit + ".timer", unit + ".service"])
    _run([SYSTEMCTL, "reset-failed", unit + ".timer", unit + ".service"])
    rc, out, err = _run([SYSTEMD_RUN, "--unit=" + unit, f"--on-active={minutes * 60}",
                         "--timer-property=AccuracySec=1s", "--collect", "--quiet",
                         UFW, "delete", "deny", "from", ip])
    if rc != 0:
        return False, [f"timer unban gagal dibuat rc={rc}: {(out + err).strip()[:200]}", f"{ip} TIDAK diblokir"], None
    rc2, out2, err2 = _run_outside_sandbox([UFW, "prepend", "deny", "from", ip])
    if rc2 != 0:   # ufw lama tanpa 'prepend', atau belum ada aturan sama sekali
        rc2, out2, err2 = _run_outside_sandbox([UFW, "deny", "from", ip])
    text = (out2 + err2).strip()[:200]
    log = [f"timer {unit}.timer: dibuka lagi dalam {minutes // 60} jam",
           f"ufw deny from {ip} rc={rc2}" + (f": {text}" if text else "")]
    if rc2 != 0:
        _run([SYSTEMCTL, "stop", unit + ".timer"])
    return rc2 == 0, log, None


def unban(ip, method, jail=""):
    if method not in BAN_METHODS:
        raise FirewallError("metode harus fail2ban atau ufw")
    if method == "fail2ban":
        if not jail or not re.fullmatch(r"[\w.-]+", jail):
            raise FirewallError("jail tidak valid")
        rc, out, err = _run([F2B, "set", jail, "unbanip", ip])
        text = (out + err).strip()[:200]
        return rc == 0, [f"fail2ban {jail} unbanip {ip} rc={rc}" + (f": {text}" if text else "")]
    rc, out, err = _run_outside_sandbox([UFW, "delete", "deny", "from", ip])
    unit = _unban_unit(ip)
    _run([SYSTEMCTL, "stop", unit + ".timer", unit + ".service"])
    _run([SYSTEMCTL, "reset-failed", unit + ".timer", unit + ".service"])
    text = (out + err).strip()[:200]
    return rc == 0, [f"ufw delete deny from {ip} rc={rc}" + (f": {text}" if text else "")]


# ── Bulk unban ────────────────────────────────────────────────────────────────

BULK_UNBAN_MAX = 50


def unban_many(items):
    """items: [(ip, method, jail)] with validated IPs. Fail2ban IPs are released with one
    `unbanip` call per jail (fallback per IP on error); UFW rules are deleted one by one.
    Returns [{"ip", "method", "jail", "ok", "msg"}] in input order."""
    results = {}
    by_jail = {}
    for ip, method, jail in items:
        if method not in BAN_METHODS:
            raise FirewallError("metode harus fail2ban atau ufw")
        if method == "fail2ban":
            if not jail or not re.fullmatch(r"[\w.-]+", jail):
                raise FirewallError("jail tidak valid")
            by_jail.setdefault(jail, []).append(ip)
    for jail, ips in by_jail.items():
        rc, out, err = _run([F2B, "set", jail, "unbanip"] + ips, timeout=60)
        if rc == 0:
            for ip in ips:
                results[(ip, "fail2ban", jail)] = (True, f"fail2ban {jail} unbanip")
            continue
        for ip in ips:   # versi lama tanpa multi-IP, atau satu IP bermasalah
            ok, log = unban(ip, "fail2ban", jail)
            results[(ip, "fail2ban", jail)] = (ok, log[0] if log else "")
    for ip, method, jail in items:
        if method == "ufw":
            ok, log = unban(ip, "ufw")
            results[(ip, "ufw", "")] = (ok, log[0] if log else "")
    out = []
    for ip, method, jail in items:
        key = (ip, method, jail if method == "fail2ban" else "")
        ok, msg = results.get(key, (False, "tidak diproses"))
        out.append({"ip": ip, "method": method, "jail": key[2], "ok": ok, "msg": msg[:200]})
    return out


# ── Bulk ban ──────────────────────────────────────────────────────────────────

BULK_BAN_MAX = 50


def ban_many(ips, method, minutes=None, jail_pref=""):
    """ips: validated IP strings. Fail2ban: one `banip` call for all (fallback per IP);
    UFW: ban() per IP, so every rule gets its own unban timer first.
    Returns ([{"ip", "ok", "msg"}] in input order, jail or None)."""
    if method not in BAN_METHODS:
        raise FirewallError("metode harus fail2ban atau ufw")
    if not ips:
        return [], None
    if method == "fail2ban":
        f2b = _f2b_status()
        if not f2b.get("active"):
            raise FirewallError("Fail2ban tidak aktif")
        jail = pick_jail(f2b.get("jails"), jail_pref)
        if not jail:
            raise FirewallError("Tidak ada jail Fail2ban untuk dipakai")
        rc, out, err = _run([F2B, "set", jail, "banip"] + list(ips), timeout=60)
        if rc == 0:
            return [{"ip": ip, "ok": True, "msg": f"fail2ban {jail} banip"} for ip in ips], jail
        res = []
        for ip in ips:   # versi lama tanpa multi-IP
            rc, out, err = _run([F2B, "set", jail, "banip", ip])
            text = (out + err).strip()[:200]
            res.append({"ip": ip, "ok": rc == 0, "msg": f"fail2ban {jail} banip rc={rc}" + (f": {text}" if text else "")})
        return res, jail
    if minutes not in BAN_DURATIONS_MIN:
        raise FirewallError("durasi harus 1 jam, 24 jam, atau 7 hari")
    if not _ufw_status().get("active"):
        raise FirewallError("UFW tidak aktif, aturan deny tidak akan berlaku")
    res = []
    for ip in ips:
        ok, log, _ = ban(ip, "ufw", minutes)
        res.append({"ip": ip, "ok": ok, "msg": " · ".join(log)[:200]})
    return res, None
