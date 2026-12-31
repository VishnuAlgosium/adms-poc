"""Device approval (--require-approval / blocked serials) and dashboard login auth."""
import hashlib
import hmac
import secrets
import time

from . import state
from .constants import LOGIN_MAX_FAILS, LOGIN_WINDOW, MAX_BLOCKED, SESSION_TTL, SIM_SN, SN_RE
from .db import write_raw
from .utils import is_local, say, ts


def sn_allowed(sn, ip):
    if sn == SIM_SN:                 # the dashboard's test punch: only from this machine
        return state.ALLOWED_SN is None or is_local(ip)
    return state.ALLOWED_SN is None or sn in state.ALLOWED_SN


def note_blocked(sn, ip, target):
    """Remember a rejected serial (bounded), and print it at most once a minute."""
    key = (sn or "(no SN)")[:64]
    t, e = ts(), time.time()
    with state.BLOCKED_LOCK:
        entry = state.BLOCKED.get(key)
        if entry is None:
            if len(state.BLOCKED) >= MAX_BLOCKED:
                oldest = min(state.BLOCKED, key=lambda k: state.BLOCKED[k]["last_epoch"])
                del state.BLOCKED[oldest]
            entry = state.BLOCKED[key] = {"sn": key, "ip": ip, "count": 0, "first": t, "last": t,
                                          "last_epoch": 0.0, "printed": 0.0, "target": ""}
        entry.update(ip=ip, last=t, last_epoch=e, target=target[:200])
        entry["count"] += 1
        should_print = e - entry["printed"] >= 60
        if should_print:
            entry["printed"] = e
    if should_print:
        say("BLOCKED %s from %s (not approved; allow it on the dashboard): %s" % (key, ip, target[:110]))
        write_raw("%s | %s | BLOCKED serial %s (not approved): %s\n" % (t, ip, key, target[:300]))


def load_allowed(seed):
    """Approved serials = those approved in the database, plus --allow-sn ones never removed."""
    t = ts()
    with state.DB_LOCK:
        for sn in seed:
            state.DB.execute("INSERT OR IGNORE INTO allowed_devices(sn, status, added_at, added_by, changed_at) "
                       "VALUES(?, 'allowed', ?, '--allow-sn', ?)", (sn, t, t))
        state.DB.commit()
        return {r[0] for r in state.DB.execute("SELECT sn FROM allowed_devices WHERE status='allowed'")}


def approve_device(sn):
    if state.ALLOWED_SN is None:
        return False, "Approval is off: every device is already accepted."
    if sn == SIM_SN or not SN_RE.match(sn):
        return False, "Not a valid device serial."
    t = ts()
    with state.DB_LOCK:
        state.DB.execute("INSERT INTO allowed_devices(sn, status, added_at, added_by, changed_at) "
                   "VALUES(?, 'allowed', ?, 'dashboard', ?) "
                   "ON CONFLICT(sn) DO UPDATE SET status='allowed', changed_at=excluded.changed_at", (sn, t, t))
        # Its first handshake was refused, so ask it to fetch its settings again on its next poll.
        state.DB.execute("INSERT INTO commands(sn, command, label, status, created_at) "
                   "VALUES(?, 'CHECK', 'Re-handshake after approval', 'pending', ?)", (sn, t))
        state.DB.commit()
    with state.ALLOWED_LOCK:
        state.ALLOWED_SN.add(sn)
    with state.BLOCKED_LOCK:
        state.BLOCKED.pop(sn, None)
    say("APPROVED %s on the dashboard" % sn)
    write_raw("%s | dashboard | APPROVED serial %s\n" % (t, sn))
    return True, "Allowed. %s is accepted on its next contact (usually within a minute)." % sn


def revoke_device(sn):
    if state.ALLOWED_SN is None:
        return False, "Approval is off: start with --require-approval to control which devices are accepted."
    t = ts()
    with state.DB_LOCK:
        state.DB.execute("UPDATE allowed_devices SET status='removed', changed_at=? WHERE sn=?", (t, sn))
        state.DB.execute("DELETE FROM commands WHERE sn=? AND status='pending'", (sn,))
        state.DB.commit()
    with state.ALLOWED_LOCK:
        state.ALLOWED_SN.discard(sn)
    say("REMOVED %s on the dashboard" % sn)
    write_raw("%s | dashboard | REMOVED serial %s\n" % (t, sn))
    return True, "Removed. New data from %s is ignored from now on; punches already stored stay." % sn


def password_matches(given):
    a = hashlib.sha256(given.encode("utf-8")).digest()
    b = hashlib.sha256(state.PASSWORD.encode("utf-8")).digest()
    return hmac.compare_digest(a, b)


def login_blocked(ip):
    with state.AUTH_LOCK:
        recent = [t for t in state.LOGIN_FAILS.get(ip, []) if time.time() - t < LOGIN_WINDOW]
        state.LOGIN_FAILS[ip] = recent
        return len(recent) >= LOGIN_MAX_FAILS


def note_login_fail(ip):
    with state.AUTH_LOCK:
        if len(state.LOGIN_FAILS) > 1000:
            state.LOGIN_FAILS.clear()
        state.LOGIN_FAILS.setdefault(ip, []).append(time.time())


def new_session():
    token = secrets.token_urlsafe(32)
    with state.AUTH_LOCK:
        t = time.time()
        for k in [k for k, exp in state.SESSIONS.items() if exp < t]:
            del state.SESSIONS[k]
        if len(state.SESSIONS) >= 200:                       # keep memory bounded
            del state.SESSIONS[min(state.SESSIONS, key=state.SESSIONS.get)]
        state.SESSIONS[token] = t + SESSION_TTL
    return token
