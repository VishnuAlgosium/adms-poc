#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ADMS one-device POC receiver for ZKTeco / eSSL biometric terminals
==================================================================

Receives the punches a device pushes over the ADMS ("Cloud Server") protocol
and shows them live in a browser. No vendor software and nothing to install:
Python 3.8+ standard library only.

Run
---
    python adms_poc.py                  # listens on port 8081
    python adms_poc.py --port 8090      # another port
    python adms_poc.py --reset          # start again with an empty database

Then open http://localhost:8081 for the dashboard. The startup message prints
the address and port to enter on the device.

Device (Menu > Comm. > Cloud Server Setting, sometimes "ADMS")
--------------------------------------------------------------
    Server mode      ADMS (if the menu asks)
    Enable domain    OFF
    Server address   this computer's LAN IP (printed at startup)
    Server port      8081 (or the --port you chose)
    Proxy            OFF
    HTTPS            OFF

Device clock (--clock)
----------------------
Many terminals reset their clock from the HTTP "Date" header in the server's
replies, and some assume the server is on UTC+8 when they do.
    keep   (default) no Date header is sent, so the device keeps its own clock
    utc    a standard Date header (GMT), like a normal web server
    shift  Date header moved back for firmware that assumes UTC+8
           (--device-tz 8 --local-tz 5.5 gives a 2.5 h shift for India)

Running where the internet can reach it (server, port forwarding, tunnel)
-------------------------------------------------------------------------
    python3 adms_poc.py --require-approval --allow-sn CQZ7234500123 --dashboard-local

    --require-approval only approved device serials are accepted; others get a bare
                       "OK", nothing is stored, and they are listed under "Blocked
                       serials" on the dashboard, where one click on Allow approves them
                       (kept in the database, no restart needed)
    --allow-sn         serials to approve at startup (comma-separated); implies
                       --require-approval. A serial removed on the dashboard stays removed.
    --dashboard-local  the dashboard answers only on this machine; view it from your
                       laptop with:  ssh -L 8081:localhost:8081 user@server
                       then open http://localhost:8081

Behind nginx/Apache on port 80: run with --host 127.0.0.1, proxy only /iclock/ to it,
and send X-Real-IP so the dashboard shows the device's real address.

Files (created next to this script)
-----------------------------------
    adms_poc.db     SQLite: devices, punches, people, commands, requests, and the
                    fingerprint templates of synced devices (file is owner-only)
    adms_raw.log    every request the device made, verbatim (fingerprint/face
                    templates and passwords are blanked out)

Dashboard password
------------------
Put the password in a file and start with  --password-file <file>  (or set the
ADMS_PASSWORD environment variable). The dashboard then shows a login page. The
device addresses (/iclock/...) never ask for it: devices can't log in.

People and fingerprints (sync group)
------------------------------------
Turn "Sync" on for the devices that should share people. A person added on the
dashboard, or added / fingerprint-enrolled on any synced device, is copied to the
other synced devices. Fingerprint templates are stored (in adms_poc.db) only for
synced devices. Faces copy only between devices of the same model family.

Commands that change a device (add, delete, copy) are sent only when you ask on
the dashboard or turn Sync on. Nothing is deleted from a device unless you click Delete.
"""

import argparse
import csv
import hashlib
import hmac
import http.cookies
import secrets
import datetime as dt
import email.utils
import io
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(HERE, "adms_poc.db")
RAW_LOG_PATH = os.path.join(HERE, "adms_raw.log")

SIM_SN = "POC-SIMULATOR"   # serial used by the dashboard's "Send test punch" button
POLL_DELAY = 10            # seconds between device polls (sent to the device in the handshake)
ONLINE_WINDOW = 60         # a device counts as online if it was heard from within this many seconds
MAX_BODY = 32 * 1024 * 1024

STATUS_LABELS = {0: "Check-In", 1: "Check-Out", 2: "Break-Out", 3: "Break-In",
                 4: "OT-In", 5: "OT-Out", 255: "Not set"}
VERIFY_LABELS = {0: "Password", 1: "Fingerprint", 2: "Card", 4: "Card",
                 15: "Face", 25: "Palm"}

ARGS = None
DB = None
DB_LOCK = threading.RLock()    # re-entrant: sync helpers run inside other DB work
LOG_LOCK = threading.Lock()
STARTED = None
REGISTRY = {}
ALLOWED_SN = None          # set of approved serials, or None = approval off (accept any device)
ALLOWED_LOCK = threading.Lock()
SN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
BLOCKED = {}               # serial -> {"ip", "count", "first", "last", "last_epoch", "target"}
BLOCKED_LOCK = threading.Lock()
MAX_BLOCKED = 50

# Dashboard password (static). Sessions live in memory: a restart means logging in again.
PASSWORD = ""
SESSIONS = {}              # token -> expiry (epoch seconds)
SESSION_TTL = 12 * 3600
LOGIN_FAILS = {}           # client ip -> recent failure times
LOGIN_WINDOW, LOGIN_MAX_FAILS = 15 * 60, 10
COOKIE_NAME = "adms_session"
AUTH_LOCK = threading.Lock()

# People and fingerprint sync between devices ("sync group")
RECENT_PUSH = {}           # (sn, pin, what) -> time we last pushed it to that device (echo guard)
ECHO_WINDOW = 15 * 60      # an upload of something we pushed within this window is an echo, not a change
INVENTORY = {}             # sn -> time until which its user-list uploads are read without being shared
HOLD = {}                  # sn -> writes to it wait until this time (lets a fresh user list settle)
INV_LINES = {}             # sn -> user lines received since its last user-list read was sent
NAME_MAX = 24              # longest name these devices store
PIN_RE = re.compile(r"^[0-9]{1,14}$")
CARD_RE = re.compile(r"^[0-9]{0,20}$")
# Firmware differs in the USERINFO layout it accepts; tried in this order, the working one is remembered.
USER_FORMATS = [
    ("classic", "PIN={pin}\tName={name}\tPri={pri}\tPasswd=\tCard={card}\tGrp=1\tTZ=0000000100000000"),
    ("biotime", "PIN={pin}\tName={name}\tPasswd=\tCard={card}\tPri={pri}\tVerify=-1"),
    ("privilege", "PIN={pin}\tName={name}\tPrivilege={pri}\tCard={card}"),
]
# Handshake: which data the device uploads by itself. Digit form, by position:
# 0 AttLog, 1 OpLog, 2 AttPhoto, 3 EnrollFP, 4 EnrollUser, 5 FPImag, 6 ChgUser, 7 ChgFP.
DEFAULT_TRANSFLAG = "1101101100"


# --------------------------------------------------------------------------- helpers

def now():
    return dt.datetime.now()


def ts(d=None):
    return (d or now()).strftime("%Y-%m-%d %H:%M:%S")


def ts_fine():
    """Sub-second stamp for 'seen since' comparisons (sorts correctly against ts() values)."""
    return now().strftime("%Y-%m-%d %H:%M:%S.%f")


def say(msg):
    """Print a console line without crashing on consoles that can't show some characters."""
    line = "[%s] %s" % (now().strftime("%H:%M:%S"), msg)
    enc = getattr(sys.stdout, "encoding", None) or "ascii"
    try:
        print(line.encode(enc, errors="replace").decode(enc), flush=True)
    except Exception:
        print(line.encode("ascii", errors="replace").decode("ascii"), flush=True)


def to_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


TIME_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M")


def parse_time(text):
    text = (text or "").strip()
    for fmt in TIME_FORMATS:
        try:
            return dt.datetime.strptime(text, fmt)
        except ValueError:
            pass
    return None


def parse_kv(text, seps="\t"):
    """'PIN=1<TAB>Name=Asha' -> {'pin': '1', 'name': 'Asha'} (keys lower-cased, leading ~ dropped)."""
    parts = [text]
    for sep in seps:
        parts = [p for chunk in parts for p in chunk.split(sep)]
    out = {}
    for part in parts:
        if "=" in part:
            key, value = part.split("=", 1)
            key = key.strip().lstrip("~").lower()
            if key:
                out[key] = value.strip()
    return out


def nonempty_lines(text):
    return [line for line in text.replace("\r", "").split("\n") if line.strip()]


def label(mapping, code):
    if code is None:
        return "-"
    name = mapping.get(code)
    return "%s (%s)" % (name, code) if name else "code %s" % code


def looks_binary(data):
    if not data:
        return False
    sample = data[:2048]
    if b"\x00" in sample:
        return True
    odd = sum(1 for c in sample if c < 9 or 13 < c < 32)
    return odd > len(sample) * 0.1


def body_preview(data, limit):
    if not data:
        return ""
    if looks_binary(data):
        head = data.split(b"\x00", 1)[0][:300]
        head_text = head.decode("utf-8", "replace") if head and not looks_binary(head) else ""
        return (head_text + "\n" if head_text else "") + "<binary data, %d bytes total>" % len(data)
    text = data.decode("utf-8", errors="replace")
    if len(text) > limit:
        return text[:limit] + "\n... <%d more characters>" % (len(text) - limit)
    return text


REDACT_RE = re.compile(r"(?i)\b(tmp|template|passwd|password)=([^\t\r\n]*)")


def redact(text):
    """Blank out biometric templates and passwords before anything is written to disk."""
    return REDACT_RE.sub(lambda m: "%s=<redacted>" % m.group(1) if m.group(2) else m.group(0), text)


def lan_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))   # no packet is sent; this only picks the outgoing interface
        ips.append(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips and not ip.startswith("127."):
                ips.append(ip)
    except OSError:
        pass
    return ips or ["127.0.0.1"]


def is_local(ip):
    return ip in ("127.0.0.1", "::1") or ip.startswith("::ffff:127.")


def sn_allowed(sn, ip):
    if sn == SIM_SN:                 # the dashboard's test punch: only from this machine
        return ALLOWED_SN is None or is_local(ip)
    return ALLOWED_SN is None or sn in ALLOWED_SN


def note_blocked(sn, ip, target):
    """Remember a rejected serial (bounded), and print it at most once a minute."""
    key = (sn or "(no SN)")[:64]
    t, e = ts(), time.time()
    with BLOCKED_LOCK:
        entry = BLOCKED.get(key)
        if entry is None:
            if len(BLOCKED) >= MAX_BLOCKED:
                oldest = min(BLOCKED, key=lambda k: BLOCKED[k]["last_epoch"])
                del BLOCKED[oldest]
            entry = BLOCKED[key] = {"sn": key, "ip": ip, "count": 0, "first": t, "last": t,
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
    with DB_LOCK:
        for sn in seed:
            DB.execute("INSERT OR IGNORE INTO allowed_devices(sn, status, added_at, added_by, changed_at) "
                       "VALUES(?, 'allowed', ?, '--allow-sn', ?)", (sn, t, t))
        DB.commit()
        return {r[0] for r in DB.execute("SELECT sn FROM allowed_devices WHERE status='allowed'")}


def approve_device(sn):
    if ALLOWED_SN is None:
        return False, "Approval is off: every device is already accepted."
    if sn == SIM_SN or not SN_RE.match(sn):
        return False, "Not a valid device serial."
    t = ts()
    with DB_LOCK:
        DB.execute("INSERT INTO allowed_devices(sn, status, added_at, added_by, changed_at) "
                   "VALUES(?, 'allowed', ?, 'dashboard', ?) "
                   "ON CONFLICT(sn) DO UPDATE SET status='allowed', changed_at=excluded.changed_at", (sn, t, t))
        # Its first handshake was refused, so ask it to fetch its settings again on its next poll.
        DB.execute("INSERT INTO commands(sn, command, label, status, created_at) "
                   "VALUES(?, 'CHECK', 'Re-handshake after approval', 'pending', ?)", (sn, t))
        DB.commit()
    with ALLOWED_LOCK:
        ALLOWED_SN.add(sn)
    with BLOCKED_LOCK:
        BLOCKED.pop(sn, None)
    say("APPROVED %s on the dashboard" % sn)
    write_raw("%s | dashboard | APPROVED serial %s\n" % (t, sn))
    return True, "Allowed. %s is accepted on its next contact (usually within a minute)." % sn


def revoke_device(sn):
    if ALLOWED_SN is None:
        return False, "Approval is off: start with --require-approval to control which devices are accepted."
    t = ts()
    with DB_LOCK:
        DB.execute("UPDATE allowed_devices SET status='removed', changed_at=? WHERE sn=?", (t, sn))
        DB.execute("DELETE FROM commands WHERE sn=? AND status='pending'", (sn,))
        DB.commit()
    with ALLOWED_LOCK:
        ALLOWED_SN.discard(sn)
    say("REMOVED %s on the dashboard" % sn)
    write_raw("%s | dashboard | REMOVED serial %s\n" % (t, sn))
    return True, "Removed. New data from %s is ignored from now on; punches already stored stay." % sn


def date_header():
    if ARGS.clock == "keep":
        return None
    t = time.time()
    if ARGS.clock == "shift":
        t -= (ARGS.device_tz - ARGS.local_tz) * 3600
    return email.utils.formatdate(t, usegmt=True)


def clock_desc():
    if ARGS.clock == "keep":
        return "keep (no Date header sent; the device keeps its own clock)"
    if ARGS.clock == "utc":
        return "utc (standard Date header)"
    return "shift (Date header moved back %g h for firmware that assumes UTC%+g)" % (
        ARGS.device_tz - ARGS.local_tz, ARGS.device_tz)


# --------------------------------------------------------------------------- database

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(
  sn TEXT PRIMARY KEY, ip TEXT, first_seen TEXT, last_seen TEXT, last_seen_epoch REAL,
  push_ver TEXT, info TEXT DEFAULT '{}', attlog_stamp TEXT, operlog_stamp TEXT,
  handshakes INTEGER DEFAULT 0, polls INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS punches(
  id INTEGER PRIMARY KEY AUTOINCREMENT, sn TEXT NOT NULL, pin TEXT NOT NULL,
  punch_time TEXT NOT NULL, status INTEGER, verify INTEGER, workcode TEXT,
  received_at TEXT NOT NULL, via TEXT, raw TEXT,
  UNIQUE(sn, pin, punch_time));
CREATE TABLE IF NOT EXISTS users(
  sn TEXT NOT NULL, pin TEXT NOT NULL, name TEXT, updated_at TEXT, PRIMARY KEY(sn, pin));
CREATE TABLE IF NOT EXISTS commands(
  id INTEGER PRIMARY KEY AUTOINCREMENT, sn TEXT NOT NULL, command TEXT NOT NULL, label TEXT,
  status TEXT NOT NULL DEFAULT 'pending', created_at TEXT, sent_at TEXT, done_at TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS allowed_devices(
  sn TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'allowed', added_at TEXT, added_by TEXT, changed_at TEXT);
CREATE TABLE IF NOT EXISTS people(
  pin TEXT PRIMARY KEY, name TEXT, card TEXT, pri TEXT, uhash TEXT, source_sn TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS device_people(
  sn TEXT NOT NULL, pin TEXT NOT NULL, uhash TEXT, seen_at TEXT, PRIMARY KEY(sn, pin));
CREATE TABLE IF NOT EXISTS templates(
  pin TEXT NOT NULL, slot TEXT NOT NULL, fmt TEXT NOT NULL, fields TEXT, tmp TEXT NOT NULL, thash TEXT,
  source_sn TEXT, updated_at TEXT, PRIMARY KEY(pin, slot));
CREATE TABLE IF NOT EXISTS device_templates(
  sn TEXT NOT NULL, pin TEXT NOT NULL, slot TEXT NOT NULL, thash TEXT, seen_at TEXT, PRIMARY KEY(sn, pin, slot));
CREATE TABLE IF NOT EXISTS requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, ip TEXT, method TEXT, target TEXT, sn TEXT,
  body_len INTEGER, body_preview TEXT, summary TEXT, reply TEXT);
"""


def db_init(reset):
    global DB
    if reset:
        for path in (DB_PATH, DB_PATH + "-wal", DB_PATH + "-shm", RAW_LOG_PATH):
            if os.path.exists(path):
                os.remove(path)
    DB = sqlite3.connect(DB_PATH, check_same_thread=False)
    DB.row_factory = sqlite3.Row
    DB.execute("PRAGMA journal_mode=WAL")
    DB.executescript(SCHEMA)
    # columns added after the first release (an existing database keeps its data)
    for table, col, decl in (("devices", "sync", "INTEGER DEFAULT 0"),
                             ("commands", "kind", "TEXT"), ("commands", "meta", "TEXT"),
                             ("device_people", "by_sync", "INTEGER DEFAULT 0"), ("templates", "owner", "TEXT"),
                             ("users", "fields", "TEXT")):
        if col not in [r[1] for r in DB.execute("PRAGMA table_info(%s)" % table)]:
            DB.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, col, decl))
    DB.commit()


def q_all(sql, args=()):
    with DB_LOCK:
        return [dict(r) for r in DB.execute(sql, args).fetchall()]


def q_one(sql, args=()):
    rows = q_all(sql, args)
    return rows[0] if rows else None


def q_exec(sql, args=()):
    with DB_LOCK:
        cur = DB.execute(sql, args)
        DB.commit()
        return cur


def touch_device(sn, ip):
    t, e = ts(), time.time()
    with DB_LOCK:
        DB.execute("INSERT OR IGNORE INTO devices(sn, ip, first_seen, last_seen, last_seen_epoch) "
                   "VALUES(?,?,?,?,?)", (sn, ip, t, t, e))
        DB.execute("UPDATE devices SET ip=?, last_seen=?, last_seen_epoch=? WHERE sn=?", (ip, t, e, sn))
        DB.commit()


def merge_info(sn, new):
    new = {k: v for k, v in (new or {}).items() if v not in (None, "")}
    if not sn or not new:
        return
    with DB_LOCK:
        row = DB.execute("SELECT info FROM devices WHERE sn=?", (sn,)).fetchone()
        info = json.loads(row["info"] or "{}") if row else {}
        info.update(new)
        DB.execute("UPDATE devices SET info=? WHERE sn=?", (json.dumps(info), sn))
        DB.commit()


def write_raw(text):
    with LOG_LOCK:
        with open(RAW_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(text)


# --------------------------------------------------------------------------- protocol: parsing

def parse_punch(line):
    """One ATTLOG line -> dict, or None if it can't be read.

    Positional (Push 2.x): PIN <TAB> time <TAB> status <TAB> verify <TAB> workcode ...
    Key=value (querydata / rtlog): pin=1 <TAB> time=... <TAB> status=0 <TAB> verify=1 ...
    """
    fields = line.split("\t")
    if "=" in fields[0]:
        first_key = fields[0].split("=", 1)[0]
        if " " in first_key.strip():          # e.g. "attlog pin=1..." -> drop the leading word
            line = line.split(" ", 1)[1]
        kv = parse_kv(line)
        pin = kv.get("pin") or kv.get("pin2") or kv.get("userid") or ""
        when_text = kv.get("time") or kv.get("checktime") or kv.get("datetime") or ""
        status = kv.get("status", kv.get("inoutstatus", kv.get("state")))
        verify = kv.get("verify", kv.get("verifytype", kv.get("verified")))
        workcode = kv.get("workcode", "")
    else:
        pin = fields[0].strip()
        when_text = fields[1].strip() if len(fields) > 1 else ""
        status = fields[2] if len(fields) > 2 else None
        verify = fields[3] if len(fields) > 3 else None
        workcode = fields[4].strip() if len(fields) > 4 else ""
    when = parse_time(when_text)
    if not pin or when is None:
        return None
    return {"pin": pin, "punch_time": ts(when), "status": to_int(status),
            "verify": to_int(verify), "workcode": workcode}


def store_punch_lines(sn, lines, via):
    new = dup = bad = 0
    fresh = []
    received = ts()
    with DB_LOCK:
        for line in lines:
            p = parse_punch(line)
            if not p:
                bad += 1
                continue
            cur = DB.execute(
                "INSERT OR IGNORE INTO punches(sn, pin, punch_time, status, verify, workcode, received_at, via, raw) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (sn, p["pin"], p["punch_time"], p["status"], p["verify"], p["workcode"], received, via, line))
            if cur.rowcount:
                new += 1
                fresh.append(p)
            else:
                dup += 1
        DB.commit()
    for p in fresh[:20]:
        say("    PUNCH  %s  PIN %-8s %s  %s / %s" % (sn, p["pin"], p["punch_time"],
                                                    label(STATUS_LABELS, p["status"]),
                                                    label(VERIFY_LABELS, p["verify"])))
    if len(fresh) > 20:
        say("    ... and %d more" % (len(fresh) - 20))
    return new, dup, bad


def clean_field(value, limit=64):
    """No tabs or line breaks inside a field: they would split the device command."""
    return re.sub(r"[\t\r\n]+", " ", str(value or "")).strip()[:limit]


def parse_user_line(line, bare_ok=False):
    s = line.strip()
    low = s.lower()
    payload = None
    for prefix in ("userinfo", "user"):
        if low.startswith(prefix) and len(s) > len(prefix) and s[len(prefix)] in " \t":
            payload = s[len(prefix):].strip()
            break
    if payload is None:
        if not (bare_ok and low.startswith("pin=")):
            return None                          # OPLOG / FP / FACE lines etc.
        payload = s
    kv = parse_kv(payload)
    pin = clean_field(kv.get("pin") or kv.get("pin2"))
    if not pin:
        return None
    fields = []
    for part in payload.split("\t"):
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip()
            if k and k.lower().lstrip("~") not in ("passwd", "password"):
                fields.append([k, clean_field(v, 128)])
    return {"pin": pin, "name": clean_field(kv.get("name", ""), 40),
            "card": clean_field(kv.get("card", kv.get("cardno", ""))),
            "pri": clean_field(kv.get("pri", kv.get("privilege", "0"))) or "0", "fields": fields}


def parse_template_line(line):
    """FP / FINGERTMP / BIODATA / FACE upload line -> template dict, or None."""
    s = line.strip()
    if not s or "=" not in s:
        return None
    head = s.split("=", 1)[0]
    prefix = ""
    if " " in head.strip():                    # e.g. "FP PIN=1...", "BIODATA Pin=1..."
        prefix, s = s.split(" ", 1)
        prefix = prefix.lower()
    kv = parse_kv(s)
    pin = clean_field(kv.get("pin"))
    tmp = (kv.get("tmp") or kv.get("template") or "").strip()
    if not pin or not tmp or prefix in ("user", "userinfo", "oplog"):
        return None
    if prefix == "biodata" or ("type" in kv and "majorver" in kv):
        btype, no, idx = kv.get("type", "0"), kv.get("no", "0"), kv.get("index", "0")
        fields = {k: kv.get(k, d) for k, d in (("no", "0"), ("index", "0"), ("valid", "1"), ("duress", "0"),
                                                ("type", "0"), ("majorver", "0"), ("minorver", "0"), ("format", "0"))}
        slot = ("fp:%s" % no) if btype == "1" else ("bio:%s:%s:%s" % (btype, no, idx))
        return {"pin": pin, "slot": slot, "fmt": "BIODATA", "fields": fields, "tmp": tmp}
    fid = kv.get("fid", kv.get("fingerid", "0"))
    fields = {"fid": fid, "size": kv.get("size", str(len(tmp))), "valid": kv.get("valid", "1")}
    if prefix == "face":
        return {"pin": pin, "slot": "face:%s" % fid, "fmt": "FACE", "fields": fields, "tmp": tmp}
    if prefix in ("fp", "fingertmp", "templatev10", "") and ("fid" in kv or "fingerid" in kv or prefix == "fp"):
        return {"pin": pin, "slot": "fp:%s" % fid, "fmt": "FINGERTMP", "fields": fields, "tmp": tmp}
    return None


def short_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def user_hash(p):
    return short_hash("%s|%s|%s" % (p.get("name", ""), p.get("card", ""), p.get("pri", "0")))


def device_syncs(sn):
    if not sn or sn == SIM_SN or (ALLOWED_SN is not None and sn not in ALLOWED_SN):
        return False
    row = q_one("SELECT sync FROM devices WHERE sn=?", (sn,))
    return bool(row and row["sync"])


def sync_targets(exclude):
    rows = q_all("SELECT sn FROM devices WHERE sync=1 AND sn != ? AND sn != ?", (exclude or "", SIM_SN))
    return [r["sn"] for r in rows if ALLOWED_SN is None or r["sn"] in ALLOWED_SN]


def mark_pushed(sn, pin, what):
    RECENT_PUSH[(sn, pin, what)] = time.time()


def is_echo(sn, pin, what):
    t = RECENT_PUSH.get((sn, pin, what))
    return t is not None and time.time() - t < ECHO_WINDOW


def upsert_person(p, source):
    """Update the master people list. True when the record is new or changed."""
    uh = user_hash(p)
    with DB_LOCK:
        row = DB.execute("SELECT uhash FROM people WHERE pin=?", (p["pin"],)).fetchone()
        if row and row["uhash"] == uh:
            return False
        DB.execute("INSERT INTO people(pin, name, card, pri, uhash, source_sn, updated_at) VALUES(?,?,?,?,?,?,?) "
                   "ON CONFLICT(pin) DO UPDATE SET name=excluded.name, card=excluded.card, pri=excluded.pri, "
                   "uhash=excluded.uhash, source_sn=excluded.source_sn, updated_at=excluded.updated_at",
                   (p["pin"], p["name"], p["card"], p["pri"], uh, source, ts()))
        DB.commit()
    return True


def person_record(pin, sn=None):
    """The shared list's record, else that device's own record. Never another device's: the same ID
    can be a different person there."""
    row = q_one("SELECT pin, name, card, pri FROM people WHERE pin=?", (pin,))
    if row:
        return row
    if sn:
        u = q_one("SELECT name FROM users WHERE sn=? AND pin=?", (sn, pin))
        if u:
            return {"pin": pin, "name": u["name"] or "", "card": "", "pri": "0"}
    return {"pin": pin, "name": "", "card": "", "pri": "0"}


def queue_cmd(sn, command, label, kind=None, meta=None):
    cur = q_exec("INSERT INTO commands(sn, command, label, status, created_at, kind, meta) "
                 "VALUES(?,?,?, 'pending', ?, ?, ?)",
                 (sn, command, label, ts(), kind, json.dumps(meta) if meta is not None else None))
    return cur.lastrowid


def norm_name(n):
    return re.sub(r"\s+", " ", str(n or "")).strip().lower()


def device_info(sn):
    return json.loads((q_one("SELECT info FROM devices WHERE sn=?", (sn,)) or {}).get("info") or "{}")


def users_known(sn):
    return bool(device_info(sn).get("users_read_at"))


def inventory_pending(sn):
    return bool(q_one("SELECT 1 x FROM commands WHERE sn=? AND kind='inventory' AND status IN ('pending','sent')", (sn,)))


def queue_inventory(sn, why):
    """Read a device's user list without sharing it, so existing IDs there are known before anything is written."""
    if inventory_pending(sn):
        return
    INVENTORY[sn] = time.time() + 300
    queue_cmd(sn, "DATA QUERY USERINFO", "Read user list, not shared (%s)" % why, "inventory", {"started": ts_fine()})


def id_conflict(sn, pin, name):
    """None when writing ID `pin` (person `name`) on device `sn` is safe, else why it isn't.
    Safe: the ID is free there, or this server put that person there, or the names match."""
    row = q_one("SELECT by_sync FROM device_people WHERE sn=? AND pin=?", (sn, pin))
    if not row or row["by_sync"]:
        return None
    there = (q_one("SELECT name FROM users WHERE sn=? AND pin=?", (sn, pin)) or {}).get("name") or ""
    if norm_name(there) and norm_name(there) == norm_name(name):
        return None
    return "ID %s on %s belongs to %s" % (pin, sn, ("'%s'" % there) if there else "an existing person with no name")


def is_origin(sn, pin):
    """The shared record of this ID came from this device, and no other device has its own person
    under the same ID (so there's no doubt who it is, even without a name)."""
    row = q_one("SELECT source_sn FROM people WHERE pin=?", (pin,))
    if not row or row["source_sn"] != sn:
        return False
    return not q_one("SELECT 1 x FROM device_people WHERE pin=? AND sn != ? AND by_sync=0", (pin, sn))


def guard_command(sn, row):
    """At send time: None = send, 'wait' = keep it queued, other text = skip it (the reason)."""
    if row["kind"] not in ("user_update", "tpl_update", "user_delete", "user_edit"):
        return None
    if inventory_pending(sn) or HOLD.get(sn, 0) > time.time():
        return "wait"                             # a fresh user list is on its way
    meta = json.loads(row["meta"] or "{}")
    pin, name = meta.get("pin", ""), meta.get("name", "")
    if row["kind"] == "user_edit":
        if not q_one("SELECT 1 x FROM device_people WHERE sn=? AND pin=?", (sn, pin)):
            return "ID %s is not on %s any more" % (pin, sn)
        now_name = (q_one("SELECT name FROM users WHERE sn=? AND pin=?", (sn, pin)) or {}).get("name") or ""
        old = meta.get("old_name", "")
        if norm_name(old) and norm_name(now_name) and norm_name(now_name) not in (norm_name(old), norm_name(name)):
            return "ID %s on %s is now '%s' (changed at the device since); not edited" % (pin, sn, now_name)
        return None
    if row["kind"] != "user_delete" and not users_known(sn):
        return "the user list of %s hasn't been read (click List users first)" % sn
    reason = id_conflict(sn, pin, name)
    if row["kind"] == "user_update":
        dp = q_one("SELECT by_sync FROM device_people WHERE sn=? AND pin=?", (sn, pin))
        if dp and not dp["by_sync"]:              # the device's own record: never rewritten
            return reason if reason and not is_origin(sn, pin) else "already on %s, left unchanged" % sn
        return None
    if row["kind"] == "user_delete" and reason and is_origin(sn, pin):
        return None
    return reason


def reported_user_count(sn):
    """How many users the device itself says it has (INFO=firmware,users,... on its polls, or Device info)."""
    info = device_info(sn)
    parts = str(info.get("poll.INFO", "")).split(",")
    for raw in ((parts[1] if len(parts) > 1 else None), info.get("info.usercount")):
        try:
            return int(str(raw).strip())
        except (TypeError, ValueError):
            continue
    return None


def build_edit_command(sn, meta):
    """The device's current record for this ID, sent back unchanged except Name (and Card when given).
    Admin level, card, access group, time zone and verify mode stay as the device reported them.
    The password isn't known to the server, so it isn't sent."""
    pin = meta.get("pin", "")
    u = q_one("SELECT fields FROM users WHERE sn=? AND pin=?", (sn, pin))
    fields = json.loads((u or {}).get("fields") or "[]")
    if not fields:
        return None
    keep = ("pin", "name", "pri", "privilege", "card", "cardno") if meta.get("minimal") else None
    out, seen = [], set()
    for k, v in fields:
        kl = k.lower().lstrip("~")
        if keep and kl not in keep:
            continue
        if kl == "name":
            v = meta.get("name", "")
        elif kl in ("card", "cardno") and meta.get("card") is not None:
            v = meta["card"]
        out.append("%s=%s" % (k, clean_field(v, 128)))
        seen.add(kl)
    if "pin" not in seen:
        out.insert(0, "PIN=%s" % clean_field(pin))
    if "name" not in seen:
        out.insert(1, "Name=%s" % clean_field(meta.get("name", ""), NAME_MAX))
    if meta.get("card") is not None and not seen & {"card", "cardno"}:
        out.append("Card=%s" % clean_field(meta["card"]))
    return "DATA UPDATE USERINFO " + "\t".join(out)


def queue_user(sn, p, why, fmt_index=None):
    if fmt_index is None:
        info = json.loads((q_one("SELECT info FROM devices WHERE sn=?", (sn,)) or {}).get("info") or "{}")
        names = [n for n, _ in USER_FORMATS]
        fmt_index = names.index(info["user_format"]) if info.get("user_format") in names else 0
    name, layout = USER_FORMATS[fmt_index]
    command = "DATA UPDATE USERINFO " + layout.format(
        pin=clean_field(p["pin"]), name=clean_field(p.get("name"), 40),
        card=clean_field(p.get("card")), pri=clean_field(p.get("pri") or "0"))
    mark_pushed(sn, p["pin"], "user")
    return queue_cmd(sn, command, "Add/update person %s%s (%s)" % (
        p["pin"], (" " + p["name"]) if p.get("name") else "", why),
        "user_update", {"pin": p["pin"], "fmt": fmt_index, "name": p.get("name", ""),
                        "card": p.get("card", ""), "pri": p.get("pri") or "0"})


def template_command(t, fmt=None):
    fmt = fmt or t["fmt"]
    f = t["fields"]
    if fmt == "BIODATA":
        return ("DATA UPDATE BIODATA Pin=%s\tNo=%s\tIndex=%s\tValid=%s\tDuress=%s\tType=%s\tMajorVer=%s"
                "\tMinorVer=%s\tFormat=%s\tTmp=%s" % (t["pin"], f.get("no", "0"), f.get("index", "0"),
                f.get("valid", "1"), f.get("duress", "0"), f.get("type", "1"), f.get("majorver", "0"),
                f.get("minorver", "0"), f.get("format", "0"), t["tmp"]))
    fid = f.get("fid", f.get("no", "0"))
    table = "FACE" if fmt == "FACE" else "FINGERTMP"
    return "DATA UPDATE %s PIN=%s\tFID=%s\tSize=%s\tValid=%s\tTMP=%s" % (
        table, t["pin"], fid, f.get("size", str(len(t["tmp"]))), f.get("valid", "1"), t["tmp"])


def slot_label(slot):
    kind, _, rest = slot.partition(":")
    if kind == "fp":
        return "finger %s" % rest
    if kind == "face":
        return "face"
    return "biometric %s" % rest


def queue_template(sn, t, why, fmt=None):
    mark_pushed(sn, t["pin"], "tpl:" + t["slot"])
    return queue_cmd(sn, template_command(t, fmt), "Copy %s of %s (%s)" % (slot_label(t["slot"]), t["pin"], why),
                     "tpl_update", {"pin": t["pin"], "slot": t["slot"], "fmt": fmt or t["fmt"],
                                    "name": t.get("owner") if t.get("owner") is not None
                                    else person_record(t["pin"]).get("name", "")})


def device_has_person(sn, pin):
    if q_one("SELECT 1 x FROM device_people WHERE sn=? AND pin=?", (sn, pin)):
        return True
    for c in q_all("SELECT meta FROM commands WHERE sn=? AND kind='user_update' AND status IN ('pending','sent')", (sn,)):
        if json.loads(c["meta"] or "{}").get("pin") == pin:
            return True
    return False


def store_user_lines(sn, lines, bare_ok=False):
    """User records: name per device for the punch list, plus the master list and sync for synced devices."""
    count = 0
    t = ts_fine()
    syncing = device_syncs(sn)
    for line in lines:
        p = parse_user_line(line, bare_ok)
        if not p:
            continue
        count += 1
        if bare_ok:
            INV_LINES[sn] = INV_LINES.get(sn, 0) + 1
        with DB_LOCK:
            DB.execute("INSERT INTO users(sn, pin, name, updated_at, fields) VALUES(?,?,?,?,?) "
                       "ON CONFLICT(sn, pin) DO UPDATE SET name=excluded.name, updated_at=excluded.updated_at, "
                       "fields=excluded.fields",
                       (sn, p["pin"], p["name"], t, json.dumps(p["fields"])))
            DB.execute("INSERT INTO device_people(sn, pin, uhash, seen_at) VALUES(?,?,?,?) "
                       "ON CONFLICT(sn, pin) DO UPDATE SET uhash=excluded.uhash, seen_at=excluded.seen_at",
                       (sn, p["pin"], user_hash(p), t))
            DB.commit()
        if not syncing or is_echo(sn, p["pin"], "user"):
            continue                              # not in the sync group, or our own copy coming back
        if bare_ok and INVENTORY.get(sn, 0) > time.time():
            continue                              # reading the device's list before syncing: not shared
        if upsert_person(p, sn):
            for target in sync_targets(sn):
                queue_user(target, p, "copied from %s" % sn)
                say("SYNC person %s from %s -> %s" % (p["pin"], sn, target))
    return count


def store_template_lines(sn, lines):
    """Fingerprint/face templates. Stored and copied only for devices in the sync group."""
    found = stored = 0
    syncing = device_syncs(sn)
    for line in lines:
        tpl = parse_template_line(line)
        if not tpl:
            continue
        found += 1
        th = short_hash(tpl["tmp"])
        with DB_LOCK:
            DB.execute("INSERT INTO device_templates(sn, pin, slot, thash, seen_at) VALUES(?,?,?,?,?) "
                       "ON CONFLICT(sn, pin, slot) DO UPDATE SET thash=excluded.thash, seen_at=excluded.seen_at",
                       (sn, tpl["pin"], tpl["slot"], th, ts()))
            DB.commit()
        if not syncing or is_echo(sn, tpl["pin"], "tpl:" + tpl["slot"]):
            continue
        row = q_one("SELECT thash FROM templates WHERE pin=? AND slot=?", (tpl["pin"], tpl["slot"]))
        if row and row["thash"] == th:
            continue
        # Whose finger this is: the owner of that ID on the device it came from.
        src = q_one("SELECT name FROM users WHERE sn=? AND pin=?", (sn, tpl["pin"]))
        owner = (src["name"] or "") if src else person_record(tpl["pin"], sn)["name"]
        tpl["owner"] = owner
        q_exec("INSERT INTO templates(pin, slot, fmt, fields, tmp, thash, source_sn, updated_at, owner) "
               "VALUES(?,?,?,?,?,?,?,?,?) "
               "ON CONFLICT(pin, slot) DO UPDATE SET fmt=excluded.fmt, fields=excluded.fields, tmp=excluded.tmp, "
               "thash=excluded.thash, source_sn=excluded.source_sn, updated_at=excluded.updated_at, owner=excluded.owner",
               (tpl["pin"], tpl["slot"], tpl["fmt"], json.dumps(tpl["fields"]), tpl["tmp"], th, sn, ts(), owner))
        stored += 1
        shared = q_one("SELECT pin, name, card, pri FROM people WHERE pin=?", (tpl["pin"],))
        if shared and norm_name(shared["name"]) == norm_name(owner):
            person = shared
        else:
            person = {"pin": tpl["pin"], "name": owner, "card": "", "pri": "0"}
            if not shared:
                upsert_person(person, sn)
        for target in sync_targets(sn):
            if not device_has_person(target, tpl["pin"]):
                queue_user(target, person, "needed for a copied %s" % slot_label(tpl["slot"]))
            queue_template(target, tpl, "copied from %s" % sn)
            say("SYNC %s of %s from %s -> %s" % (slot_label(tpl["slot"]), tpl["pin"], sn, target))
    return found, stored


# --------------------------------------------------------------------------- protocol: endpoints

def ep_handshake(sn, q):
    """GET /iclock/cdata?SN=...&options=all -> the device asks what to send and how."""
    if not sn:
        return "OK", "Handshake without SN (ignored)"
    dev = q_one("SELECT * FROM devices WHERE sn=?", (sn,)) or {}
    att = dev.get("attlog_stamp") or "None"
    op = dev.get("operlog_stamp") or "None"
    q_exec("UPDATE devices SET handshakes=handshakes+1, push_ver=COALESCE(?, push_ver) WHERE sn=?",
           (q.get("pushver"), sn))
    merge_info(sn, {"handshake." + k: v for k, v in q.items() if k != "sn" and "key" not in k})
    lines = [
        "GET OPTION FROM: %s" % sn,
        "ATTLOGStamp=%s" % att,          # newer firmware: resume attendance upload after this stamp
        "OPERLOGStamp=%s" % op,
        "ATTPHOTOStamp=None",
        "Stamp=%s" % att,                # older firmware names for the same stamps
        "OpStamp=%s" % op,
        "PhotoStamp=None",
        "ErrorDelay=30",
        "Delay=%d" % POLL_DELAY,
        "TransTimes=00:00;14:05",
        "TransInterval=1",
        "TransFlag=%s" % (ARGS.transflag or DEFAULT_TRANSFLAG),
        "Realtime=1",
        "Encrypt=0",
        "ServerVer=2.4.1",
        "PushProtocolVer=2.4.1",
    ]
    return "\n".join(lines) + "\n", "Handshake (pushver=%s) -> options sent, ATTLOGStamp=%s" % (
        q.get("pushver", "?"), att)


def ep_upload(sn, q, body, text):
    """POST /iclock/cdata?SN=...&table=... -> the device uploads data."""
    table = (q.get("table") or "").upper()
    lines = nonempty_lines(text)
    n = len(lines)
    stamp = q.get("stamp")
    if table in ("ATTLOG", "RTLOG"):
        new, dup, bad = store_punch_lines(sn, lines, "push")
        if stamp and sn:
            q_exec("UPDATE devices SET attlog_stamp=? WHERE sn=?", (stamp, sn))
        # The firmware expects "OK: <count>"; a bare OK can make it resend the same batch forever.
        return "OK: %d" % n, "%s: %d line(s) -> %d new, %d duplicate, %d unreadable" % (table, n, new, dup, bad)
    if table in ("OPERLOG", "USERINFO", "USER"):
        users = store_user_lines(sn, lines, bare_ok=(table != "OPERLOG"))
        found, stored = store_template_lines(sn, lines)
        if stamp and sn and table == "OPERLOG":
            q_exec("UPDATE devices SET operlog_stamp=? WHERE sn=?", (stamp, sn))
        return "OK: %d" % n, "%s: %d line(s), %d user record(s)%s" % (table, n, users, template_note(sn, found, stored))
    if table in ("BIODATA", "FINGERTMP", "FACE"):
        found, stored = store_template_lines(sn, lines)
        return "OK: %d" % n, "%s: %d line(s)%s" % (table, n, template_note(sn, found, stored))
    if table in ("FVEIN", "BIOPHOTO", "USERPIC"):
        return "OK: %d" % n, "%s: %d line(s) of biometric data (not stored)" % (table, n)
    if table == "ATTPHOTO" or looks_binary(body):
        return "OK", "%s upload, %d bytes (not stored)" % (table or "binary", len(body))
    if table == "OPTIONS" or (not table and "=" in text):
        merge_info(sn, {"info." + k: v for k, v in parse_kv(text, seps="\n,").items()})
        return "OK", "Device info upload (%d line(s))" % n
    return "OK", "%s: %d line(s), logged only" % (table or "no table", n)


def template_note(sn, found, stored):
    if not found:
        return ""
    if not device_syncs(sn):
        return ", %d biometric template(s) not stored (Sync is off for this device)" % found
    return ", %d biometric template(s), %d new or changed" % (found, stored)


def ep_poll(sn, q):
    """GET /iclock/getrequest -> the device asks if there is a command for it."""
    if not sn:
        return "OK", "Poll without SN"
    if q.get("info"):
        merge_info(sn, {"poll.INFO": q["info"]})
    stale = (now() - dt.timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
    with DB_LOCK:
        DB.execute("UPDATE devices SET polls=polls+1 WHERE sn=?", (sn,))
        DB.execute("UPDATE commands SET status='no reply' WHERE sn=? AND status='sent' AND sent_at < ?", (sn, stale))
        candidates = DB.execute("SELECT * FROM commands WHERE sn=? AND status='pending' ORDER BY id LIMIT 200",
                                (sn,)).fetchall()
        rows = []
        for row in candidates:
            if len(rows) >= max(1, ARGS.cmd_batch):
                break
            verdict = guard_command(sn, row)
            if verdict == "wait":
                continue
            if verdict:
                DB.execute("UPDATE commands SET status='skipped', done_at=?, result=? WHERE id=?",
                           (ts(), "Not sent: " + verdict, row["id"]))
                say("SKIPPED #%d for %s: %s" % (row["id"], sn, verdict))
                continue
            if row["kind"] == "user_edit":
                built = build_edit_command(sn, json.loads(row["meta"] or "{}"))
                if not built:
                    DB.execute("UPDATE commands SET status='skipped', done_at=?, result=? WHERE id=?",
                               (ts(), "Not sent: no record of this person on the device", row["id"]))
                    continue
                DB.execute("UPDATE commands SET command=? WHERE id=?", (built, row["id"]))
                row = dict(row, command=built)
            if row["command"] == "DATA QUERY USERINFO":
                INV_LINES[sn] = 0
            DB.execute("UPDATE commands SET status='sent', sent_at=? WHERE id=?", (ts(), row["id"]))
            rows.append(row)
        DB.commit()
    if rows:
        body = "".join("C:%d:%s\n" % (r["id"], r["command"]) for r in rows)
        return body, "Poll -> sent command%s %s" % ("s" if len(rows) > 1 else "",
                                                     ", ".join("#%d (%s)" % (r["id"], r["label"]) for r in rows))
    return "OK", None   # idle poll


def ep_command_result(sn, text):
    """POST /iclock/devicecmd -> the device reports the result of a command."""
    results, extra = [], {}
    for line in nonempty_lines(text):
        line = line.strip()
        if line.startswith("ID=") or "&Return=" in line:
            kv = {}
            for part in line.split("&"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    kv[k.strip().lower()] = v.strip()
            results.append(kv)
        elif "=" in line:
            k, v = line.split("=", 1)
            extra["info." + k.strip().lstrip("~").lower()] = v.strip()
    merge_info(sn, extra)
    notes = []
    for kv in results:
        cid, ret = to_int(kv.get("id")), to_int(kv.get("return"))
        if cid is None:
            continue
        status = "unknown" if ret is None else ("done" if ret >= 0 else "failed (%s)" % ret)
        q_exec("UPDATE commands SET status=?, done_at=?, result=? WHERE id=?",
               (status, ts(), redact(text[:4000]), cid))
        notes.append("#%d Return=%s %s" % (cid, kv.get("return"), status))
        if ret is not None:
            follow_up(cid, ret)
    return "OK", "Command result: " + (", ".join(notes) if notes else "no command ID in body")


def follow_up(cid, ret):
    """After a sync command: record what the device now holds, or try another format."""
    c = q_one("SELECT sn, kind, meta, command FROM commands WHERE id=?", (cid,))
    if not c:
        return
    if c["command"] == "DATA QUERY USERINFO" and ret >= 0:
        merge_info(c["sn"], {"users_read_at": ts()})
    if c["kind"] == "inventory":
        INVENTORY[c["sn"]] = min(INVENTORY.get(c["sn"], 0), time.time() + 30)   # late uploads still not shared
    if not c["kind"]:
        return
    sn, meta = c["sn"], json.loads(c["meta"] or "{}")
    # An empty list is believed only if the device itself reports 0 users (or nothing was known):
    # "done" with no users can also mean the device didn't really answer.
    trusted = (INV_LINES.get(sn, 0) > 0 or not q_one("SELECT 1 x FROM device_people WHERE sn=?", (sn,))
               or reported_user_count(sn) == 0)
    if c["kind"] == "inventory" and ret >= 0 and meta.get("started") and not trusted:
        q_exec("UPDATE commands SET result=COALESCE(result,'') || ? WHERE id=?",
               ("\nThe device sent no users; the server keeps what it already knew about this device.", cid))
        say("Device %s said done but sent no users; keeping what the server already knows" % sn)
    if c["kind"] == "inventory" and ret >= 0 and meta.get("started") and trusted:
        with DB_LOCK:       # anyone not in the fresh list is no longer on the device
            DB.execute("DELETE FROM device_people WHERE sn=? AND seen_at < ?", (sn, meta["started"]))
            DB.execute("DELETE FROM users WHERE sn=? AND updated_at < ?", (sn, meta["started"]))
            DB.execute("DELETE FROM device_templates WHERE sn=? AND pin NOT IN "
                       "(SELECT pin FROM device_people WHERE sn=?)", (sn, sn))
            DB.commit()
        HOLD[sn] = time.time() + 5
    pin = meta.get("pin", "")
    if c["kind"] == "user_update":
        # exactly the person that was sent (the shared list may hold someone else under this ID)
        p = {"pin": pin, "name": meta.get("name", ""), "card": meta.get("card", ""), "pri": meta.get("pri", "0")} \
            if "name" in meta else person_record(pin, sn)
        if ret >= 0:
            merge_info(sn, {"user_format": USER_FORMATS[meta.get("fmt", 0)][0]})
            q_exec("INSERT INTO device_people(sn, pin, uhash, seen_at, by_sync) VALUES(?,?,?,?,1) "
                   "ON CONFLICT(sn, pin) DO UPDATE SET uhash=excluded.uhash, seen_at=excluded.seen_at, by_sync=1",
                   (sn, pin, user_hash(p), ts_fine()))
            q_exec("INSERT INTO users(sn, pin, name, updated_at) VALUES(?,?,?,?) "
                   "ON CONFLICT(sn, pin) DO UPDATE SET name=excluded.name, updated_at=excluded.updated_at",
                   (sn, pin, meta.get("name", p.get("name", "")), ts_fine()))
        elif meta.get("fmt", 0) + 1 < len(USER_FORMATS):
            nxt = meta.get("fmt", 0) + 1
            queue_user(sn, p, "retry with the %s layout" % USER_FORMATS[nxt][0], nxt)
            say("Device %s rejected a user record (Return=%s); retrying with the %s layout" % (
                sn, ret, USER_FORMATS[nxt][0]))
    elif c["kind"] == "tpl_update":
        t = q_one("SELECT * FROM templates WHERE pin=? AND slot=?", (pin, meta.get("slot", "")))
        if ret >= 0 and t:
            q_exec("INSERT INTO device_templates(sn, pin, slot, thash, seen_at) VALUES(?,?,?,?,?) "
                   "ON CONFLICT(sn, pin, slot) DO UPDATE SET thash=excluded.thash, seen_at=excluded.seen_at",
                   (sn, pin, t["slot"], t["thash"], ts()))
        elif ret < 0 and t and meta.get("fmt") == "BIODATA" and t["slot"].startswith("fp:"):
            tpl = dict(t, fields=json.loads(t["fields"] or "{}"))
            queue_template(sn, tpl, "retry as classic fingerprint", "FINGERTMP")
    elif c["kind"] == "user_edit":
        new = meta.get("name", "")
        if ret >= 0:
            row = q_one("SELECT fields FROM users WHERE sn=? AND pin=?", (sn, pin))
            fields = json.loads((row or {}).get("fields") or "[]")
            for f in fields:
                kl = f[0].lower().lstrip("~")
                if kl == "name":
                    f[1] = new
                elif kl in ("card", "cardno") and meta.get("card") is not None:
                    f[1] = meta["card"]
            q_exec("UPDATE users SET name=?, fields=?, updated_at=? WHERE sn=? AND pin=?",
                   (new, json.dumps(fields), ts_fine(), sn, pin))
            q_exec("UPDATE device_people SET by_sync=1, seen_at=? WHERE sn=? AND pin=?", (ts_fine(), sn, pin))
            # every device holding this ID now has the new name -> the shared list takes it too
            holders = q_all("SELECT dp.sn, u.name FROM device_people dp LEFT JOIN users u "
                            "ON u.sn = dp.sn AND u.pin = dp.pin WHERE dp.pin=?", (pin,))
            if holders and all(norm_name(h["name"]) == norm_name(new) for h in holders):
                rec = person_record(pin, sn)
                if meta.get("card") is not None:
                    rec = dict(rec, card=meta["card"])
                upsert_person(dict(rec, name=new), "dashboard")
            say("Name of %s on %s is now '%s'" % (pin, sn, new))
        elif not meta.get("minimal"):
            mark_pushed(sn, pin, "user")
            queue_cmd(sn, "(built from the device's own record when sent)",
                      "Change name of %s to %s (shorter record)" % (pin, new), "user_edit", dict(meta, minimal=True))
            say("Device %s rejected the full record for %s (Return=%s); retrying with ID, name, level and card only"
                % (sn, pin, ret))
    elif c["kind"] == "user_delete" and ret >= 0:
        q_exec("DELETE FROM device_people WHERE sn=? AND pin=?", (sn, pin))
        q_exec("DELETE FROM device_templates WHERE sn=? AND pin=?", (sn, pin))
        q_exec("DELETE FROM users WHERE sn=? AND pin=?", (sn, pin))


def ep_querydata(sn, q, text):
    """POST /iclock/querydata -> reply to a DATA QUERY command (newer firmware)."""
    tname = (q.get("tablename") or q.get("table") or "").lower()
    lines = nonempty_lines(text)
    if tname in ("attlog", "transaction"):
        new, dup, bad = store_punch_lines(sn, lines, "query")
        return "OK", "querydata %s: %d line(s) -> %d new, %d duplicate, %d unreadable" % (
            tname, len(lines), new, dup, bad)
    if tname in ("user", "userinfo"):
        return "OK", "querydata %s: %d user record(s) kept" % (tname, store_user_lines(sn, lines, bare_ok=True))
    if tname in ("fingertmp", "templatev10", "biodata", "face"):
        found, stored = store_template_lines(sn, lines)
        return "OK", "querydata %s: %d line(s)%s" % (tname, len(lines), template_note(sn, found, stored))
    return "OK", "querydata %s: %d line(s), logged only" % (tname or "?", len(lines))


def queue_command(sn, kind):
    if sn == SIM_SN:
        return False, "The simulator doesn't run commands. Use a real device."
    if not q_one("SELECT sn FROM devices WHERE sn=?", (sn,)):
        return False, "Unknown device"
    today = now().strftime("%Y-%m-%d")
    week = (now() - dt.timedelta(days=6)).strftime("%Y-%m-%d")
    kinds = {
        "pull_today": ("DATA QUERY ATTLOG StartTime=%s 00:00:00\tEndTime=%s 23:59:59" % (today, today),
                       "Pull today's punches"),
        "pull_7d": ("DATA QUERY ATTLOG StartTime=%s 00:00:00\tEndTime=%s 23:59:59" % (week, today),
                    "Pull last 7 days"),
        "pull_all": ("DATA QUERY ATTLOG StartTime=2000-01-01 00:00:00\tEndTime=2099-12-31 23:59:59",
                     "Pull all punches"),
        "users": ("DATA QUERY USERINFO", "List users"),
        "info": ("INFO", "Device info"),
        "check": ("CHECK", "Re-handshake"),
    }
    if kind not in kinds:
        return False, "Unknown command"
    command, lbl = kinds[kind]
    cur = q_exec("INSERT INTO commands(sn, command, label, status, created_at) VALUES(?,?,?, 'pending', ?)",
                 (sn, command, lbl, ts()))
    say("Queued command #%d for %s: %s" % (cur.lastrowid, sn, lbl))
    return True, "Queued. The device picks it up on its next poll (about %d s)." % POLL_DELAY


def sync_capable(sn):
    return bool(sn) and sn != SIM_SN and (ALLOWED_SN is None or sn in ALLOWED_SN) and bool(
        q_one("SELECT sn FROM devices WHERE sn=?", (sn,)))


def action_set_sync(data):
    sn, on = str(data.get("sn", "")), bool(data.get("on"))
    if not sync_capable(sn):
        return False, "Unknown or unapproved device."
    q_exec("UPDATE devices SET sync=? WHERE sn=?", (1 if on else 0, sn))
    say("SYNC %s for %s" % ("ON" if on else "OFF", sn))
    if on:
        queue_inventory(sn, "Sync turned on")
        return True, ("Sync is on for %s. Its user list is read first and not shared; an ID that belongs to "
                      "someone else on a device is never overwritten. New people and enrolled fingerprints "
                      "are shared from now on." % sn)
    return True, "Sync is off for %s. Nothing more is copied to or from it." % sn


def action_add_person(data):
    pin = str(data.get("pin", "")).strip()
    name = clean_field(data.get("name", ""), 40)
    card = str(data.get("card", "")).strip()
    targets = [str(x) for x in (data.get("devices") or [])]
    if not PIN_RE.match(pin):
        return False, "The ID must be 1 to 14 digits."
    if not CARD_RE.match(card):
        return False, "The card number must be digits only."
    targets = [t for t in targets if sync_capable(t)]
    if not targets:
        return False, "Choose at least one device."
    blocked = [(t, id_conflict(t, pin, name)) for t in targets]
    blocked = [(t, why) for t, why in blocked if why]
    targets = [t for t in targets if t not in dict(blocked)]
    if not targets:
        return False, "Not added: %s. Choose another ID." % "; ".join(why for _, why in blocked)
    p = {"pin": pin, "name": name, "card": card, "pri": "0"}
    upsert_person(p, "dashboard")
    reading = []
    for t in targets:
        if not users_known(t):
            queue_inventory(t, "before adding %s" % pin)
            reading.append(t)
        queue_user(t, p, "added on the dashboard")
    say("Person %s (%s) queued for %s" % (pin, name, ", ".join(targets)))
    msg = "Queued for %d device(s)." % len(targets)
    if reading:
        msg += " Reading the user list of %s first, so an existing ID isn't overwritten." % ", ".join(reading)
    if blocked:
        msg += " Skipped: %s." % "; ".join(why for _, why in blocked)
    return True, msg


def action_delete_person(data):
    pin = str(data.get("pin", "")).strip()
    if not pin:
        return False, "No ID given."
    name = person_record(pin).get("name", "")
    # Only where this person is known to be, and only if that ID there is the same person.
    targets = [r["sn"] for r in q_all("SELECT sn FROM devices WHERE sn != ?", (SIM_SN,))
               if sync_capable(r["sn"]) and device_has_person(r["sn"], pin)]
    for t in targets:
        mark_pushed(t, pin, "user")
        queue_cmd(t, "DATA DELETE USERINFO PIN=%s" % clean_field(pin), "Delete person %s" % pin,
                  "user_delete", {"pin": pin, "name": name})
    q_exec("DELETE FROM people WHERE pin=?", (pin,))
    q_exec("DELETE FROM templates WHERE pin=?", (pin,))
    say("Person %s: delete queued for %s" % (pin, ", ".join(targets) or "no device"))
    return True, "Delete queued for %d device(s); the server copy is removed." % len(targets)


def action_copy_all_here(data):
    sn = str(data.get("sn", ""))
    if not device_syncs(sn):
        return False, "Turn Sync on for this device first."
    # Sends everything, even what the server thinks the device has: the device may have been wiped or
    # edited at its own menu. Updates are overwrites, so a repeat is harmless. Skips only what is still queued.
    queued = {(json.loads(c["meta"] or "{}").get("pin"), json.loads(c["meta"] or "{}").get("slot"))
              for c in q_all("SELECT meta FROM commands WHERE sn=? AND kind IN ('user_update','tpl_update') "
                             "AND status='pending'", (sn,))}
    users = tpls = 0
    for p in q_all("SELECT pin, name, card, pri FROM people ORDER BY pin"):
        if (p["pin"], None) not in queued:
            queue_user(sn, p, "copy everyone here")
            users += 1
    for t in q_all("SELECT * FROM templates ORDER BY pin, slot"):
        if (t["pin"], t["slot"]) not in queued:
            queue_template(sn, dict(t, fields=json.loads(t["fields"] or "{}")), "copy everyone here")
            tpls += 1
    queue_inventory(sn, "before copying")      # fresh list: the device may have changed at its own menu
    return True, ("Queued %d person(s) and %d template(s) for %s. An ID that belongs to someone else there "
                  "is skipped." % (users, tpls, sn))


def action_fetch_fingerprints(data):
    sn = str(data.get("sn", ""))
    if not device_syncs(sn):
        return False, "Turn Sync on for this device first (fingerprints are stored only for synced devices)."
    pins = [r["pin"] for r in q_all("SELECT pin FROM users WHERE sn=? ORDER BY pin", (sn,))]
    if not pins:
        queue_cmd(sn, "DATA QUERY USERINFO", "List users (before fetching fingerprints)", "query", {})
        return True, "No user list for this device yet. Asked for it; click Fetch fingerprints again once names appear."
    for pin in pins:
        queue_cmd(sn, "DATA QUERY FINGERTMP PIN=%s" % clean_field(pin), "Fetch fingerprints of %s" % pin, "query", {"pin": pin})
    return True, "Asked %s for the fingerprints of %d person(s)." % (sn, len(pins))


def action_edit_person(data):
    pin = str(data.get("pin", "")).strip()
    name = re.sub(r"[\t\r\n]+", " ", str(data.get("name", ""))).strip()
    card = data.get("card")
    card = None if card is None or str(card).strip() == "" else str(card).strip()
    targets = [str(x) for x in (data.get("devices") or [])]
    if not pin:
        return False, "No ID given."
    if not name:
        return False, "Enter a name."
    if len(name) > NAME_MAX:
        return False, "Names can be at most %d characters on these devices." % NAME_MAX
    if card is not None and not CARD_RE.match(card):
        return False, "The card number must be digits only."
    targets = [t for t in targets if sync_capable(t) and q_one(
        "SELECT 1 x FROM device_people WHERE sn=? AND pin=?", (t, pin))]
    if not targets:
        return False, "Choose at least one device that has this person."
    for t in targets:
        old = (q_one("SELECT name FROM users WHERE sn=? AND pin=?", (t, pin)) or {}).get("name") or ""
        queue_inventory(t, "before editing %s" % pin)       # fresh record: level, card, access group, time zone
        mark_pushed(t, pin, "user")                         # the device's echo of the change isn't copied on
        queue_cmd(t, "(built from the device's own record when sent)", "Change name of %s to %s" % (pin, name),
                  "user_edit", {"pin": pin, "name": name, "old_name": old, "card": card})
    say("Edit of %s queued for %s" % (pin, ", ".join(targets)))
    return True, ("Queued for %s. Each device's own record is read first and sent back with only the "
                  "name%s changed." % (", ".join(targets), " and card" if card is not None else ""))


ACTIONS = {"sync": action_set_sync, "edit-person": action_edit_person, "add-person": action_add_person, "delete-person": action_delete_person,
           "copy-all": action_copy_all_here, "fetch-fp": action_fetch_fingerprints}


# --------------------------------------------------------------------------- dashboard data

# Name for a punch: the same device's user record first, else any device's.
# (Outer columns only in WHERE, so it works on older SQLite such as Debian 12's 3.40.)
NAME_SQL = ("COALESCE((SELECT u.name FROM users u WHERE u.sn = p.sn AND u.pin = p.pin), "
            "(SELECT u.name FROM users u WHERE u.pin = p.pin LIMIT 1)) AS name")

def api_state():
    epoch = time.time()
    devices = q_all("SELECT * FROM devices ORDER BY (sn = ?), last_seen DESC", (SIM_SN,))
    punch_counts = {r["sn"]: r["c"] for r in q_all("SELECT sn, COUNT(*) c FROM punches GROUP BY sn")}
    user_counts = {r["sn"]: r["c"] for r in q_all("SELECT sn, COUNT(*) c FROM users GROUP BY sn")}
    for d in devices:
        d["info"] = json.loads(d.get("info") or "{}")
        d["since"] = int(epoch - d["last_seen_epoch"]) if d.get("last_seen_epoch") else None
        d["online"] = d["since"] is not None and d["since"] <= ONLINE_WINDOW
        d["punches"] = punch_counts.get(d["sn"], 0)
        d["users"] = user_counts.get(d["sn"], 0)
        d["simulator"] = d["sn"] == SIM_SN
        d["approved"] = ALLOWED_SN is None or d["sn"] in ALLOWED_SN
        d["sync"] = bool(d.get("sync"))
        d["user_format"] = d["info"].get("user_format", "")
    punches = q_all("SELECT p.*, " + NAME_SQL + " FROM punches p ORDER BY p.id DESC LIMIT 300")
    for p in punches:
        pt, rt = parse_time(p["punch_time"]), parse_time(p["received_at"])
        p["drift"] = int((rt - pt).total_seconds()) if pt and rt else None
        p["status_label"] = label(STATUS_LABELS, p["status"])
        p["verify_label"] = label(VERIFY_LABELS, p["verify"])
    return {
        "server": {"ips": lan_ips(), "port": ARGS.port, "clock": clock_desc(), "started": STARTED,
                   "server_time": ts(), "db": DB_PATH, "raw_log": RAW_LOG_PATH,
                   "total_punches": q_one("SELECT COUNT(*) c FROM punches")["c"],
                   "approval": ALLOWED_SN is not None,
                   "allow_sn": sorted(ALLOWED_SN) if ALLOWED_SN is not None else None,
                   "dashboard_local": ARGS.dashboard_local, "auth": bool(PASSWORD)},
        "blocked": blocked_list(),
        "devices": devices,
        "punches": punches,
        "requests": q_all("SELECT * FROM requests ORDER BY id DESC LIMIT 80"),
        "commands": [dict(c, command=redact(c["command"])[:300], meta=None)
                     for c in q_all("SELECT * FROM commands ORDER BY id DESC LIMIT 40")],
        "people": people_state(),
    }


def people_state():
    people = q_all("SELECT pin, name, card, pri, source_sn, updated_at FROM people ORDER BY CAST(pin AS INTEGER), pin")
    held, names_there, local_names = {}, {}, {}
    for r in q_all("SELECT u.sn, u.pin, u.name FROM users u"):
        names_there[(r["sn"], r["pin"])] = r["name"] or ""
    pname = {p["pin"]: p["name"] for p in people}
    psrc = {p["pin"]: p["source_sn"] for p in people}
    rows = q_all("SELECT sn, pin, by_sync FROM device_people")
    native = {}
    for r in rows:
        if not r["by_sync"]:
            native[r["pin"]] = native.get(r["pin"], 0) + 1
    for r in rows:
        there = names_there.get((r["sn"], r["pin"]), "")
        same = (r["by_sync"] or (norm_name(there) and norm_name(there) == norm_name(pname.get(r["pin"])))
                or (psrc.get(r["pin"]) == r["sn"] and native.get(r["pin"], 0) <= 1))
        held[(r["sn"], r["pin"])] = "yes" if same else "other:" + (there or "no name")
        if same and norm_name(there) != norm_name(pname.get(r["pin"])):
            local_names[(r["sn"], r["pin"])] = there
    for c in q_all("SELECT sn, meta, status FROM commands WHERE kind IN ('user_update', 'user_delete', 'user_edit') "
                   "AND status IN ('pending', 'sent')"):
        held[(c["sn"], json.loads(c["meta"] or "{}").get("pin"))] = "pending"
    fps = {}
    for r in q_all("SELECT pin, COUNT(*) c FROM templates GROUP BY pin"):
        fps[r["pin"]] = r["c"]
    dev_fps = {}
    for r in q_all("SELECT sn, pin, COUNT(*) c FROM device_templates GROUP BY sn, pin"):
        dev_fps[(r["sn"], r["pin"])] = r["c"]
    sns = [r["sn"] for r in q_all("SELECT sn FROM devices WHERE sn != ? ORDER BY sync DESC, sn", (SIM_SN,))]
    for p in people:
        p["templates"] = fps.get(p["pin"], 0)
        p["on"] = {sn: {"state": held.get((sn, p["pin"]), ""), "templates": dev_fps.get((sn, p["pin"]), 0),
                        "name": local_names.get((sn, p["pin"]))} for sn in sns}
    return people


def blocked_list():
    with BLOCKED_LOCK:
        rows = [{k: v for k, v in b.items() if k not in ("printed", "last_epoch")} for b in BLOCKED.values()]
    return sorted(rows, key=lambda r: r["last"], reverse=True)


def export_csv():
    rows = q_all("SELECT p.*, " + NAME_SQL + " FROM punches p ORDER BY p.punch_time, p.id")
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["received_at", "device_sn", "pin", "name", "punch_time", "status_code", "status",
                "verify_code", "verify", "workcode", "via", "raw_line"])
    for r in rows:
        w.writerow([r["received_at"], r["sn"], r["pin"], r["name"] or "", r["punch_time"], r["status"],
                    STATUS_LABELS.get(r["status"], ""), r["verify"], VERIFY_LABELS.get(r["verify"], ""),
                    r["workcode"], r["via"], r["raw"]])
    return out.getvalue().encode("utf-8-sig")


# --------------------------------------------------------------------------- HTTP

def password_matches(given):
    a = hashlib.sha256(given.encode("utf-8")).digest()
    b = hashlib.sha256(PASSWORD.encode("utf-8")).digest()
    return hmac.compare_digest(a, b)


def login_blocked(ip):
    with AUTH_LOCK:
        recent = [t for t in LOGIN_FAILS.get(ip, []) if time.time() - t < LOGIN_WINDOW]
        LOGIN_FAILS[ip] = recent
        return len(recent) >= LOGIN_MAX_FAILS


def note_login_fail(ip):
    with AUTH_LOCK:
        if len(LOGIN_FAILS) > 1000:
            LOGIN_FAILS.clear()
        LOGIN_FAILS.setdefault(ip, []).append(time.time())


def new_session():
    token = secrets.token_urlsafe(32)
    with AUTH_LOCK:
        t = time.time()
        for k in [k for k, exp in SESSIONS.items() if exp < t]:
            del SESSIONS[k]
        if len(SESSIONS) >= 200:                       # keep memory bounded
            del SESSIONS[min(SESSIONS, key=SESSIONS.get)]
        SESSIONS[token] = t + SESSION_TTL
    return token


def login_page(message=""):
    note = ('<p class="err">%s</p>' % message) if message else ""
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ADMS receiver · Log in</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6fb;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#141a2a}
form{background:#fff;border:1px solid #e2e6ef;border-radius:12px;padding:28px 28px 24px;width:300px;box-shadow:0 1px 3px rgba(20,26,42,.06)}
h1{font-size:17px;margin:0 0 4px}p{margin:0 0 18px;color:#5b6478;font-size:13px}
label{display:block;font-size:12px;font-weight:600;color:#5b6478;margin-bottom:6px}
input{box-sizing:border-box;width:100%%;font:inherit;padding:8px 10px;border:1px solid #c9cfdd;border-radius:8px;margin-bottom:16px}
input:focus{outline:2px solid #8fa6ff;border-color:#8fa6ff}
button{width:100%%;font:inherit;font-weight:600;padding:9px;border:0;border-radius:8px;background:#141a2a;color:#fff;cursor:pointer}
.err{color:#b42318;background:#fef3f2;border:1px solid #fecdca;border-radius:8px;padding:8px 10px;margin:0 0 16px}
</style></head><body>
<form method="post" action="/login">
  <h1>ADMS receiver</h1><p>Enter the dashboard password.</p>%s
  <label for="pw">Password</label>
  <input id="pw" type="password" name="password" autocomplete="current-password" autofocus required>
  <button type="submit">Log in</button>
</form></body></html>""" % note


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):   # we print our own, friendlier log lines
        pass

    def send_response(self, code, message=None):
        # Same as the standard method, except the Date header follows --clock.
        self.send_response_only(code, message)
        self.send_header("Server", "ADMS-POC/1.0")
        date = date_header()
        if date:
            self.send_header("Date", date)

    def reply(self, code, body, ctype="text/plain", headers=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def read_body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks, total = [], 0
            while True:
                size_line = self.rfile.readline()
                if not size_line:
                    break
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    break
                total += size
                if total > MAX_BODY:
                    raise ValueError("body too large")
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(chunks)
        length = to_int(self.headers.get("Content-Length")) or 0
        if length > MAX_BODY:
            raise ValueError("body too large")
        return self.rfile.read(length) if length > 0 else b""

    def real_ip(self):
        ip = self.client_address[0]
        if is_local(ip):            # behind a local reverse proxy
            fwd = self.headers.get("X-Real-IP") or (self.headers.get("X-Forwarded-For") or "").split(",")[-1]
            if fwd.strip():
                return fwd.strip()
        return ip

    def session_token(self):
        try:
            jar = http.cookies.SimpleCookie(self.headers.get("Cookie") or "")
        except http.cookies.CookieError:
            return ""
        return jar[COOKIE_NAME].value if COOKIE_NAME in jar else ""

    def logged_in(self):
        if not PASSWORD:
            return True
        token = self.session_token()
        with AUTH_LOCK:
            exp = SESSIONS.get(token)
            if exp and exp > time.time():
                return True
            SESSIONS.pop(token, None)
        return False

    def cookie(self, value, max_age):
        secure = "; Secure" if (self.headers.get("X-Forwarded-Proto") or "").lower() == "https" else ""
        return "%s=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s" % (COOKIE_NAME, value, max_age, secure)

    def handle_auth(self, method, path, body):
        """Login, logout and the session gate. Returns True when it has replied."""
        html, no_store = "text/html; charset=utf-8", {"Cache-Control": "no-store"}
        if path == "/api/health":
            self.reply(200, '{"ok": true}', "application/json", no_store)
            return True
        if not PASSWORD:
            return False
        if path == "/login":
            if method != "POST":
                if self.logged_in():
                    self.reply(303, "", headers={"Location": "/"})
                else:
                    self.reply(200, login_page(), html, no_store)
                return True
            ip = self.real_ip()
            if login_blocked(ip):
                self.reply(429, login_page("Too many wrong attempts. Try again in 15 minutes."), html, no_store)
                return True
            form = parse_qs(body.decode("utf-8", "replace"))
            if password_matches((form.get("password") or [""])[0]):
                with AUTH_LOCK:
                    LOGIN_FAILS.pop(ip, None)
                say("Dashboard login from %s" % ip)
                self.reply(303, "", headers={"Location": "/", "Set-Cookie": self.cookie(new_session(), SESSION_TTL),
                                             "Cache-Control": "no-store"})
                return True
            note_login_fail(ip)
            say("Dashboard login FAILED from %s" % ip)
            time.sleep(1)                       # slows down guessing
            self.reply(401, login_page("Wrong password."), html, no_store)
            return True
        if path == "/logout":
            with AUTH_LOCK:
                SESSIONS.pop(self.session_token(), None)
            self.reply(303, "", headers={"Location": "/login", "Set-Cookie": self.cookie("", 0)})
            return True
        if path == "/favicon.ico" or self.logged_in():
            return False
        if path.startswith("/api/"):
            self.reply(401, json.dumps({"ok": False, "login": True, "message": "Please log in again."}),
                       "application/json", no_store)
        else:
            self.reply(303, "", headers={"Location": "/login"})
        return True

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        try:
            body = self.read_body() if method == "POST" else b""
        except ValueError:
            return self.reply(413, "Too large")
        parts = urlsplit(self.path)
        q = {k.lower(): v[-1] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        path_l = (parts.path.rstrip("/") or "/").lower()
        if path_l == "/iclock" or path_l.startswith("/iclock/"):
            self.handle_device(method, path_l[len("/iclock"):] or "/", q, body)
        else:
            self.handle_dashboard(method, parts.path.rstrip("/") or "/", q, body)

    # ---- device side
    def handle_device(self, method, endpoint, q, body):
        ip = self.client_address[0]
        if is_local(ip):    # behind a local reverse proxy (Apache/nginx): use the device's own IP
            real_ip = (self.headers.get("X-Real-IP") or "").strip()
            if not real_ip:
                # the proxy appends the real client address last, so take the last entry
                hops = [h.strip() for h in (self.headers.get("X-Forwarded-For") or "").split(",") if h.strip()]
                real_ip = hops[-1] if hops else ""
            if real_ip:
                ip = real_ip
        sn = (q.get("sn") or "").strip()
        text = body.decode("utf-8", errors="replace")
        endpoint = endpoint.replace(".aspx", "")
        if not sn_allowed(sn, ip):
            # Answer like an idle server so the device doesn't retry hard, but store nothing.
            note_blocked(sn, ip, "%s %s" % (method, self.path))
            return self.reply(200, "OK")
        reply, summary = "OK", ""
        try:
            if sn:
                touch_device(sn, ip)
            if endpoint == "/cdata" and method == "GET":
                reply, summary = ep_handshake(sn, q)
            elif endpoint == "/cdata":
                reply, summary = ep_upload(sn, q, body, text)
            elif endpoint == "/getrequest":
                reply, summary = ep_poll(sn, q)
            elif endpoint == "/devicecmd":
                reply, summary = ep_command_result(sn, text)
            elif endpoint == "/querydata":
                reply, summary = ep_querydata(sn, q, text)
            elif endpoint == "/registry":                    # Push 3.x (experimental)
                reply = "RegistryCode=%s" % REGISTRY.setdefault(sn, uuid.uuid4().hex[:10].upper())
                summary = "Push 3.x registration (experimental support)"
            elif endpoint == "/push":                        # Push 3.x (experimental)
                reply = "\n".join([
                    "ServerVersion=3.1.2", "ServerName=ADMS-POC", "PushVersion=3.0.1",
                    "ErrorDelay=30", "RequestDelay=%d" % POLL_DELAY, "TransTimes=00:00\t14:00",
                    "TransInterval=1", "TransTables=User\tTransaction", "Realtime=1",
                    "SessionID=%s" % uuid.uuid4().hex, "TimeoutSec=10"]) + "\n"
                summary = "Push 3.x config (experimental support)"
            elif endpoint == "/ping":
                summary = "Ping"
            else:
                summary = "Endpoint not handled yet (logged, answered OK)"
        except Exception as exc:   # never send an error to the device: it would retry the same data forever
            reply, summary = "OK", "ERROR while processing (answered OK, request kept in raw log): %r" % exc
        self.log_device_request(ip, method, sn, body, reply, summary)
        self.reply(200, reply)

    def log_device_request(self, ip, method, sn, body, reply, summary):
        t = ts()
        if summary is None:   # idle poll: one compact line in the raw log, nothing in the dashboard feed
            write_raw("%s | %s | %s %s -> %s (idle poll)\n" % (t, ip, method, self.path, reply.strip()))
            return
        headers = " | ".join("%s: %s" % (k, self.headers.get(k)) for k in
                             ("Host", "User-Agent", "Content-Type", "Content-Length", "Transfer-Encoding")
                             if self.headers.get(k))
        write_raw("===== %s | %s | %s %s\n%s\n--- body (%d bytes) ---\n%s\n--- reply ---\n%s\n--- note ---\n%s\n\n" % (
            t, ip, method, self.path, headers, len(body), redact(body_preview(body, 65536)),
            reply.rstrip(), summary))
        with DB_LOCK:
            DB.execute("INSERT INTO requests(ts, ip, method, target, sn, body_len, body_preview, summary, reply) "
                       "VALUES(?,?,?,?,?,?,?,?,?)",
                       (t, ip, method, self.path, sn, len(body), redact(body_preview(body, 4000)), summary, reply))
            DB.execute("DELETE FROM requests WHERE id <= (SELECT MAX(id) - 2000 FROM requests)")
            DB.commit()
        say("%s %s %s | %s" % (ip, method, self.path[:110], summary))

    # ---- dashboard side
    def handle_dashboard(self, method, path, q, body):
        if ARGS.dashboard_local and not is_local(self.client_address[0]):
            return self.reply(404, "Not found")
        if self.handle_auth(method, path, body):
            return
        json_type = "application/json"
        no_store = {"Cache-Control": "no-store"}
        if method == "GET" and path in ("/", "/index.html"):
            return self.reply(200, DASHBOARD_HTML, "text/html; charset=utf-8", no_store)
        if method == "GET" and path == "/api/state":
            return self.reply(200, json.dumps(api_state()), json_type, no_store)
        if method == "POST" and path == "/api/command":
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except ValueError:
                data = {}
            ok, msg = queue_command(str(data.get("sn", "")), str(data.get("kind", "")))
            return self.reply(200 if ok else 400, json.dumps({"ok": ok, "message": msg}), json_type)
        if method == "POST" and path in ("/api/allow", "/api/revoke"):
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except ValueError:
                data = {}
            act = approve_device if path == "/api/allow" else revoke_device
            ok, msg = act(str(data.get("sn", "")).strip())
            return self.reply(200 if ok else 400, json.dumps({"ok": ok, "message": msg}), json_type)
        if method == "POST" and path.startswith("/api/") and path[5:] in ACTIONS:
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except ValueError:
                data = {}
            ok, msg = ACTIONS[path[5:]](data if isinstance(data, dict) else {})
            return self.reply(200 if ok else 400, json.dumps({"ok": ok, "message": msg}), json_type)
        if method == "POST" and path == "/api/clear-sim":
            with DB_LOCK:
                for table in ("punches", "users", "commands", "requests", "devices"):
                    DB.execute("DELETE FROM %s WHERE sn=?" % table, (SIM_SN,))
                DB.commit()
            return self.reply(200, json.dumps({"ok": True}), json_type)
        if method == "GET" and path == "/export.csv":
            name = "punches_%s.csv" % now().strftime("%Y%m%d_%H%M")
            return self.reply(200, export_csv(), "text/csv; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="%s"' % name})
        if path == "/favicon.ico":
            return self.reply(204, b"")
        return self.reply(404, "Not found")


# --------------------------------------------------------------------------- dashboard page

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ADMS POC Receiver</title>
<style>
:root{--bg:#f4f5f8;--card:#fff;--ink:#1b2130;--mute:#677086;--line:#e3e6ee;--ok:#12724a;--okbg:#e4f4ec;
--bad:#b42318;--badbg:#fde8e6;--warn:#8a5300;--warnbg:#fff2d6;--pri:#2f55e4;--pribg:#eaf0ff}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#141a2a;color:#fff;padding:12px 24px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;position:sticky;top:0;z-index:5}
header h1{font-size:15px;margin:0 8px 0 0;font-weight:650;letter-spacing:.2px}
.sp{flex:1}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;background:rgba(255,255,255,.12);color:#dfe5f5}
.pill.ok{background:var(--okbg);color:var(--ok)}.pill.bad{background:var(--badbg);color:var(--bad)}
.pill.warn{background:var(--warnbg);color:var(--warn)}
.dot{width:8px;height:8px;border-radius:50%;background:currentColor;display:inline-block}
main{max-width:1320px;margin:0 auto;padding:18px 24px 40px;display:grid;gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.card>h2{font-size:13.5px;margin:0;padding:11px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px}
.count{color:var(--mute);font-weight:500}
.scroll{overflow:auto;max-height:560px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:7px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:11.5px;color:var(--mute);font-weight:600;background:#fafbfd;position:sticky;top:0;z-index:1;white-space:nowrap}
tr:last-child td{border-bottom:0}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px}
.mute{color:var(--mute)}.nowrap{white-space:nowrap}
.rawcell{max-width:280px;word-break:break-all}
.tag{display:inline-block;padding:1px 8px;border-radius:6px;font-size:12px;font-weight:600;white-space:nowrap}
.tag.ok{background:var(--okbg);color:var(--ok)}.tag.bad{background:var(--badbg);color:var(--bad)}
.tag.warn{background:var(--warnbg);color:var(--warn)}.tag.grey{background:#eef0f4;color:#4b5468}.tag.pri{background:var(--pribg);color:var(--pri)}
button,.btn{font:inherit;font-size:12.5px;font-weight:600;border:1px solid #c9cfdd;background:#fff;color:var(--ink);border-radius:7px;padding:4px 10px;cursor:pointer;text-decoration:none;white-space:nowrap}
button:hover,.btn:hover{border-color:var(--pri);color:var(--pri)}
button.quiet{color:var(--mute);border-color:var(--line)}
button.on{background:var(--okbg);color:var(--ok);border-color:#9fd3b8}
.form{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end}
.form label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--mute);font-weight:600}
.form input[type=text]{font:inherit;font-size:13px;padding:5px 8px;border:1px solid #c9cfdd;border-radius:7px;min-width:140px}
.devpick{display:flex;gap:10px;flex-wrap:wrap;font-size:12.5px;color:var(--ink);font-weight:500}
.devpick label{flex-direction:row;align-items:center;gap:5px;color:var(--ink);font-weight:500}
.cellnote{font-size:11.5px;color:var(--mute)}
header button{border-color:#3a4562;background:#222b42;color:#fff}
header button:hover{border-color:#8fa6ff;color:#fff}
.acts{display:flex;gap:6px;flex-wrap:wrap}
.empty{padding:16px;color:var(--mute)}
.setup{padding:12px 16px 14px}
.setup ol{margin:4px 0 8px;padding-left:20px}.setup li{margin:4px 0}
.kv{display:inline-block;background:#f2f4f9;border:1px solid var(--line);border-radius:6px;padding:1px 7px;margin:2px 4px 2px 0;font-size:12.5px}
.kv b{font-family:ui-monospace,Consolas,monospace}
.note{font-size:12.5px;color:var(--mute);margin:6px 0 0}
details summary{cursor:pointer;color:var(--pri);font-size:12.5px}
pre{white-space:pre-wrap;word-break:break-all;background:#101626;color:#dfe6f5;padding:9px 10px;border-radius:6px;margin:6px 0 2px;font-size:12px;max-height:260px;overflow:auto}
.grid2{display:grid;grid-template-columns:1.6fr 1fr;gap:16px}
@media (max-width:1000px){.grid2{grid-template-columns:1fr}}
.flash td{animation:flash 3s ease-out}
@keyframes flash{from{background:#fff1a8}to{background:transparent}}
#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#141a2a;color:#fff;padding:9px 16px;border-radius:8px;font-size:13px;opacity:0;transition:opacity .2s;pointer-events:none}
#toast.show{opacity:1}
</style></head>
<body>
<header>
  <h1>ADMS POC Receiver</h1>
  <span id="conn" class="pill">Connecting…</span>
  <span id="clock" class="pill"></span>
  <span id="guard" class="pill"></span>
  <span class="sp"></span>
  <button id="simBtn" title="Sends a fake punch through the same endpoint the device uses">Send test punch</button>
  <button id="simClr">Remove test data</button>
  <form method="post" action="/logout" id="logout" style="display:none;margin:0"><button type="submit">Log out</button></form>
</header>
<main>
  <section class="card"><h2>Device setup</h2><div class="setup" id="setup"></div></section>
  <section class="card"><h2>Devices <span class="count" id="devCount"></span></h2><div id="devices"></div></section>
  <section class="card"><h2>People and fingerprints <span class="count" id="peopleCount"></span><span class="sp"></span>
    <button data-act="toggle-add">Add person</button></h2>
    <div id="addPerson" class="setup" style="display:none"></div>
    <p class="note" id="syncNote" style="padding:10px 16px 0;margin:0"></p>
    <div class="scroll" id="people"></div></section>
  <section class="card" id="blockedCard" style="display:none"><h2>Blocked serials <span class="count">(not approved yet; nothing stored)</span></h2><div id="blocked"></div></section>
  <section class="card"><h2>Punches <span class="count" id="punchCount"></span><span class="sp"></span>
    <a class="btn" href="/export.csv">Export CSV</a></h2><div class="scroll" id="punches"></div></section>
  <div class="grid2">
    <section class="card"><h2>Device requests <span class="count">(raw, newest first; idle polls hidden)</span></h2><div class="scroll" id="reqs"></div></section>
    <section class="card"><h2>Commands sent to device</h2><div class="scroll" id="cmds"></div></section>
  </div>
</main>
<div id="toast"></div>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let seen=new Set(), firstLoad=true, lastReq=-1, lastCmd='', lastPunch='', state=null;

function toast(msg){const t=$('toast');t.textContent=msg;t.classList.add('show');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('show'),3200)}
function dur(s){s=Math.abs(s);const h=Math.floor(s/3600),m=Math.floor(s%3600/60),x=s%60;return h?`${h}h ${m}m`:m?`${m}m ${x}s`:`${x}s`}
function ago(s){return s==null?'never':s<5?'just now':dur(s)+' ago'}
function plural(n,one,many){return n+' '+(n===1?one:many)}
function pick(info,...ends){for(const k of Object.keys(info||{})){const l=k.toLowerCase();if(ends.some(e=>l.endsWith(e)))return info[k]}return ''}

function clockCell(p){
  if(p.via!=='push'||p.drift==null) return '<span class="mute">—</span>';
  const d=p.drift;
  if(d<-120) return `<span class="tag bad" title="The device time is later than this computer's time">Device clock ahead by ${dur(d)}</span>`;
  if(d<=300) return `<span class="tag ok">Live · ${d<0?'−':'+'}${dur(d)}</span>`;
  return `<span class="tag grey" title="Stored on the device and sent later, or the device clock is behind">Arrived ${dur(d)} after punch</span>`;
}
function statusTag(p){
  const c=p.status, cls=c===0?'ok':c===1?'pri':c==null?'grey':'warn';
  return `<span class="tag ${cls}">${esc(p.status_label)}</span>`;
}

function renderSetup(s){
  const real=s.devices.filter(d=>!d.simulator);
  const addr=s.server.ips.map(ip=>`<b>${esc(ip)}</b>`).join(' or ');
  const line=`<span class="kv">Server address ${addr}</span><span class="kv">Server port <b>${esc(s.server.port)}</b></span>`+
    `<span class="kv">Domain name <b>OFF</b></span><span class="kv">Proxy <b>OFF</b></span><span class="kv">HTTPS <b>OFF</b></span>`;
  if(real.length){
    $('setup').innerHTML=`<div>Device connected. Settings in use: ${line}</div>`;
    return;
  }
  $('setup').innerHTML=`<ol>
    <li>Connect the device and this computer to the <b>same network</b>.</li>
    <li>On the device, open <b>Menu → Comm. → Cloud Server Setting</b> (some models call it <b>ADMS</b> or <b>Web Server Setting</b>).
      If it's linked to other attendance software, note down the current values first so you can restore them.</li>
    <li>Enter: ${line}
      <div class="note">If the device reaches this server over the internet (port forwarding), enter your public IP or domain and the forwarded port instead.</div></li>
    <li>Save (restart the device if it asks). A cloud or globe icon on the device's status bar means it connected, and it appears under <b>Devices</b> below.</li>
    <li>Punch on the device. It shows up under <b>Punches</b> within a few seconds.</li></ol>
    <p class="note">Nothing yet? Allow Python through the Windows/macOS firewall for private networks, and check the device's own IP and gateway under Comm. → Ethernet.
    You can check this page works without a device by using <b>Send test punch</b> at the top.</p>`;
}

function renderDevices(s){
  $('devCount').textContent=`(${s.devices.length})`;
  if(!s.devices.length){$('devices').innerHTML='<div class="empty">No device has contacted this server yet.</div>';return}
  const rows=s.devices.map(d=>{
    const model=pick(d.info,'devicename')||pick(d.info,'poll.info').split(',')[0]||'';
    const fw=pick(d.info,'fwversion','firmver','firmware');
    const infoRows=Object.keys(d.info).sort().map(k=>`${esc(k)} = ${esc(d.info[k])}`).join('\n');
    const sn=esc(d.sn), approval=s.server.approval;
    const gate=!approval||d.simulator?'':(d.approved
      ?`<button class="quiet" data-act="revoke" data-sn="${sn}" title="Stop accepting data from this device">Remove</button>`
      :`<span class="tag bad">Not approved</span> <button data-act="allow" data-sn="${sn}">Allow</button>`);
    const syncs=d.simulator||!d.approved?'':`<button class="${d.sync?'on':''}" data-act="sync" data-sn="${sn}" data-on="${d.sync?0:1}" title="Synced devices share people and fingerprints">Sync: ${d.sync?'On':'Off'}</button>`+
      (d.sync?`<button data-act="copy-all" data-sn="${sn}" title="Send every person and fingerprint the server knows to this device">Copy everyone here</button>
      <button data-act="fetch-fp" data-sn="${sn}" title="Ask this device for the fingerprints of its users">Fetch fingerprints</button>`:'');
    const acts=d.simulator?'<span class="mute">Test data only</span>':`<div class="acts">
      <button data-act="cmd" data-kind="pull_today" data-sn="${sn}">Pull today</button>
      <button data-act="cmd" data-kind="pull_7d" data-sn="${sn}">Pull 7 days</button>
      <button data-act="cmd" data-kind="pull_all" data-sn="${sn}">Pull all</button>
      <button data-act="cmd" data-kind="users" data-sn="${sn}">List users</button>
      <button data-act="cmd" data-kind="info" data-sn="${sn}">Device info</button>
      <button data-act="cmd" data-kind="check" data-sn="${sn}" title="Ask the device to fetch its settings again">Re-handshake</button>${syncs}${gate}</div>`;
    return `<tr><td class="mono">${esc(d.sn)}${d.simulator?' <span class="tag grey">simulator</span>':''}${d.sync?' <span class="tag ok">sync</span>':''}${d.user_format?`<div class="cellnote">user layout: ${esc(d.user_format)}</div>`:''}</td>
      <td>${d.online?'<span class="tag ok">Online</span>':'<span class="tag bad">Offline</span>'}<div class="mute" style="font-size:12px">${esc(ago(d.since))}</div></td>
      <td class="mono">${esc(d.ip)}</td>
      <td>${esc(model)||'<span class="mute">—</span>'}${fw?`<div class="mute" style="font-size:12px">${esc(fw)}</div>`:''}</td>
      <td class="mono">${esc(d.push_ver)||'—'}</td>
      <td class="nowrap">${plural(d.punches,'punch','punches')}<div class="mute" style="font-size:12px">${plural(d.users,'user','users')} known · ${plural(d.handshakes,'handshake','handshakes')}</div></td>
      <td>${acts}${infoRows?`<details><summary>Everything the device reported</summary><pre>${infoRows}</pre></details>`:''}</td></tr>`;
  }).join('');
  $('devices').innerHTML=`<table><thead><tr><th>Serial (SN)</th><th>Status</th><th>IP</th><th>Model / firmware</th><th>Push ver</th><th>Data</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function renderPunches(s){
  $('punchCount').textContent=`(${s.server.total_punches} total${s.server.total_punches>s.punches.length?`, latest ${s.punches.length} shown`:''})`;
  const sig=s.punches.length+':'+(s.punches[0]?s.punches[0].id:0)+':'+s.punches.map(p=>p.name||'').join('').length;
  if(sig===lastPunch) return; lastPunch=sig;
  if(!s.punches.length){$('punches').innerHTML='<div class="empty">No punches yet.</div>';return}
  const rows=s.punches.map(p=>{
    const isNew=!firstLoad&&!seen.has(p.id); seen.add(p.id);
    return `<tr class="${isNew?'flash':''}">
      <td class="mono nowrap">${esc(p.punch_time)}</td>
      <td class="mono">${esc(p.pin)}</td><td>${esc(p.name)||'<span class="mute">—</span>'}</td>
      <td>${statusTag(p)}</td><td class="nowrap">${esc(p.verify_label)}</td>
      <td class="mono">${esc(p.sn)}</td>
      <td class="nowrap">${esc(p.received_at)} <span class="tag grey">${esc(p.via)}</span></td>
      <td>${clockCell(p)}</td>
      <td class="mono mute rawcell" title="Exactly what the device sent">${esc(p.raw).replace(/\t/g,'<span style="color:#c3c9d6">→</span>')}</td></tr>`;
  }).join('');
  firstLoad=false;
  $('punches').innerHTML=`<table><thead><tr><th>Punch time (device)</th><th>PIN</th><th>Name</th><th>Status</th><th>Verified by</th><th>Device</th><th>Received</th><th>Clock check</th><th>Raw line</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function renderReqs(s){
  const top=s.requests.length?s.requests[0].id:0;
  if(top===lastReq) return; lastReq=top;
  const open=new Set([...document.querySelectorAll('#reqs details[open]')].map(d=>d.dataset.id));
  if(!s.requests.length){$('reqs').innerHTML='<div class="empty">Nothing received yet.</div>';return}
  $('reqs').innerHTML='<table><tbody>'+s.requests.map(r=>`<tr><td class="mono nowrap mute">${esc(r.ts.slice(11))}</td>
    <td><div><span class="tag ${r.method==='POST'?'pri':'grey'}">${esc(r.method)}</span> <span class="mono">${esc(r.target)}</span></div>
    <div style="margin-top:3px">${esc(r.summary)}</div>
    <details data-id="${r.id}" ${open.has(String(r.id))?'open':''}><summary>Body (${r.body_len} bytes) and reply</summary>
    <pre>${esc(r.body_preview)||'(empty body)'}</pre><div class="mute" style="font-size:12px;margin-top:4px">Reply sent to device:</div><pre>${esc(r.reply)}</pre></details></td></tr>`).join('')+'</tbody></table>';
}

function renderCmds(s){
  const sig=JSON.stringify(s.commands.map(c=>[c.id,c.status]));
  if(sig===lastCmd) return; lastCmd=sig;
  if(!s.commands.length){$('cmds').innerHTML='<div class="empty">No commands yet. Use the buttons next to a device.</div>';return}
  $('cmds').innerHTML='<table><thead><tr><th>#</th><th>Command</th><th>Status</th></tr></thead><tbody>'+s.commands.map(c=>{
    const cls=c.status==='done'?'ok':c.status.startsWith('failed')?'bad':c.status==='sent'?'pri':c.status==='skipped'?'grey':'warn';
    return `<tr><td class="mono">${c.id}</td><td>${esc(c.label)}<div class="mono mute" style="font-size:11.5px">${esc(c.sn)} · ${esc(c.command)}</div>
      ${c.result?`<details><summary>Device reply</summary><pre>${esc(c.result)}</pre></details>`:''}</td>
      <td><span class="tag ${cls}">${esc(c.status)}</span><div class="mute" style="font-size:11.5px">${esc((c.done_at||c.sent_at||c.created_at||'').slice(11))}</div></td></tr>`}).join('')+'</tbody></table>';
}

function renderGuard(s){
  const g=$('guard');
  if(s.server.approval){const n=s.server.allow_sn.length;g.className='pill ok';g.textContent=`Approval on · ${n} ${n===1?'device':'devices'} allowed`;g.title='Allowed: '+(s.server.allow_sn.join(', ')||'none yet')}
  else{g.className='pill warn';g.textContent='Open: any device accepted';g.title='Start with --require-approval before exposing this server to the internet'}
  const b=s.blocked||[];
  $('blockedCard').style.display=b.length?'':'none';
  if(!b.length) return;
  $('blocked').innerHTML='<table><thead><tr><th>Serial</th><th>From IP</th><th>Attempts</th><th>Last seen</th><th>Last request</th><th></th></tr></thead><tbody>'+
    b.map(r=>`<tr><td class="mono">${esc(r.sn)}</td><td class="mono">${esc(r.ip)}</td><td>${esc(r.count)}</td><td class="mono nowrap">${esc(r.last)}</td><td class="mono mute rawcell">${esc(r.target)}</td>
      <td>${/^[A-Za-z0-9_.-]{1,64}$/.test(r.sn)?`<button data-act="allow" data-sn="${esc(r.sn)}">Allow</button>`:'<span class="mute" title="Not a valid device serial">—</span>'}</td></tr>`).join('')+
    '</tbody></table><p class="note" style="padding:0 16px 12px">Click <b>Allow</b> for your own devices only. The device is accepted on its next contact (usually within a minute), and it is asked to fetch its settings again automatically.</p>';
}

let lastPeople='';
function devicesForPeople(s){return s.devices.filter(d=>!d.simulator&&d.approved)}
function renderPeople(s){
  const devs=devicesForPeople(s), synced=devs.filter(d=>d.sync);
  $('peopleCount').textContent=`(${s.people.length})`;
  $('syncNote').innerHTML=synced.length
    ?`Sync is on for <b>${synced.length}</b> ${synced.length===1?'device':'devices'} (${synced.map(d=>esc(d.sn)).join(', ')}). A person or fingerprint added on one is copied to the others.`
    :'Turn <b>Sync</b> on in the Devices table for the doors that should share people and fingerprints.';
  const sig=JSON.stringify([s.people,devs.map(d=>[d.sn,d.sync])]);
  if(sig===lastPeople) return; lastPeople=sig;
  if(!s.people.length){$('people').innerHTML='<div class="empty">No people yet. Use <b>Add person</b>, or turn Sync on for a device and enroll someone on it.</div>';return}
  const head=devs.map(d=>`<th class="mono">${esc(d.sn)}${d.sync?' <span class="tag ok">sync</span>':''}</th>`).join('');
  const rows=s.people.map(p=>{
    const cells=devs.map(d=>{const o=p.on[d.sn]||{};
      if((o.state||'').startsWith('other:')) return `<td><span class="tag bad" title="This ID on ${esc(d.sn)} is ${esc(o.state.slice(6))}. Sync never overwrites it.">different person</span><div class="cellnote">${esc(o.state.slice(6))}</div></td>`;
      return `<td>${o.state==='yes'?`<span class="tag ok">on device</span>${o.name?`<div class="cellnote">named “${esc(o.name)}” here</div>`:''}${o.templates?`<div class="cellnote">${plural(o.templates,'template','templates')}</div>`:''}`:o.state==='pending'?'<span class="tag warn">pending</span>':'<span class="mute">—</span>'}</td>`}).join('');
    return `<tr><td class="mono">${esc(p.pin)}</td><td>${esc(p.name)||'<span class="mute">—</span>'}</td><td class="mono">${esc(p.card)||'<span class="mute">—</span>'}</td>
      <td>${p.templates?plural(p.templates,'template','templates'):'<span class="mute">none</span>'}</td>${cells}
      <td class="nowrap"><button data-act="edit-person" data-pin="${esc(p.pin)}">Edit</button>
        <button class="quiet" data-act="delete-person" data-pin="${esc(p.pin)}">Delete</button></td></tr>`}).join('');
  $('people').innerHTML=`<table><thead><tr><th>ID (PIN)</th><th>Name</th><th>Card</th><th>Fingerprints on server</th>${head}<th></th></tr></thead><tbody>${rows}</tbody></table>`;
}
function openAddForm(){
  const box=$('addPerson');
  if(box.style.display!=='none'&&$('apPin')){box.style.display='none';return}
  const devs=state?devicesForPeople(state):[];
  box.innerHTML=`<div class="form">
    <label>ID (PIN)<input type="text" id="apPin" inputmode="numeric" placeholder="e.g. 9001"></label>
    <label>Name<input type="text" id="apName" placeholder="e.g. Test User"></label>
    <label>Card (optional)<input type="text" id="apCard" inputmode="numeric"></label>
    <label>Add to<div class="devpick">${devs.length?devs.map(d=>`<label><input type="checkbox" class="apDev" value="${esc(d.sn)}" ${d.sync?'checked':''}>${esc(d.sn)}</label>`).join(''):'<span class="mute">No approved devices yet</span>'}</div></label>
    <button data-act="submit-add">Add person</button></div>
    <p class="note">The person is created on each chosen device on its next poll. Enroll their fingerprint on any synced device and it is copied to the other synced devices.</p>`;
  box.style.display='';
}
function openEditForm(pin){
  const p=(state.people||[]).find(x=>x.pin===pin); if(!p) return;
  const box=$('addPerson');
  const devs=devicesForPeople(state).filter(d=>(p.on[d.sn]||{}).state==='yes');
  box.innerHTML=`<div class="form" data-pin="${esc(pin)}">
    <label>ID (PIN)<input type="text" value="${esc(pin)}" disabled></label>
    <label>Name (max 24)<input type="text" id="epName" maxlength="24" value="${esc(p.name||'')}"></label>
    <label>Card (blank = keep)<input type="text" id="epCard" inputmode="numeric" placeholder="keep current"></label>
    <label>Change on<div class="devpick">${devs.length?devs.map(d=>`<label><input type="checkbox" class="epDev" value="${esc(d.sn)}">${esc(d.sn)}${(p.on[d.sn]||{}).name?` <span class="mute">(“${esc(p.on[d.sn].name)}”)</span>`:''}</label>`).join(''):'<span class="mute">This person is on no approved device</span>'}</div></label>
    <button data-act="submit-edit">Save name</button> <button class="quiet" data-act="close-form">Cancel</button></div>
    <p class="note">Tick the devices to change. Each device's own record is read first and sent back with only the name (and card, if you enter one) changed: admin level, door access group and time zone stay as they are.</p>`;
  box.style.display=''; box.scrollIntoView({block:'nearest'}); $('epName').focus();
}
async function submitEdit(){
  const form=document.querySelector('#addPerson .form'), pin=form.dataset.pin;
  const devices=[...document.querySelectorAll('.epDev:checked')].map(x=>x.value);
  const name=$('epName').value.trim();
  if(!devices.length){toast('Tick at least one device');return}
  if(!confirm(`Change the name of ${pin} to “${name}” on ${devices.join(', ')}?`)) return;
  const j=await post('/api/edit-person',{pin,name,card:$('epCard').value.trim(),devices});
  if(j&&j.ok) $('addPerson').style.display='none';
}
async function submitAdd(){
  const devices=[...document.querySelectorAll('.apDev:checked')].map(x=>x.value);
  const j=await post('/api/add-person',{pin:$('apPin').value.trim(),name:$('apName').value.trim(),card:$('apCard').value.trim(),devices});
  if(j&&j.ok) $('addPerson').style.display='none';
}

function render(s){
  state=s;
  renderGuard(s);
  $('conn').className='pill ok'; $('conn').innerHTML=`<span class="dot"></span>Listening on port ${esc(s.server.port)}`;
  $('clock').textContent='Clock mode: '+s.server.clock.split(' (')[0];
  $('clock').title=s.server.clock;
  renderSetup(s); renderDevices(s); renderPeople(s); renderPunches(s); renderReqs(s); renderCmds(s);
}

async function load(){
  try{const r=await fetch('/api/state',{cache:'no-store'}); if(r.status===401){location.href='/login';return}
    const s=await r.json(); $('logout').style.display=s.server.auth?'':'none'; render(s)}
  catch(e){$('conn').className='pill bad';$('conn').textContent='Server not reachable — is adms_poc.py still running?'}
}
async function post(url,data){
  const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  if(r.status===401){location.href='/login';return {}}
  const j=await r.json(); toast(j.message); lastCmd=''; lastPeople=''; load(); return j;
}
document.addEventListener('click',e=>{
  const b=e.target.closest('button[data-act]'); if(!b) return;
  const sn=b.dataset.sn, act=b.dataset.act;
  const shareWarn=()=>{const d=(state.devices||[]).find(x=>x.sn===sn), others=(state.devices||[]).filter(x=>x.sync&&x.sn!==sn);
    return !(d&&d.sync&&others.length)||confirm('Sync is on: EVERY person'+(act==='fetch-fp'?' and fingerprint':'')+' on '+sn+' will be copied to '+others.map(x=>x.sn).join(', ')+'.\n\nContinue?')};
  if(act==='cmd'){ if(b.dataset.kind!=='users'||shareWarn()) post('/api/command',{sn,kind:b.dataset.kind}); }
  else if(act==='allow') post('/api/allow',{sn});
  else if(act==='revoke'&&confirm('Stop accepting data from '+sn+'? Punches already stored are kept.')) post('/api/revoke',{sn});
  else if(act==='sync') post('/api/sync',{sn,on:b.dataset.on==='1'});
  else if(act==='copy-all'&&confirm('Send every person and fingerprint the server knows to '+sn+'?')) post('/api/copy-all',{sn});
  else if(act==='fetch-fp'){ if(shareWarn()) post('/api/fetch-fp',{sn}); }
  else if(act==='delete-person'&&confirm('Delete person '+b.dataset.pin+' from every device? Their fingerprints are removed from the devices too.')) post('/api/delete-person',{pin:b.dataset.pin});
  else if(act==='toggle-add') openAddForm();
  else if(act==='edit-person') openEditForm(b.dataset.pin);
  else if(act==='close-form') $('addPerson').style.display='none';
  else if(act==='submit-edit') submitEdit();
  else if(act==='submit-add') submitAdd();
});
const pad=n=>String(n).padStart(2,'0');
$('simBtn').onclick=async()=>{
  const sn='POC-SIMULATOR', d=new Date();
  const t=`${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  await fetch(`/iclock/cdata?SN=${sn}&options=all&pushver=2.4.1`);
  const pin=String(1001+Math.floor(Math.random()*4)), status=Math.random()<.5?0:1;
  await fetch(`/iclock/cdata?SN=${sn}&table=ATTLOG&Stamp=9999`,{method:'POST',headers:{'Content-Type':'text/plain'},body:`${pin}\t${t}\t${status}\t1\t0\t0\t0\n`});
  toast('Test punch sent for PIN '+pin); load();
};
$('simClr').onclick=async()=>{await fetch('/api/clear-sim',{method:'POST'});lastPunch='';lastReq=-1;lastCmd='';toast('Test data removed');load()};
load(); setInterval(load,2000);
</script>
</body></html>
"""


# --------------------------------------------------------------------------- main

def main():
    global ARGS, STARTED, ALLOWED_SN, PASSWORD
    ap = argparse.ArgumentParser(description="ADMS (ZKTeco/eSSL push) POC receiver with a live dashboard.")
    ap.add_argument("--port", type=int, default=8081, help="port to listen on (default 8081)")
    ap.add_argument("--host", default="0.0.0.0", help="address to listen on (default: all interfaces)")
    ap.add_argument("--clock", choices=("keep", "utc", "shift"), default="keep",
                    help="how to handle the device clock (default keep; see the top of this file)")
    ap.add_argument("--device-tz", type=float, default=8.0, help="UTC offset the firmware assumes (shift mode)")
    ap.add_argument("--local-tz", type=float, default=5.5, help="your real UTC offset (shift mode)")
    ap.add_argument("--transflag", default=None,
                    help="what devices upload by themselves (default %s: punches, operation log, new users and "
                         "fingerprints; 1000000000 = punches only)" % DEFAULT_TRANSFLAG)
    ap.add_argument("--cmd-batch", type=int, default=1,
                    help="commands handed to a device per poll (default 1; raise only after testing your firmware)")
    ap.add_argument("--reset", action="store_true", help="delete the database and raw log and start fresh")
    ap.add_argument("--require-approval", action="store_true",
                    help="accept only approved devices; approve new ones on the dashboard (use this on the internet)")
    ap.add_argument("--allow-sn", default="",
                    help="comma-separated serials to approve at startup; implies --require-approval")
    ap.add_argument("--dashboard-local", action="store_true",
                    help="serve the dashboard only to this machine (view it through ssh -L)")
    ap.add_argument("--password-file", default="",
                    help="file holding the dashboard password (or set ADMS_PASSWORD); devices are not affected")
    ARGS = ap.parse_args()
    PASSWORD = os.environ.get("ADMS_PASSWORD", "")
    if ARGS.password_file:
        try:
            with open(ARGS.password_file, encoding="utf-8") as f:
                PASSWORD = f.read().strip("\r\n")
        except OSError as exc:
            print("Could not read the password file: %s" % exc)
            sys.exit(1)
        if not PASSWORD:
            print("The password file %s is empty." % ARGS.password_file)
            sys.exit(1)
    serials = {s.strip() for s in ARGS.allow_sn.split(",") if s.strip()}

    os.umask(0o077)     # database and logs readable by this user only (they can hold fingerprint templates)
    db_init(ARGS.reset)
    for path in (DB_PATH, DB_PATH + "-wal", DB_PATH + "-shm", RAW_LOG_PATH):
        try:
            os.chmod(path, 0o600)       # also tightens files made by an earlier version
        except OSError:
            pass
    ALLOWED_SN = load_allowed(serials) if (ARGS.require_approval or serials) else None
    STARTED = ts()
    try:
        httpd = ThreadingHTTPServer((ARGS.host, ARGS.port), Handler)
    except OSError as exc:
        print("Could not listen on port %d (%s).\nTry another port, e.g.  python adms_poc.py --port 8090"
              % (ARGS.port, exc))
        sys.exit(1)
    httpd.daemon_threads = True

    ips = lan_ips()
    print("")
    print("  ADMS POC receiver is running")
    print("  ----------------------------")
    if ARGS.dashboard_local:
        print("  Dashboard      : this machine only. From your laptop run")
        print("                     ssh -L %d:localhost:%d <user>@<this-server>" % (ARGS.port, ARGS.port))
        print("                   then open http://localhost:%d" % ARGS.port)
    else:
        print("  Dashboard      : http://localhost:%d" % ARGS.port)
    if PASSWORD:
        print("  Dashboard login: password required%s" % (
            "  (short password: use 10+ characters on the internet)" if len(PASSWORD) < 10 else ""))
    elif not ARGS.dashboard_local and not (is_local(ARGS.host) or ARGS.host == "localhost"):
        print("  Dashboard login: NONE. Anyone who can reach this port can use it (see --password-file)")
    print("  On the device  : Menu > Comm. > Cloud Server Setting")
    if is_local(ARGS.host) or ARGS.host == "localhost":
        print("                   Behind your web server: Server address = your domain (Domain name ON),")
        print("                   Server port = 80. This app itself is reachable only from this machine.")
    else:
        print("                   Server address = %s" % "  or  ".join(ips))
        print("                   Server port    = %d   (Domain name OFF, Proxy OFF, HTTPS OFF)" % ARGS.port)
        print("                   Over the internet: use your public IP/domain and the forwarded port")
    if ALLOWED_SN is not None:
        print("  Devices        : approval required. Allowed now: %s" % (", ".join(sorted(ALLOWED_SN)) or "none yet"))
        print("                   Approve new devices on the dashboard (Blocked serials > Allow)")
    else:
        print("  Devices        : ANY serial accepted (use --require-approval before exposing this to the internet)")
    print("  Clock mode     : %s" % clock_desc())
    print("  Data           : %s" % DB_PATH)
    print("  Raw device log : %s" % RAW_LOG_PATH)
    print("  Stop with Ctrl+C")
    print("")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
