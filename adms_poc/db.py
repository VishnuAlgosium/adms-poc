"""SQLite schema and the thin query helpers every other module goes through."""
import json
import os
import sqlite3
import time

from . import state
from .utils import ts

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
    if reset:
        for path in (state.DB_PATH, state.DB_PATH + "-wal", state.DB_PATH + "-shm", state.RAW_LOG_PATH):
            if os.path.exists(path):
                os.remove(path)
    state.DB = sqlite3.connect(state.DB_PATH, check_same_thread=False)
    state.DB.row_factory = sqlite3.Row
    state.DB.execute("PRAGMA journal_mode=WAL")
    state.DB.executescript(SCHEMA)
    # columns added after the first release (an existing database keeps its data)
    for table, col, decl in (("devices", "sync", "INTEGER DEFAULT 0"),
                             ("commands", "kind", "TEXT"), ("commands", "meta", "TEXT"),
                             ("device_people", "by_sync", "INTEGER DEFAULT 0"), ("templates", "owner", "TEXT"),
                             ("users", "fields", "TEXT")):
        if col not in [r[1] for r in state.DB.execute("PRAGMA table_info(%s)" % table)]:
            state.DB.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, col, decl))
    state.DB.commit()


def q_all(sql, args=()):
    with state.DB_LOCK:
        return [dict(r) for r in state.DB.execute(sql, args).fetchall()]


def q_one(sql, args=()):
    rows = q_all(sql, args)
    return rows[0] if rows else None


def q_exec(sql, args=()):
    with state.DB_LOCK:
        cur = state.DB.execute(sql, args)
        state.DB.commit()
        return cur


def touch_device(sn, ip):
    t, e = ts(), time.time()
    with state.DB_LOCK:
        state.DB.execute("INSERT OR IGNORE INTO devices(sn, ip, first_seen, last_seen, last_seen_epoch) "
                   "VALUES(?,?,?,?,?)", (sn, ip, t, t, e))
        state.DB.execute("UPDATE devices SET ip=?, last_seen=?, last_seen_epoch=? WHERE sn=?", (ip, t, e, sn))
        state.DB.commit()


def merge_info(sn, new):
    new = {k: v for k, v in (new or {}).items() if v not in (None, "")}
    if not sn or not new:
        return
    with state.DB_LOCK:
        row = state.DB.execute("SELECT info FROM devices WHERE sn=?", (sn,)).fetchone()
        info = json.loads(row["info"] or "{}") if row else {}
        info.update(new)
        state.DB.execute("UPDATE devices SET info=? WHERE sn=?", (json.dumps(info), sn))
        state.DB.commit()


def write_raw(text):
    with state.LOG_LOCK:
        with open(state.RAW_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(text)
