"""Handlers for the device-facing /iclock/* endpoints."""
import datetime as dt
import json
import time

from . import state
from .constants import DEFAULT_TRANSFLAG, POLL_DELAY, USER_FORMATS
from .db import merge_info, q_all, q_exec, q_one
from .protocol import (build_edit_command, device_syncs, guard_command, mark_pushed, norm_name,
                       person_record, queue_cmd, queue_template, queue_user, reported_user_count,
                       store_punch_lines, store_template_lines, store_user_lines, upsert_person,
                       user_hash)
from .utils import looks_binary, nonempty_lines, now, parse_kv, redact, say, to_int, ts, ts_fine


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
        "TransFlag=%s" % (state.ARGS.transflag or DEFAULT_TRANSFLAG),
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
    with state.DB_LOCK:
        state.DB.execute("UPDATE devices SET polls=polls+1 WHERE sn=?", (sn,))
        state.DB.execute("UPDATE commands SET status='no reply' WHERE sn=? AND status='sent' AND sent_at < ?", (sn, stale))
        candidates = state.DB.execute("SELECT * FROM commands WHERE sn=? AND status='pending' ORDER BY id LIMIT 200",
                                (sn,)).fetchall()
        rows = []
        for row in candidates:
            if len(rows) >= max(1, state.ARGS.cmd_batch):
                break
            verdict = guard_command(sn, row)
            if verdict == "wait":
                continue
            if verdict:
                state.DB.execute("UPDATE commands SET status='skipped', done_at=?, result=? WHERE id=?",
                           (ts(), "Not sent: " + verdict, row["id"]))
                say("SKIPPED #%d for %s: %s" % (row["id"], sn, verdict))
                continue
            if row["kind"] == "user_edit":
                built = build_edit_command(sn, json.loads(row["meta"] or "{}"))
                if not built:
                    state.DB.execute("UPDATE commands SET status='skipped', done_at=?, result=? WHERE id=?",
                               (ts(), "Not sent: no record of this person on the device", row["id"]))
                    continue
                state.DB.execute("UPDATE commands SET command=? WHERE id=?", (built, row["id"]))
                row = dict(row, command=built)
            if row["command"] == "DATA QUERY USERINFO":
                state.INV_LINES[sn] = 0
            state.DB.execute("UPDATE commands SET status='sent', sent_at=? WHERE id=?", (ts(), row["id"]))
            rows.append(row)
        state.DB.commit()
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
        state.INVENTORY[c["sn"]] = min(state.INVENTORY.get(c["sn"], 0), time.time() + 30)   # late uploads still not shared
    if not c["kind"]:
        return
    sn, meta = c["sn"], json.loads(c["meta"] or "{}")
    # An empty list is believed only if the device itself reports 0 users (or nothing was known):
    # "done" with no users can also mean the device didn't really answer.
    trusted = (state.INV_LINES.get(sn, 0) > 0 or not q_one("SELECT 1 x FROM device_people WHERE sn=?", (sn,))
               or reported_user_count(sn) == 0)
    if c["kind"] == "inventory" and ret >= 0 and meta.get("started") and not trusted:
        q_exec("UPDATE commands SET result=COALESCE(result,'') || ? WHERE id=?",
               ("\nThe device sent no users; the server keeps what it already knew about this device.", cid))
        say("Device %s said done but sent no users; keeping what the server already knows" % sn)
    if c["kind"] == "inventory" and ret >= 0 and meta.get("started") and trusted:
        with state.DB_LOCK:       # anyone not in the fresh list is no longer on the device
            state.DB.execute("DELETE FROM device_people WHERE sn=? AND seen_at < ?", (sn, meta["started"]))
            state.DB.execute("DELETE FROM users WHERE sn=? AND updated_at < ?", (sn, meta["started"]))
            state.DB.execute("DELETE FROM device_templates WHERE sn=? AND pin NOT IN "
                       "(SELECT pin FROM device_people WHERE sn=?)", (sn, sn))
            state.DB.commit()
        state.HOLD[sn] = time.time() + 5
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
