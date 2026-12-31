"""ADMS protocol line parsing, punch storage, and the multi-device "sync group" logic."""
import hashlib
import json
import re
import time

from . import state
from .constants import NAME_MAX, SIM_SN, STATUS_LABELS, USER_FORMATS, VERIFY_LABELS
from .db import q_all, q_exec, q_one
from .utils import label, nonempty_lines, parse_kv, parse_time, say, to_int, ts, ts_fine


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
    with state.DB_LOCK:
        for line in lines:
            p = parse_punch(line)
            if not p:
                bad += 1
                continue
            cur = state.DB.execute(
                "INSERT OR IGNORE INTO punches(sn, pin, punch_time, status, verify, workcode, received_at, via, raw) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (sn, p["pin"], p["punch_time"], p["status"], p["verify"], p["workcode"], received, via, line))
            if cur.rowcount:
                new += 1
                fresh.append(p)
            else:
                dup += 1
        state.DB.commit()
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
    if not sn or sn == SIM_SN or (state.ALLOWED_SN is not None and sn not in state.ALLOWED_SN):
        return False
    row = q_one("SELECT sync FROM devices WHERE sn=?", (sn,))
    return bool(row and row["sync"])


def sync_targets(exclude):
    rows = q_all("SELECT sn FROM devices WHERE sync=1 AND sn != ? AND sn != ?", (exclude or "", SIM_SN))
    return [r["sn"] for r in rows if state.ALLOWED_SN is None or r["sn"] in state.ALLOWED_SN]


def mark_pushed(sn, pin, what):
    state.RECENT_PUSH[(sn, pin, what)] = time.time()


def is_echo(sn, pin, what):
    t = state.RECENT_PUSH.get((sn, pin, what))
    return t is not None and time.time() - t < 15 * 60


def upsert_person(p, source):
    """Update the master people list. True when the record is new or changed."""
    uh = user_hash(p)
    with state.DB_LOCK:
        row = state.DB.execute("SELECT uhash FROM people WHERE pin=?", (p["pin"],)).fetchone()
        if row and row["uhash"] == uh:
            return False
        state.DB.execute("INSERT INTO people(pin, name, card, pri, uhash, source_sn, updated_at) VALUES(?,?,?,?,?,?,?) "
                   "ON CONFLICT(pin) DO UPDATE SET name=excluded.name, card=excluded.card, pri=excluded.pri, "
                   "uhash=excluded.uhash, source_sn=excluded.source_sn, updated_at=excluded.updated_at",
                   (p["pin"], p["name"], p["card"], p["pri"], uh, source, ts()))
        state.DB.commit()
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


def queue_cmd(sn, command, label_, kind=None, meta=None):
    cur = q_exec("INSERT INTO commands(sn, command, label, status, created_at, kind, meta) "
                 "VALUES(?,?,?, 'pending', ?, ?, ?)",
                 (sn, command, label_, ts(), kind, json.dumps(meta) if meta is not None else None))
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
    state.INVENTORY[sn] = time.time() + 300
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
    if inventory_pending(sn) or state.HOLD.get(sn, 0) > time.time():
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
            state.INV_LINES[sn] = state.INV_LINES.get(sn, 0) + 1
        with state.DB_LOCK:
            state.DB.execute("INSERT INTO users(sn, pin, name, updated_at, fields) VALUES(?,?,?,?,?) "
                       "ON CONFLICT(sn, pin) DO UPDATE SET name=excluded.name, updated_at=excluded.updated_at, "
                       "fields=excluded.fields",
                       (sn, p["pin"], p["name"], t, json.dumps(p["fields"])))
            state.DB.execute("INSERT INTO device_people(sn, pin, uhash, seen_at) VALUES(?,?,?,?) "
                       "ON CONFLICT(sn, pin) DO UPDATE SET uhash=excluded.uhash, seen_at=excluded.seen_at",
                       (sn, p["pin"], user_hash(p), t))
            state.DB.commit()
        if not syncing or is_echo(sn, p["pin"], "user"):
            continue                              # not in the sync group, or our own copy coming back
        if bare_ok and state.INVENTORY.get(sn, 0) > time.time():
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
        with state.DB_LOCK:
            state.DB.execute("INSERT INTO device_templates(sn, pin, slot, thash, seen_at) VALUES(?,?,?,?,?) "
                       "ON CONFLICT(sn, pin, slot) DO UPDATE SET thash=excluded.thash, seen_at=excluded.seen_at",
                       (sn, tpl["pin"], tpl["slot"], th, ts()))
            state.DB.commit()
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
