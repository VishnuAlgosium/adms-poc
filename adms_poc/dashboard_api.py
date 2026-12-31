"""Data assembly for the dashboard: /api/state's JSON snapshot and the CSV export."""
import csv
import io
import json
import time

from . import state
from .constants import ONLINE_WINDOW, SIM_SN, STATUS_LABELS, VERIFY_LABELS
from .db import q_all, q_one
from .protocol import norm_name
from .utils import clock_desc, lan_ips, label, parse_time, redact, ts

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
        d["approved"] = state.ALLOWED_SN is None or d["sn"] in state.ALLOWED_SN
        d["sync"] = bool(d.get("sync"))
        d["user_format"] = d["info"].get("user_format", "")
    punches = q_all("SELECT p.*, " + NAME_SQL + " FROM punches p ORDER BY p.id DESC LIMIT 300")
    for p in punches:
        pt, rt = parse_time(p["punch_time"]), parse_time(p["received_at"])
        p["drift"] = int((rt - pt).total_seconds()) if pt and rt else None
        p["status_label"] = label(STATUS_LABELS, p["status"])
        p["verify_label"] = label(VERIFY_LABELS, p["verify"])
    return {
        "server": {"ips": lan_ips(), "port": state.ARGS.port, "clock": clock_desc(), "started": state.STARTED,
                   "server_time": ts(), "db": state.DB_PATH, "raw_log": state.RAW_LOG_PATH,
                   "total_punches": q_one("SELECT COUNT(*) c FROM punches")["c"],
                   "approval": state.ALLOWED_SN is not None,
                   "allow_sn": sorted(state.ALLOWED_SN) if state.ALLOWED_SN is not None else None,
                   "dashboard_local": state.ARGS.dashboard_local, "auth": bool(state.PASSWORD)},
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
    with state.BLOCKED_LOCK:
        rows = [{k: v for k, v in b.items() if k not in ("printed", "last_epoch")} for b in state.BLOCKED.values()]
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
