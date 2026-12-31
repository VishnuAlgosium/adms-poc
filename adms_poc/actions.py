"""Dashboard-triggered actions: pull/list commands and the people/sync management buttons."""
import datetime as dt
import json
import re

from . import state
from .constants import CARD_RE, NAME_MAX, PIN_RE, POLL_DELAY, SIM_SN
from .db import q_all, q_exec, q_one
from .protocol import (clean_field, device_has_person, device_syncs, id_conflict, mark_pushed,
                       person_record, queue_cmd, queue_inventory, queue_template, queue_user,
                       upsert_person, users_known)
from .utils import now, say, ts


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
    return bool(sn) and sn != SIM_SN and (state.ALLOWED_SN is None or sn in state.ALLOWED_SN) and bool(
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


ACTIONS = {"sync": action_set_sync, "edit-person": action_edit_person, "add-person": action_add_person,
           "delete-person": action_delete_person, "copy-all": action_copy_all_here,
           "fetch-fp": action_fetch_fingerprints}
