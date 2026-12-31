"""Process-lifetime mutable state, shared across modules.

Every other module accesses these as attributes of this module (``state.DB``, ``state.ARGS``, ...)
rather than importing the names directly. A direct ``from .state import DB`` would capture whatever
DB was bound to at import time (None, before db_init() runs) and never see it change -- accessing it
as ``state.DB`` always reads the current value.
"""
import os
import threading

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
HERE = os.path.dirname(PACKAGE_DIR)              # the folder the adms_poc.py launcher lives in
DB_PATH = os.path.join(HERE, "adms_poc.db")
RAW_LOG_PATH = os.path.join(HERE, "adms_raw.log")

ARGS = None
DB = None
DB_LOCK = threading.RLock()    # re-entrant: sync helpers run inside other DB work
LOG_LOCK = threading.Lock()
STARTED = None
REGISTRY = {}
ALLOWED_SN = None          # set of approved serials, or None = approval off (accept any device)
ALLOWED_LOCK = threading.Lock()
BLOCKED = {}               # serial -> {"ip", "count", "first", "last", "last_epoch", "target"}
BLOCKED_LOCK = threading.Lock()

# Dashboard password (static). Sessions live in memory: a restart means logging in again.
PASSWORD = ""
SESSIONS = {}              # token -> expiry (epoch seconds)
LOGIN_FAILS = {}           # client ip -> recent failure times
AUTH_LOCK = threading.Lock()

# People and fingerprint sync between devices ("sync group")
RECENT_PUSH = {}           # (sn, pin, what) -> time we last pushed it to that device (echo guard)
INVENTORY = {}             # sn -> time until which its user-list uploads are read without being shared
HOLD = {}                  # sn -> writes to it wait until this time (lets a fresh user list settle)
INV_LINES = {}             # sn -> user lines received since its last user-list read was sent
