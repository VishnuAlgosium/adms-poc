"""Static configuration: values that are set once and never reassigned.

Mutable, process-lifetime state (DB connection, ARGS, in-memory caches) lives in state.py instead.
"""
import re

SIM_SN = "POC-SIMULATOR"   # serial used by the dashboard's "Send test punch" button
POLL_DELAY = 10            # seconds between device polls (sent to the device in the handshake)
ONLINE_WINDOW = 60         # a device counts as online if it was heard from within this many seconds
MAX_BODY = 32 * 1024 * 1024

STATUS_LABELS = {0: "Check-In", 1: "Check-Out", 2: "Break-Out", 3: "Break-In",
                 4: "OT-In", 5: "OT-Out", 255: "Not set"}
VERIFY_LABELS = {0: "Password", 1: "Fingerprint", 2: "Card", 4: "Card",
                 15: "Face", 25: "Palm"}

SN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_BLOCKED = 50

# Dashboard password / sessions
SESSION_TTL = 12 * 3600
LOGIN_WINDOW, LOGIN_MAX_FAILS = 15 * 60, 10
COOKIE_NAME = "adms_session"

# People and fingerprint sync between devices ("sync group")
ECHO_WINDOW = 15 * 60      # an upload of something we pushed within this window is an echo, not a change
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

TIME_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M")

REDACT_RE = re.compile(r"(?i)\b(tmp|template|passwd|password)=([^\t\r\n]*)")
