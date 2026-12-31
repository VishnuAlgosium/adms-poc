"""Generic helpers: time formatting, text parsing, console output, network, HTTP clock header."""
import datetime as dt
import email.utils
import socket
import sys
import time

from . import state
from .constants import REDACT_RE, TIME_FORMATS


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


def date_header():
    if state.ARGS.clock == "keep":
        return None
    t = time.time()
    if state.ARGS.clock == "shift":
        t -= (state.ARGS.device_tz - state.ARGS.local_tz) * 3600
    return email.utils.formatdate(t, usegmt=True)


def clock_desc():
    if state.ARGS.clock == "keep":
        return "keep (no Date header sent; the device keeps its own clock)"
    if state.ARGS.clock == "utc":
        return "utc (standard Date header)"
    return "shift (Date header moved back %g h for firmware that assumes UTC%+g)" % (
        state.ARGS.device_tz - state.ARGS.local_tz, state.ARGS.device_tz)
