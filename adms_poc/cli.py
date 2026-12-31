"""Command-line entry point: argument parsing, startup banner, and serve_forever()."""
import argparse
import os
import sys
from http.server import ThreadingHTTPServer

from . import state
from .constants import DEFAULT_TRANSFLAG
from .db import db_init
from .security import load_allowed
from .server import Handler
from .utils import clock_desc, is_local, lan_ips, ts


def main():
    ap = argparse.ArgumentParser(description="ADMS (ZKTeco/eSSL push) POC receiver with a live dashboard.")
    ap.add_argument("--port", type=int, default=8081, help="port to listen on (default 8081)")
    ap.add_argument("--host", default="0.0.0.0", help="address to listen on (default: all interfaces)")
    ap.add_argument("--clock", choices=("keep", "utc", "shift"), default="keep",
                    help="how to handle the device clock (default keep; see adms_poc.py's module docstring)")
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
    state.ARGS = ap.parse_args()
    state.PASSWORD = os.environ.get("ADMS_PASSWORD", "")
    if state.ARGS.password_file:
        try:
            with open(state.ARGS.password_file, encoding="utf-8") as f:
                state.PASSWORD = f.read().strip("\r\n")
        except OSError as exc:
            print("Could not read the password file: %s" % exc)
            sys.exit(1)
        if not state.PASSWORD:
            print("The password file %s is empty." % state.ARGS.password_file)
            sys.exit(1)
    serials = {s.strip() for s in state.ARGS.allow_sn.split(",") if s.strip()}

    os.umask(0o077)     # database and logs readable by this user only (they can hold fingerprint templates)
    db_init(state.ARGS.reset)
    for path in (state.DB_PATH, state.DB_PATH + "-wal", state.DB_PATH + "-shm", state.RAW_LOG_PATH):
        try:
            os.chmod(path, 0o600)       # also tightens files made by an earlier version
        except OSError:
            pass
    state.ALLOWED_SN = load_allowed(serials) if (state.ARGS.require_approval or serials) else None
    state.STARTED = ts()
    try:
        httpd = ThreadingHTTPServer((state.ARGS.host, state.ARGS.port), Handler)
    except OSError as exc:
        print("Could not listen on port %d (%s).\nTry another port, e.g.  python adms_poc.py --port 8090"
              % (state.ARGS.port, exc))
        sys.exit(1)
    httpd.daemon_threads = True

    ips = lan_ips()
    print("")
    print("  ADMS POC receiver is running")
    print("  ----------------------------")
    if state.ARGS.dashboard_local:
        print("  Dashboard      : this machine only. From your laptop run")
        print("                     ssh -L %d:localhost:%d <user>@<this-server>" % (state.ARGS.port, state.ARGS.port))
        print("                   then open http://localhost:%d" % state.ARGS.port)
    else:
        print("  Dashboard      : http://localhost:%d" % state.ARGS.port)
    if state.PASSWORD:
        print("  Dashboard login: password required%s" % (
            "  (short password: use 10+ characters on the internet)" if len(state.PASSWORD) < 10 else ""))
    elif not state.ARGS.dashboard_local and not (is_local(state.ARGS.host) or state.ARGS.host == "localhost"):
        print("  Dashboard login: NONE. Anyone who can reach this port can use it (see --password-file)")
    print("  On the device  : Menu > Comm. > Cloud Server Setting")
    if is_local(state.ARGS.host) or state.ARGS.host == "localhost":
        print("                   Behind your web server: Server address = your domain (Domain name ON),")
        print("                   Server port = 80. This app itself is reachable only from this machine.")
    else:
        print("                   Server address = %s" % "  or  ".join(ips))
        print("                   Server port    = %d   (Domain name OFF, Proxy OFF, HTTPS OFF)" % state.ARGS.port)
        print("                   Over the internet: use your public IP/domain and the forwarded port")
    if state.ALLOWED_SN is not None:
        print("  Devices        : approval required. Allowed now: %s" % (", ".join(sorted(state.ALLOWED_SN)) or "none yet"))
        print("                   Approve new devices on the dashboard (Blocked serials > Allow)")
    else:
        print("  Devices        : ANY serial accepted (use --require-approval before exposing this to the internet)")
    print("  Clock mode     : %s" % clock_desc())
    print("  Data           : %s" % state.DB_PATH)
    print("  Raw device log : %s" % state.RAW_LOG_PATH)
    print("  Stop with Ctrl+C")
    print("")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        httpd.server_close()
