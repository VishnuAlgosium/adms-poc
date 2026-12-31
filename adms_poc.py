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

Code layout
-----------
This script is a thin launcher. The implementation lives in the adms_poc/ package
next to it (constants, state, db, protocol, endpoints, security, actions,
dashboard_api, server, cli), with the dashboard's HTML in adms_poc/static/.
adms_poc.db and adms_raw.log are still created in this script's own folder.
"""
from adms_poc.cli import main

if __name__ == "__main__":
    main()
