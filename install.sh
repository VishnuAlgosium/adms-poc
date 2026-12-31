#!/bin/sh
# ADMS receiver: fresh install or reinstall on Ubuntu / Debian.
# Removes any earlier service setup, installs one clean service, keeps existing punches.
#
# Usage (in the folder that holds this file and adms_poc.py):
#     sudo sh install.sh
#
# New devices are approved later on the dashboard (Blocked serials > Allow).
# With DASHBOARD_PASSWORD set, the dashboard opens on the same port behind a login page.
# Without it, the dashboard is reachable only through an ssh tunnel.
set -e

# ---- settings (edit if needed) ---------------------------------------------
PORT=8090                                # public TCP port the devices connect to
TZ_NAME=Asia/Dubai                       # timezone of the devices' clocks
ALLOW_SN=QJT3244900347,CQQC241761233     # devices approved from the start
DASHBOARD_PASSWORD=''                    # keep the single quotes; empty = dashboard only via ssh tunnel
APP_DIR=/opt/adms-poc
# -----------------------------------------------------------------------------

HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" = 0 ] || { echo "Please run as root:  sudo sh install.sh"; exit 1; }
[ -f "$HERE/adms_poc.py" ] && [ -d "$HERE/adms_poc" ] || {
    echo "adms_poc.py and the adms_poc/ package folder must be next to install.sh"; exit 1; }
command -v python3 >/dev/null 2>&1 || { apt-get update && apt-get install -y python3; }

echo "1/5 Removing any earlier ADMS service setup"
systemctl stop adms-poc 2>/dev/null || true
systemctl disable adms-poc 2>/dev/null || true
rm -rf /etc/systemd/system/adms-poc.service.d
rm -f /etc/systemd/system/adms-poc.service /lib/systemd/system/adms-poc.service /usr/lib/systemd/system/adms-poc.service
pkill -f "$APP_DIR/adms_poc.py" 2>/dev/null || true      # a copy started by hand, if any
sleep 1
if ss -ltn 2>/dev/null | grep -q ":$PORT "; then
    echo "Port $PORT is used by another program:"; ss -ltnp | grep ":$PORT "
    echo "Free it, or set PORT to another value at the top of this file."; exit 1
fi

echo "2/5 Installing the app in $APP_DIR (existing data is kept)"
id adms >/dev/null 2>&1 || useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin adms
mkdir -p "$APP_DIR"
if [ "$HERE" != "$APP_DIR" ]; then
    cp "$HERE/adms_poc.py" "$APP_DIR/adms_poc.py"
    rm -rf "$APP_DIR/adms_poc"                            # replaced wholesale: never a stale mix of old/new files
    cp -r "$HERE/adms_poc" "$APP_DIR/adms_poc"
fi
rm -f "$APP_DIR/adms-poc.env"                             # old settings file, no longer used
chown -R adms:adms "$APP_DIR"
PWFILE="$APP_DIR/dashboard.password"
if [ -n "$DASHBOARD_PASSWORD" ]; then
    ( umask 077; printf '%s\n' "$DASHBOARD_PASSWORD" > "$PWFILE" )
    chown adms:adms "$PWFILE"; chmod 600 "$PWFILE"
    DASHBOARD_OPT="--password-file $PWFILE"
else
    rm -f "$PWFILE"
    DASHBOARD_OPT="--dashboard-local"
fi

echo "3/5 Writing the service"
cat > /etc/systemd/system/adms-poc.service <<EOF
[Unit]
Description=ADMS receiver (biometric attendance devices)
After=network-online.target
Wants=network-online.target

[Service]
User=adms
WorkingDirectory=$APP_DIR
Environment=TZ=$TZ_NAME PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 $APP_DIR/adms_poc.py --port $PORT --require-approval --allow-sn $ALLOW_SN $DASHBOARD_OPT
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

echo "4/5 Starting"
systemctl daemon-reload
systemctl enable --now adms-poc
sleep 2

echo "5/5 Checking"
if ! systemctl is-active --quiet adms-poc; then
    journalctl -u adms-poc -n 30 --no-pager || true
    echo "FAILED: the service is not running (log above)."; exit 1
fi
python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$PORT/api/health', timeout=5)" 2>/dev/null || {
    echo "FAILED: the app did not answer on port $PORT."; journalctl -u adms-poc -n 30 --no-pager || true; exit 1; }

echo ""
echo "Done. The ADMS receiver is running on port $PORT."
echo "  Approved devices : $ALLOW_SN (plus any approved earlier on the dashboard)"
echo "  Devices connect  : http://<this server's public IP>:$PORT  (open TCP $PORT inbound)"
if [ -n "$DASHBOARD_PASSWORD" ]; then
    echo "  Dashboard        : http://<this server's public IP>:$PORT  (log in with the dashboard password)"
else
    echo "  Dashboard        : ssh -L 8081:localhost:$PORT <user>@<this server>, then http://localhost:8081"
    echo "                     (set DASHBOARD_PASSWORD at the top of this file to open it with a login page)"
fi
echo "  New devices      : dashboard > Blocked serials > Allow"
echo "  Live log         : journalctl -u adms-poc -f"
