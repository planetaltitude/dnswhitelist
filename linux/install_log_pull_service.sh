#!/bin/sh
# Install the log pull daemon as a systemd service
set -e
SERVICE=log_pull_daemon
SCRIPT_PATH=$(readlink -f "$(dirname "$0")/log_pull_daemon.py")
cat <<SERVICE_EOF >/etc/systemd/system/${SERVICE}.service
[Unit]
Description=DNS Whitelist Log Puller
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 ${SCRIPT_PATH}
Restart=always

[Install]
WantedBy=multi-user.target
SERVICE_EOF
systemctl daemon-reload
systemctl enable ${SERVICE}.service
systemctl restart ${SERVICE}.service
