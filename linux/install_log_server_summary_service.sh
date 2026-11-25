#!/bin/sh
# Install the log server summary daemon as a systemd service
set -e
SERVICE=log_server_summary_daemon
SCRIPT_PATH=$(readlink -f "$(dirname "$0")/log_server_summary_daemon.py")
cat <<SERVICE_EOF >/etc/systemd/system/${SERVICE}.service
[Unit]
Description=DNS Whitelist Log Server Summary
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
