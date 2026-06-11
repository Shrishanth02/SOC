#!/usr/bin/env bash
# Quick installer for the Spectranox endpoint agent on Linux (systemd).
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Run as root."; exit 1; fi

read -rp "SOC URL (e.g. https://soc.example.com): " SOC_URL
read -rp "API key (<prefix>.<secret>): " API_KEY

install -m 0755 agent.py /usr/local/bin/spectranox-agent
mkdir -p /etc/spectranox /var/lib/spectranox
chmod 0750 /etc/spectranox /var/lib/spectranox

cat > /etc/spectranox/agent.env <<EOF
SPECTRA_SOC_URL=$SOC_URL
SPECTRA_API_KEY=$API_KEY
SPECTRA_INTERVAL=15
SPECTRA_STATE=/var/lib/spectranox/agent.state
EOF
chmod 0600 /etc/spectranox/agent.env

cat > /etc/systemd/system/spectranox-agent.service <<'EOF'
[Unit]
Description=Spectranox Endpoint Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/spectranox/agent.env
ExecStart=/usr/bin/python3 /usr/local/bin/spectranox-agent
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/spectranox

[Install]
WantedBy=multi-user.target
EOF

python3 -m pip install --quiet psutil requests
systemctl daemon-reload
systemctl enable --now spectranox-agent
echo "Spectranox agent installed and running. Check: journalctl -u spectranox-agent -f"
