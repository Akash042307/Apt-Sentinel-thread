#!/usr/bin/env bash
set -euo pipefail

# APT SENTINEL — Ubuntu 22.04 / 24.04 Real Security Collector Installation Helper
# Run with sudo on your authorized Ubuntu security server.

echo "[1/5] Installing Suricata IDS (EVE JSON enabled)..."
sudo apt-get update
sudo apt-get install -y software-properties-common curl jq python3-venv python3-pip
sudo add-apt-repository -y ppa:oisf/suricata-stable || true
sudo apt-get update && sudo apt-get install -y suricata
sudo suricata-update || true
sudo systemctl enable --now suricata

echo "[2/5] Installing Zeek Network Security Monitor (JSON logs)..."
if ! command -v zeek >/dev/null 2>&1; then
  echo "See https://docs.zeek.org/en/master/install.html for your exact Ubuntu release repository."
else
  echo "Zeek already installed: $(zeek --version)"
fi

echo "[3/5] Installing Wazuh Agent (set WAZUH_MANAGER env var before running)..."
if [ -n "${WAZUH_MANAGER:-}" ]; then
  curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
  sudo apt-get update && sudo WAZUH_MANAGER="${WAZUH_MANAGER}" apt-get install -y wazuh-agent
  sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
else
  echo "Skipping wazuh-agent auto-install (export WAZUH_MANAGER=<ip-or-host> to enable)."
fi

echo "[4/5] Setting up Python FastAPI AI Integration Service..."
python3 -m venv .venv_fastapi
.venv_fastapi/bin/pip install --upgrade pip
.venv_fastapi/bin/pip install -r python_service/requirements.txt
echo "Start Python FastAPI service with: .venv_fastapi/bin/uvicorn python_service.main:app --host 127.0.0.1 --port 8000"

echo "[5/5] Next Steps:"
echo " - Download sentinel_agent.py from the APT Sentinel Endpoints tab to stream real OS, Wazuh, Suricata & Zeek logs to this console."
echo " - Or configure /var/ossec/etc/ossec.conf <integration> webhook pointing to <APP_URL>/api/wazuh/alerts."
