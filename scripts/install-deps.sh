#!/bin/bash
# Noexis Mimicry v2.0 - Full Arsenal Provisioning Script
# Compatible with: Kali Linux / Parrot OS / Ubuntu 22.04+

set -euo pipefail

echo "============================================="
echo "  Noexis Mimicry v2.0 - Arsenal Deployment"
echo "============================================="

# ── 1. System prerequisites ──────────────────────────────
echo ""
echo "[*] Phase 0: System prerequisites..."
sudo apt-get update -y
sudo apt-get install -y python3-pip python3-venv git curl wget golang jq default-jre pipx proxychains4

# ── 2. Infrastructure & Network Engines ──────────────────
echo ""
echo "[*] Phase 1: Infrastructure & Network Engines..."
sudo apt-get install -y nmap hydra metasploit-framework exploitdb

# ── 3. Web Exploitation Engines ──────────────────────────
echo ""
echo "[*] Phase 2: Web Exploitation Engines..."
sudo apt-get install -y sqlmap zaproxy

if [ ! -d "/opt/commix" ]; then
    echo "[*] Installing Commix..."
    sudo git clone https://github.com/commixproject/commix.git /opt/commix
    sudo ln -sf /opt/commix/commix.py /usr/local/bin/commix
    sudo chmod +x /usr/local/bin/commix
fi

if ! command -v nuclei &> /dev/null; then
    echo "[*] Installing Nuclei via Go..."
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null || true
    sudo ln -sf ~/go/bin/nuclei /usr/local/bin/nuclei 2>/dev/null || true
fi

if ! command -v ffuf &> /dev/null; then
    echo "[*] Installing FFuF via Go..."
    go install github.com/ffuf/ffuf/v2@latest 2>/dev/null || true
    sudo ln -sf ~/go/bin/ffuf /usr/local/bin/ffuf 2>/dev/null || true
fi

# ── 4. Active Directory & Internal Network ───────────────
echo ""
echo "[*] Phase 3: Active Directory & Internal Network Engines..."
sudo apt-get install -y responder neo4j python3-impacket

if ! command -v netexec &> /dev/null && ! command -v nxc &> /dev/null; then
    echo "[*] Installing NetExec via pipx..."
    pipx install netexec 2>/dev/null || pipx install crackmapexec 2>/dev/null || true
fi

if ! command -v bloodhound-python &> /dev/null; then
    echo "[*] Installing BloodHound.py via pipx..."
    pipx install bloodhound 2>/dev/null || true
fi

# ── 5. Router & IoT Exploitation ────────────────────────
echo ""
echo "[*] Phase 4: Hardware & Router Exploitation..."
if [ ! -d "/opt/routersploit" ]; then
    echo "[*] Installing RouterSploit..."
    sudo git clone https://www.github.com/threat9/routersploit /opt/routersploit
    cd /opt/routersploit
    sudo pip3 install -r requirements.txt 2>/dev/null || true
    sudo ln -sf /opt/routersploit/rsf.py /usr/local/bin/rsf
    sudo chmod +x /usr/local/bin/rsf
fi

# ── 6. Cloud & Container Engines ─────────────────────────
echo ""
echo "[*] Phase 5: Cloud & Container Engines..."

if ! command -v pacu &> /dev/null; then
    echo "[*] Installing Pacu via pipx..."
    pipx install pacu 2>/dev/null || true
fi

if [ ! -f "/usr/local/bin/cdk" ]; then
    echo "[*] Installing CDK..."
    wget -q https://github.com/cdk-team/CDK/releases/download/v1.5.2/cdk_linux_amd64 -O /tmp/cdk
    chmod +x /tmp/cdk
    sudo mv /tmp/cdk /usr/local/bin/cdk
fi

# ── 7. Deployment Summary ────────────────────────────────
echo ""
echo "============================================="
echo "  Deployment Summary"
echo "============================================="
for tool in nmap hydra msfconsole sqlmap zaproxy commix nuclei ffuf netexec rsf cdk pacu; do
    if command -v "$tool" &> /dev/null; then
        echo "  [OK] $tool"
    else
        echo "  [!!] $tool — NOT FOUND (may need manual install)"
    fi
done
echo ""
echo "[+] Deployment complete. All security assessment tools are ready."
echo "[!] Note: Start Neo4j before AD assessments: sudo systemctl start neo4j"
