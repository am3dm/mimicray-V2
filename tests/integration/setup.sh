#!/usr/bin/env bash
# tests/integration/setup.sh — pull and start Docker containers for integration tests
set -euo pipefail

CONTAINERS=(
  "dvwa=vulnerables/web-dvwa:latest=DVWA penetration testing lab on :8080"
  "mettob=(Metasploitable) on :2222"
)

echo "[Setup] Pulling test containers (may take a few minutes)..."
docker pull rastasheep/ubuntu-sshd:latest 2>&1 | tail -1 || echo "Note: rastasheep/ubuntu-sshd image not available, trying alternatives..."

# Start DVWA (always available)
if ! docker ps -a --format '{{.Names}}' | grep -q '^dvwa$'; then
  echo "[Setup] Starting dvwa (port 8080)..."
  docker run -d --name dvwa -p 8080:80 vulnerables/web-dvwa:latest > /dev/null 2>&1 || \
    echo "[Setup] ⚠️  dvwa container failed to start — port 8080 may be in use"
else
  echo "[Setup] dvwa container already exists - starting..."
  docker start dvwa > /dev/null 2>&1 || echo "[Setup] ⚠️  dvwa already running"
fi

# Try SSH test container
if ! docker ps -a --format '{{.Names}}' | grep -q '^mets-ssh$'; then
  echo "[Setup] Trying to start SSH test container (port 2222)..."
  docker run -d --name mets-ssh -p 2222:22 rastasheep/ubuntu-sshd:latest > /dev/null 2>&1 \
    || echo "[Setup] ⚠️  mets-ssh unavailable — skipping SSH integration test"
else
  echo "[Setup] mets-ssh already exists — starting..."
  docker start mets-ssh > /dev/null 2>&1
fi

# Fallback: use any running container or localhost itself with a deliberate vulnerability scan
echo "[Setup] Waiting 5 s for container initialization..."
sleep 5

echo "[Setup] Done. Running health checks..."
CONTAINED=""
TRYPORT="$( (docker exec dvwa curl -sf http://localhost/ 2>/dev/null) || echo fail )"
if [ "$TRYPORT" != "fail" ]; then CONTAINED="dvwa"; fi
echo "[Setup] Health: dvwa=${CONTAINED:+OK} dvwa=${CONTAINED:-MISSING}"

echo "[Setup] ✓ setup complete"
