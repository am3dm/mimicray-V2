#!/usr/bin/env bash
# tests/integration/teardown.sh — stop and remove test containers safely
set -euo pipefail

echo "[Teardown] Stopping and removing integration-test containers..."
for c in dvwa mets-ssh; do
  if docker ps --format '{{.Names}}' | grep -q "^${c}$"; then
    echo "[Teardown] Stopping $c..."
    docker stop "$c" > /dev/null 2>&1 || true
  fi
  if docker ps -a --format '{{.Names}}' | grep -q "^${c}$"; then
    echo "[Teardown] Removing $c..."
    docker rm "$c" > /dev/null 2>&1 || true
  fi
done
echo "[Teardown] ✓ done"
