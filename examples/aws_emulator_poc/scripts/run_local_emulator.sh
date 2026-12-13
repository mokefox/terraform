#!/usr/bin/env bash
set -euo pipefail

# -----------------------------------------------------------------------------
# AWS Emulator Local Runner
# Starts AWS Emulator in a local container (or native process if present).
# Reference: https://dev.classmethod.jp/articles/aws-emulator-local-try/
# -----------------------------------------------------------------------------

PORT="${PORT:-9297}"
CONTAINER_NAME="aws-emulator-${PORT}"
EMULATOR_DIR="${HOME}/.aws/emulator"

mkdir -p "${EMULATOR_DIR}"

if command -v aws-emulator >/dev/null 2>&1; then
  echo "==> Native aws-emulator found. Starting locally on port ${PORT}..."
  aws-emulator -b 0.0.0.0 -p "${PORT}" --telemetry off
  exit 0
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: Neither 'aws-emulator' nor 'docker' is installed." >&2
  exit 1
fi

if docker ps -q --filter "name=${CONTAINER_NAME}" | grep -q .; then
  echo "==> Container ${CONTAINER_NAME} is already running."
  exit 0
fi

echo "==> Starting AWS Emulator via Docker on 127.0.0.1:${PORT}..."
docker run -d --rm \
  --name "${CONTAINER_NAME}" \
  --memory=2g --memory-swap=2g \
  -p "127.0.0.1:${PORT}:${PORT}" \
  -e HOME="${HOME}" \
  -v "${EMULATOR_DIR}:${EMULATOR_DIR}" \
  ghcr.io/xsavikx/aws-emulator -p "${PORT}" --telemetry off

echo "==> Waiting for AWS Emulator to initialize certificates and endpoints..."
for i in {1..30}; do
  if [ -f "${EMULATOR_DIR}/${PORT}/ca.pem" ] && [ -f "${EMULATOR_DIR}/${PORT}/emulator_credentials" ]; then
    echo "==> AWS Emulator is ready! Credentials generated in ${EMULATOR_DIR}/${PORT}/"
    exit 0
  fi
  sleep 1
done

echo "Warning: Timeout waiting for credentials file generation in ${EMULATOR_DIR}/${PORT}/"
