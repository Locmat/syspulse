#!/usr/bin/env bash
set -euo pipefail

# Idempotent installer for Red Hat Enterprise Linux 9 / Rocky / AlmaLinux
INSTALL_DIR="/opt/syspulse"
ENV_DIR="/etc/syspulse"
ENV_FILE="${ENV_DIR}/agent.env"
SERVICE_DEST="/etc/systemd/system/syspulse-agent.service"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo ./install-rhel.sh)" >&2
  exit 1
fi

echo "[1/5] Installing Python 3.12 runtime via dnf..."
dnf install -y python3.12 python3.12-pip

if ! id -u syspulse >/dev/null 2>&1; then
  echo "[2/5] Creating dedicated syspulse service account..."
  useradd --system --home-dir "${INSTALL_DIR}" --shell /sbin/nologin syspulse
else
  echo "[2/5] Service account syspulse already exists."
fi

echo "[3/5] Installing agent into ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}" "${ENV_DIR}"
cp -r agent pyproject.toml README.md "${INSTALL_DIR}/"
python3.12 -m venv "${INSTALL_DIR}/.venv"
"${INSTALL_DIR}/.venv/bin/pip" install --no-cache-dir --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install --no-cache-dir "${INSTALL_DIR}"
chown -R syspulse:syspulse "${INSTALL_DIR}"

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[4/5] Writing default environment file ${ENV_FILE}..."
  cat <<'EOF' > "${ENV_FILE}"
SYSPULSE_API_URL=http://localhost:8000
SYSPULSE_API_KEY=replace-with-key-vault-secret
SYSPULSE_INTERVAL=15
EOF
  chmod 0600 "${ENV_FILE}"
  chown root:syspulse "${ENV_FILE}"
fi

echo "[5/5] Installing and enabling systemd unit..."
cp deploy/systemd/syspulse-agent.service "${SERVICE_DEST}"
systemctl daemon-reload
systemctl enable --now syspulse-agent.service
systemctl status syspulse-agent.service --no-pager
