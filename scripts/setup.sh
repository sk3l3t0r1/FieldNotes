#!/usr/bin/env bash
# First-time setup: writes .env with random secrets and prepares ./data.
#
# Safe to re-run. It never rewrites secrets that are already in use, because
# the database stores the password it was created with and the admin account
# stores the password it was created with - changing .env afterwards only makes
# the two disagree. Run scripts/doctor.sh if they already have.
set -euo pipefail
cd "$(dirname "$0")/.."

APP_UID=10001
VOLUME="$(grep -m1 '^name:' docker-compose.yml | awk '{print $2}')_pgdata"

rand() {
  # Bounded input so 'tr' finishes on its own: piping /dev/urandom into head
  # kills tr with SIGPIPE, which under 'set -o pipefail' aborts the script.
  local n="$1" out=""
  while [ "${#out}" -lt "$n" ]; do
    out+="$(head -c 256 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
  done
  printf '%s' "${out:0:$n}"
}
have_db_volume() { docker volume inspect "$VOLUME" >/dev/null 2>&1; }
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }

# ---------------------------------------------------------------- .env
if [ ! -f .env ]; then
  host="${1:-fieldnotes.local}"
  admin_pw="$(rand 20)"
  sed -e "s|^FIELDNOTES_SECRET_KEY=.*|FIELDNOTES_SECRET_KEY=$(rand 64)|" \
      -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand 32)|" \
      -e "s|^FIELDNOTES_ADMIN_PASSWORD=.*|FIELDNOTES_ADMIN_PASSWORD=${admin_pw}|" \
      -e "s|^FIELDNOTES_HOSTNAME=.*|FIELDNOTES_HOSTNAME=${host}|" \
      -e "s|^FIELDNOTES_INBOX_HOST_PATH=.*|FIELDNOTES_INBOX_HOST_PATH=$(pwd)/data/inbox|" \
      .env.example > .env
  chmod 600 .env
  echo "Wrote .env for https://${host}"
  echo
  echo "  ADMIN LOGIN:  admin / ${admin_pw}"
  echo "  Write that down now. After the first start, change it in the web UI"
  echo "  under Account - the .env value is only read when the account is created."
  echo
  if have_db_volume; then
    echo "WARNING: a database volume (${VOLUME}) already exists from an earlier install."
    echo "  It still holds the OLD password, so the app will fail to connect."
    echo "  Run ./scripts/doctor.sh --fix after starting, or delete it with:"
    echo "      docker compose down -v      # destroys any data already ingested"
    echo
  fi
else
  echo ".env already exists - keeping its secrets."
  placeholders="$(grep -c 'change-me' .env || true)"
  if [ "$placeholders" != "0" ]; then
    if have_db_volume; then
      echo "WARNING: .env still contains ${placeholders} 'change-me' placeholder(s), but a"
      echo "  database already exists. Run ./scripts/doctor.sh to see what to do."
    else
      echo "Filling in ${placeholders} 'change-me' placeholder(s) with random values."
      admin_pw="$(rand 20)"
      sed -i -e "s|^FIELDNOTES_SECRET_KEY=change-me.*|FIELDNOTES_SECRET_KEY=$(rand 64)|" \
             -e "s|^POSTGRES_PASSWORD=change-me.*|POSTGRES_PASSWORD=$(rand 32)|" \
             -e "s|^FIELDNOTES_ADMIN_PASSWORD=change-me.*|FIELDNOTES_ADMIN_PASSWORD=${admin_pw}|" .env
      chmod 600 .env
      echo "  ADMIN LOGIN:  admin / ${admin_pw}"
    fi
  fi
fi

# Keep a copy: losing FIELDNOTES_SECRET_KEY makes stored SSH credentials unreadable.
if [ ! -f .env.backup ]; then
  cp .env .env.backup && chmod 600 .env.backup
  echo "Saved a copy of .env as .env.backup"
fi

# ---------------------------------------------------------------- ./data
mkdir -p data/inbox data/uploads data/teamservers
as_root chown -R "$APP_UID" data 2>/dev/null \
  || echo "NOTE: run 'sudo chown -R ${APP_UID} data' so the containers can write to ./data"

# Testers drop files into data/inbox from their own accounts, so the worker
# (uid 10001) must be able to read and move whatever lands there. A default ACL
# applies to files created later; without it, scp'd files arrive mode 600 and
# the worker cannot read them. No sticky bit: it would stop the worker moving
# files it does not own into processed/.
if command -v setfacl >/dev/null 2>&1; then
  as_root setfacl -R -m "u:${APP_UID}:rwX" data/inbox
  as_root setfacl -R -d -m "u:${APP_UID}:rwX" data/inbox
  as_root chmod -R a+rwX data/inbox
else
  as_root chmod -R 777 data/inbox
  echo "NOTE: 'setfacl' not found (install the 'acl' package). Falling back to"
  echo "  world-writable data/inbox. Files copied in later may still arrive"
  echo "  unreadable to the worker; ./scripts/doctor.sh --fix repairs them."
fi

echo
echo "Ready. Start with:  docker compose up -d"
echo "Then check it with: ./scripts/doctor.sh"
