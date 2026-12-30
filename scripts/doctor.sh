#!/usr/bin/env bash
# Checks a Fieldnotes deployment and explains anything that is wrong.
#   ./scripts/doctor.sh          report only
#   ./scripts/doctor.sh --fix    also repair what can be repaired safely
#
# Nothing here deletes data. The one change it makes to the database is to set
# the fieldnotes role's password to the value in .env.
set -uo pipefail
cd "$(dirname "$0")/.."

FIX=0
[ "${1:-}" = "--fix" ] && FIX=1
APP_UID=10001
fails=0
warns=0

ok()   { echo "  OK    $*"; }
warn() { echo "  WARN  $*"; warns=$((warns+1)); }
fail() { echo "  FAIL  $*"; fails=$((fails+1)); }
note() { echo "        $*"; }
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }
dc() { docker compose "$@"; }

echo "Fieldnotes check - $(pwd)"
echo

# ---------------------------------------------------------------- 1. layout
echo "Files"
if [ ! -f docker-compose.yml ]; then
  fail "docker-compose.yml not found - run this from the folder you unpacked the bundle into."
  exit 1
fi
ok "docker-compose.yml found"
if [ ! -f .env ]; then
  fail ".env is missing. Compose will pass an empty database password."
  note "Fix: ./scripts/setup.sh <hostname>"
  exit 1
fi
ok ".env found"

ENV_PW="$(grep -m1 '^POSTGRES_PASSWORD=' .env | cut -d= -f2-)"
ENV_KEY="$(grep -m1 '^FIELDNOTES_SECRET_KEY=' .env | cut -d= -f2-)"
if [ -z "$ENV_PW" ]; then
  fail "POSTGRES_PASSWORD in .env is empty."
elif [ "$ENV_PW" = "change-me" ]; then
  fail "POSTGRES_PASSWORD is still the 'change-me' placeholder."
else
  ok "POSTGRES_PASSWORD is set (${#ENV_PW} chars)"
fi
case "$ENV_KEY" in
  ""|change-me*) fail "FIELDNOTES_SECRET_KEY is unset or a placeholder - sessions and stored SSH credentials depend on it." ;;
  *) ok "FIELDNOTES_SECRET_KEY is set (${#ENV_KEY} chars)" ;;
esac
[ -f .env.backup ] || warn "No .env.backup. Keep a copy: losing the secret key makes saved team-server credentials unreadable."

COMPOSE_PW="$(dc config 2>/dev/null | grep -m1 'POSTGRES_PASSWORD:' | sed 's/.*POSTGRES_PASSWORD: *//' | tr -d '"')"
if [ -n "$ENV_PW" ] && [ "$COMPOSE_PW" != "$ENV_PW" ]; then
  fail "Compose resolves a different password than .env holds - are you in the right folder?"
fi
echo

# ---------------------------------------------------------------- 2. data dir
echo "Data directory"
for d in data data/inbox data/uploads data/teamservers; do
  if [ ! -d "$d" ]; then
    if [ "$FIX" = 1 ]; then mkdir -p "$d" && ok "created $d"; else fail "$d is missing (--fix creates it)"; fi
  fi
done
owner="$(stat -c '%u' data 2>/dev/null || echo '?')"
if [ "$owner" = "$APP_UID" ]; then
  ok "data/ is owned by uid $APP_UID"
else
  if [ "$FIX" = 1 ]; then
    as_root chown -R "$APP_UID" data && ok "chowned data/ to uid $APP_UID"
  else
    fail "data/ is owned by uid $owner, not $APP_UID - the app cannot write to it (--fix repairs)"
  fi
fi
# Files testers dropped in may be unreadable to the worker.
stray="$(as_root find data/inbox -type f ! -uid "$APP_UID" 2>/dev/null | wc -l)"
if [ "${stray:-0}" -gt 0 ]; then
  if [ "$FIX" = 1 ]; then
    as_root chown -R "$APP_UID" data/inbox
    as_root chmod -R a+rwX data/inbox
    ok "repaired ownership on $stray file(s) in data/inbox"
  else
    warn "$stray file(s) in data/inbox are not owned by uid $APP_UID; the worker may not be able to read or move them (--fix repairs)"
  fi
fi
if command -v setfacl >/dev/null 2>&1; then
  if getfacl -p data/inbox 2>/dev/null | grep -q "default:user:${APP_UID}:"; then
    ok "data/inbox has a default ACL for uid $APP_UID (new drops stay readable)"
  elif [ "$FIX" = 1 ]; then
    as_root setfacl -R -m "u:${APP_UID}:rwX" data/inbox
    as_root setfacl -R -d -m "u:${APP_UID}:rwX" data/inbox
    ok "added default ACL on data/inbox"
  else
    warn "data/inbox has no default ACL - files copied in later can arrive unreadable (--fix adds it)"
  fi
else
  warn "'setfacl' not installed (apt install acl) - recommended so dropped files stay readable"
fi
if find data/inbox -maxdepth 0 -perm -1000 2>/dev/null | grep -q .; then
  if [ "$FIX" = 1 ]; then as_root chmod -R a-t data/inbox && ok "removed sticky bit from data/inbox"
  else warn "data/inbox has the sticky bit set - it stops the worker moving files into processed/ (--fix removes it)"; fi
fi
echo

# ---------------------------------------------------------------- 3. containers
echo "Containers"
if ! docker info >/dev/null 2>&1; then
  fail "Cannot talk to Docker. Is the service running (sudo systemctl start docker) and your user in the docker group?"
  echo; echo "Summary: $fails problem(s), $warns warning(s)"; exit 1
fi
for svc in db app worker proxy; do
  state="$(dc ps --format '{{.Service}} {{.State}}' 2>/dev/null | awk -v s="$svc" '$1==s {print $2}')"
  case "${state:-missing}" in
    running) ok "$svc is running" ;;
    restarting) fail "$svc is restarting in a loop - see: docker compose logs --tail=30 $svc" ;;
    missing) fail "$svc is not up - start it with: docker compose up -d" ;;
    *) warn "$svc is '$state'" ;;
  esac
done
echo

# ---------------------------------------------------------------- 4. database auth
echo "Database"
if dc ps --format '{{.Service}} {{.State}}' 2>/dev/null | grep -q '^db running'; then
  # Connecting over TCP forces real password auth; the unix socket is trusted.
  if dc exec -T db env PGPASSWORD="$ENV_PW" psql -h 127.0.0.1 -U fieldnotes -d fieldnotes -c 'select 1' >/dev/null 2>&1; then
    ok "the password in .env works against the database"
  else
    if [ "$FIX" = 1 ]; then
      esc="${ENV_PW//\'/\'\'}"
      if dc exec -T db psql -U fieldnotes -d fieldnotes -c "ALTER USER fieldnotes WITH PASSWORD '$esc';" >/dev/null 2>&1; then
        ok "database password reset to match .env (your data is untouched)"
        dc up -d >/dev/null 2>&1 && note "restarted the app and worker"
      else
        fail "could not reset the database password - see: docker compose logs --tail=20 db"
      fi
    else
      fail "the database rejects the password in .env (this is why the app restarts)"
      note "Fix without losing data:  ./scripts/doctor.sh --fix"
    fi
  fi
else
  warn "database container is not running, skipping the password check"
fi
echo

# ---------------------------------------------------------------- 5. app + proxy
echo "Web"
if dc exec -T app python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health')" >/dev/null 2>&1; then
  ok "the app answers on port 8000 inside its container"
else
  fail "the app is not answering - see: docker compose logs --tail=30 app"
fi
if curl -ks https://localhost/api/health >/dev/null 2>&1; then
  ok "the proxy serves https://localhost"
else
  warn "https://localhost did not answer - see: docker compose logs --tail=20 proxy"
fi
HOSTNAME_ENV="$(grep -m1 '^FIELDNOTES_HOSTNAME=' .env | cut -d= -f2-)"
if [ -n "$HOSTNAME_ENV" ]; then
  if grep -q "$HOSTNAME_ENV\|FIELDNOTES_HOSTNAME" deploy/Caddyfile 2>/dev/null; then
    ok "the certificate covers $HOSTNAME_ENV"
    getent hosts "$HOSTNAME_ENV" >/dev/null 2>&1 \
      || warn "$HOSTNAME_ENV does not resolve on this machine - add it to /etc/hosts or DNS"
  fi
  note "Browse to https://${HOSTNAME_ENV} (or https://localhost). Other names and bare"
  note "IPs need adding to the site line in deploy/Caddyfile, then: docker compose restart proxy"
fi
echo
echo "Summary: $fails problem(s), $warns warning(s)"
[ "$FIX" = 0 ] && [ "$fails" -gt 0 ] && echo "Many of these are repaired by: ./scripts/doctor.sh --fix"
exit 0
