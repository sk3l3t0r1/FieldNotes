#!/usr/bin/env bash
# Sets a user's password directly in the database.
#   ./scripts/reset-admin-password.sh                 -> random password for 'admin'
#   ./scripts/reset-admin-password.sh alice           -> random password for 'alice'
#   ./scripts/reset-admin-password.sh alice S3cret99  -> that password for 'alice'
#
# Needed because FIELDNOTES_ADMIN_PASSWORD in .env is only read once, when the
# very first account is created. Editing .env later does not change any login.
set -euo pipefail
cd "$(dirname "$0")/.."

USER_NAME="${1:-admin}"
gen_pw() {
  local out=""
  while [ "${#out}" -lt 20 ]; do
    out+="$(head -c 256 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
  done
  printf '%s' "${out:0:20}"
}
NEW_PW="${2:-$(gen_pw)}"

docker compose exec -T -e FN_USER="$USER_NAME" -e FN_PW="$NEW_PW" app python <<'PY'
import os, sys
from app.db import SessionLocal
from app.models import User
from app.security import hash_password

name, pw = os.environ["FN_USER"], os.environ["FN_PW"]
db = SessionLocal()
u = db.query(User).filter_by(username=name).first()
if u is None:
    names = [x.username for x in db.query(User).all()]
    sys.exit(f"No user named {name!r}. Existing users: {', '.join(names) or '(none)'}")
u.password_hash = hash_password(pw)
u.is_active = True
db.commit()
print(f"Password updated for {u.username}" + (" (admin)" if u.is_admin else ""))
PY

echo
echo "  LOGIN:  ${USER_NAME} / ${NEW_PW}"
echo "  Change it in the web UI under Account when you are done."
