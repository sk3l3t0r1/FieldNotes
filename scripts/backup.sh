#!/usr/bin/env bash
# Backs up the database and ./data into backups/<timestamp>/
set -euo pipefail
cd "$(dirname "$0")/.."
ts=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "backups/$ts"
docker compose exec -T db pg_dump -U fieldnotes -Fc fieldnotes > "backups/$ts/fieldnotes.dump"
tar czf "backups/$ts/data.tar.gz" data
echo "Backup written to backups/$ts"
# Restore: docker compose exec -T db pg_restore -U fieldnotes -d fieldnotes --clean < backups/<ts>/fieldnotes.dump
