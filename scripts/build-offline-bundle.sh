#!/usr/bin/env bash
# Run on an internet-connected build box. Produces a single tarball that can be
# carried into an air-gapped client network:
#
#   fieldnotes-offline-<version>.tar.gz
#     images.tar.gz      - fieldnotes, postgres, caddy images (docker save)
#     docker-compose.yml, deploy/, scripts/, .env.example, README.md
#
# On the target:  tar xzf fieldnotes-offline-*.tar.gz && cd fieldnotes
#                 docker load -i images.tar.gz && ./scripts/setup.sh && docker compose up -d
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:-$(date +%Y%m%d)}"
export FIELDNOTES_VERSION="$VERSION"

docker build -t "fieldnotes:${VERSION}" -t fieldnotes:latest .
docker pull postgres:16-alpine
docker pull caddy:2-alpine

out="dist/fieldnotes"
rm -rf dist && mkdir -p "$out"
docker save "fieldnotes:${VERSION}" fieldnotes:latest postgres:16-alpine caddy:2-alpine | gzip > "$out/images.tar.gz"
cp -r docker-compose.yml deploy scripts .env.example README.md "$out/"
sed -i.bak "s|FIELDNOTES_VERSION:-latest|FIELDNOTES_VERSION:-${VERSION}|" "$out/docker-compose.yml" && rm "$out/docker-compose.yml.bak"
( cd dist && tar czf "fieldnotes-offline-${VERSION}.tar.gz" fieldnotes )
sha256sum "dist/fieldnotes-offline-${VERSION}.tar.gz" | tee "dist/fieldnotes-offline-${VERSION}.tar.gz.sha256"
echo "Bundle: dist/fieldnotes-offline-${VERSION}.tar.gz"
