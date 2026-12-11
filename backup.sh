#!/bin/bash
set -e
BACKUP_DIR="./backups"
mkdir -p "$BACKUP_DIR"
DATE=$(date +%Y%m%d_%H%M%S)
FILE="$BACKUP_DIR/media_security_$DATE.sql"
docker exec rgr-media-postgres pg_dump -U "${POSTGRES_USER:-postgres}" "${POSTGRES_DB:-media_security}" > "$FILE"

