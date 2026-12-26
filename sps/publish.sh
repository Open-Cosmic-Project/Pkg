#!/usr/bin/env bash
# Publica uno o más .sps ya firmados en la mirror (canal eventhorizon / main / arm64).
# uso: publish.sh ruta/al/paquete-arm64.sps [otro.sps ...]
# Copia cada paquete (y su .sig) al pool si no está ahí, hace `cosmic-repo add` y luego `release`.
# El pool debe tener TODOS los paquetes: lo que falte en él desaparece del índice.
# La clave del repositorio (4150DAE6...) y su contraseña las resuelve gpg como hasta ahora.
set -euo pipefail

ROOT=/home/angelito/Dev/OpenCosmicProject
POOL=/home/angelito/Dev/incoming/pool
DEV_FPR=180EEE1FE766DAA528E0ADC0A6AD28001DE45779
REPO_FPR=4150DAE6784C8F6A9A0DF72F2F0565AD7CDFC375
DEST=spspub@192.168.1.17:/srv/sps
export PSQL="ssh spsrepo@192.168.1.17 psql -d sps"

[ "$#" -ge 1 ] || { sed -n '2,3p' "$0" | sed 's/^# //' >&2; exit 2; }
for f in "$@"; do
  [ -f "$f" ] || { echo "no existe: $f" >&2; exit 1; }
  [ -f "$f.sig" ] || { echo "falta la firma: $f.sig" >&2; exit 1; }
  case "$f" in *-arm64.sps) ;; *) echo "esperaba un paquete *-arm64.sps: $f" >&2; exit 1 ;; esac
done

mkdir -p "$POOL"
cd "$ROOT"
for f in "$@"; do
  name="$(basename "$f")"
  if [ ! -e "$POOL/$name" ]; then cp -- "$f" "$f.sig" "$POOL/"; fi
  cargo run -q -p cosmic-repo -- add "$POOL/$name" eventhorizon main "$DEV_FPR"
done

echo "pool ($(ls "$POOL"/*.sps | wc -l) paquetes):"
ls "$POOL"/*.sps | sed 's/^/  /'

VALID_HOURS=720 PSQL="ssh spsrepo@192.168.1.17 psql -d sps" \
  cargo run -q -p cosmic-repo -- release eventhorizon main arm64 "$POOL" "$REPO_FPR" \
  "$ROOT/pkg/sps/keys/dev" "$DEST"
echo "publicado."
