#!/usr/bin/env bash
# Firma index.json con la clave del repositorio (OpenPGP, firma desasociada -> index.json.sig).
# Debe ejecutarse en la máquina de CONFIANZA donde vive la clave (tu PC / YubiKey), NUNCA en la mirror.
# Uso:  repo-sign.sh <carpeta> <huella-de-la-clave-del-repositorio>
set -euo pipefail
[ "$#" -eq 2 ] || { sed -n '2,5p' "$0" >&2; exit 2; }
dir="$1" fpr="$2"
[ -f "$dir/index.json" ] || { echo "no hay $dir/index.json" >&2; exit 1; }
gpg --batch --yes --local-user "$fpr" --detach-sign --output "$dir/index.json.sig" "$dir/index.json"
echo "firmado: $dir/index.json.sig"
