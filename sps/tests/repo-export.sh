#!/usr/bin/env bash
# Exporta el catálogo (PostgreSQL) a una carpeta lista para firmar y publicar, y COMPRUEBA que lo que
# dice la base de datos coincide con los archivos reales (tamaño y SHA-256); si no, aborta.
# Uso:  repo-export.sh <canal> <repo> <arch> <carpeta-con-paquetes> <carpeta-salida> [horas-de-validez=168]
# La carpeta de paquetes es plana; la salida sigue el diseño de la mirror: index.json(.sig) y, por tipo,
# apps/, tools/ y libs/ (<salida> = pkg/<canal>/<repo>/<arch>/).
# Conexión a PostgreSQL: variables estándar (PGHOST, PGPORT, PGDATABASE, PGUSER...) o PSQL="psql -h ...".
set -euo pipefail
[ "$#" -ge 5 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
channel="$1" repo="$2" arch="$3" pool="$4" out="$5" hours="${6:-168}"
for v in "$channel" "$repo" "$arch"; do
  [[ "$v" =~ ^[a-z0-9][a-z0-9._-]*$ ]] || { echo "nombre inválido '$v'" >&2; exit 2; }
done
[[ "$hours" =~ ^[0-9]+$ ]] || { echo "horas inválidas '$hours'" >&2; exit 2; }
[ -d "$pool" ] || { echo "no existe la carpeta de paquetes $pool" >&2; exit 1; }
command -v jq >/dev/null || { echo "falta jq" >&2; exit 1; }
PSQL="${PSQL:-psql}"

mkdir -p "$out"; rm -f "$out"/index.json "$out"/index.json.sig; rm -rf "$out"/apps "$out"/tools "$out"/libs
$PSQL -X -At -v ON_ERROR_STOP=1 -c "select jsonb_pretty(export_index('$channel','$repo','$arch',$hours))" > "$out/index.json"
jq -e . "$out/index.json" >/dev/null || { echo "la base devolvió un JSON inválido" >&2; exit 1; }

n=0
while IFS=$'\t' read -r file sha size kind; do
  case "$kind" in app) kdir=apps ;; tool) kdir=tools ;; library) kdir=libs ;; *) echo "tipo de paquete desconocido '$kind' en $file" >&2; exit 1 ;; esac
  [ -f "$pool/$file" ]     || { echo "FALTA el archivo $pool/$file" >&2; exit 1; }
  [ -f "$pool/$file.sig" ] || { echo "FALTA la firma $pool/$file.sig" >&2; exit 1; }
  [ "$(stat -c %s "$pool/$file")" = "$size" ] || { echo "TAMAÑO distinto en $file (la base dice $size)" >&2; exit 1; }
  [ "$(sha256sum "$pool/$file" | cut -d' ' -f1)" = "$sha" ] || { echo "SHA-256 distinto en $file" >&2; exit 1; }
  mkdir -p "$out/$kdir"; cp "$pool/$file" "$pool/$file.sig" "$out/$kdir/"
  n=$((n + 1))
done < <(jq -r '.packages[] | [.file, .sha256, .size, .package_kind] | @tsv' "$out/index.json")
echo "exportado: $n paquete(s) + index.json en $out (sin firmar todavía)"
