#!/usr/bin/env bash
# Construye y firma el .sps de una BIBLIOTECA (package_kind "library") a partir de un árbol ya compilado.
# El árbol es la raíz del paquete: lib/*.so* más lo que necesite (share/licenses/<id>/...). Una biblioteca no tiene bin/<id>.
# .sps no admite enlaces simbólicos, así que el script los resuelve solo: copia el contenido real, quita los enlaces de
# desarrollo (libx.so) y deja UN archivo por biblioteca con el nombre de su SONAME (libx.so.1), que es lo que busca el cargador.
# Uso:  mk-lib-package.sh <id> <arbol> <arch: x86_64|arm64|riscv64> <versión> <carpeta-salida> <secreta.asc> [descripción]
# Variables: SPS_KEY_PASS_ENV=<VAR con la frase de la clave>   (la frase NUNCA va como argumento)
#            SPS_ENGINE_BIN=<ruta a sps-engine>   (por defecto compila el de este repo, en el equipo)
#            SPS_DEPENDENCIES=<lista separada por comas>   otras bibliotecas que necesita (p. ej. libogg,libx>=1.2,liby<3)
# Deja <salida>/<id>-<versión>-<arch>.sps y su .sig.
set -Eeuo pipefail
trap 'rc=$?; echo "ERROR: falló (código $rc) en la línea $LINENO: $BASH_COMMAND" >&2' ERR
[ "$#" -ge 6 ] || { sed -n '2,10p' "$0" >&2; exit 2; }
ID="$1" TREE="$(realpath "$2")" ARCH="$3" VERSION="$4" OUT="$(mkdir -p "$5" && cd "$5" && pwd)" SECRET="$(realpath "$6")"
DESC="${7:-$ID}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "$ARCH" in x86_64|arm64|riscv64) ;; *) echo "arquitectura '$ARCH' no válida (x86_64|arm64|riscv64)" >&2; exit 2 ;; esac
case "$ID" in ""|*[!abcdefghijklmnopqrstuvwxyz0123456789_-]*) echo "id no válido: '$ID'" >&2; exit 2 ;; esac
case "$VERSION" in ""|*[!0123456789A-Za-z._+~-]*) echo "versión no válida: '$VERSION'" >&2; exit 2 ;; esac
[ -d "$TREE/lib" ] || { echo "falta $TREE/lib (las bibliotecas van en lib/)" >&2; exit 1; }
[ -f "$SECRET" ] || { echo "no existe la clave secreta: $SECRET" >&2; exit 1; }
DEPS_JSON=""
if [ -n "${SPS_DEPENDENCIES:-}" ]; then
  dep_re='^[a-z0-9][a-z0-9._+-]*((>=|<)[0-9][A-Za-z0-9._+~-]*)?$'
  IFS=',' read -ra _deps <<< "$SPS_DEPENDENCIES"
  for dp in "${_deps[@]}"; do
    [[ "$dp" =~ $dep_re ]] && [ "${#dp}" -le 160 ] || { echo "dependencia no válida: '$dp' (nombre, nombre>=versión o nombre<versión)" >&2; exit 2; }
    DEPS_JSON="${DEPS_JSON:+$DEPS_JSON,}\"$dp\""
  done
fi
PASSARG=(); [ -n "${SPS_KEY_PASS_ENV:-}" ] && PASSARG=(--passphrase-env "$SPS_KEY_PASS_ENV")

W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
if [ -n "${SPS_ENGINE_BIN:-}" ]; then
  ENG="$SPS_ENGINE_BIN"
else
  cargo build --release --manifest-path "$HERE/sps-engine/Cargo.toml" -q
  ENG="$HERE/sps-engine/target/release/sps-engine"
fi
[ -x "$ENG" ] || { echo "no encuentro el motor: $ENG" >&2; exit 1; }

# Copia del árbol siguiendo los enlaces (si alguno está roto, tar falla y se para), sin archivos de trabajo.
mkdir -p "$W/src"
tar -C "$TREE" --exclude=./.version --dereference -cf - . | tar -C "$W/src" -xf -

# lib/: un archivo por biblioteca, con el nombre de su SONAME.
(
  cd "$W/src/lib"
  shopt -s nullglob
  for f in *.so; do compgen -G "$f.*" > /dev/null && rm -f -- "$f"; done           # enlace de desarrollo: libx.so
  declare -A keep=()
  for f in *.so*; do                                                              # copias idénticas: gana el nombre más corto
    [ -f "$f" ] || continue
    h="$(sha256sum -- "$f" | cut -d' ' -f1)"
    k="${keep[$h]:-}"
    if [ -z "$k" ]; then keep[$h]="$f"
    elif [ "${#f}" -lt "${#k}" ]; then rm -f -- "$k"; keep[$h]="$f"
    else rm -f -- "$f"; fi
  done
  files=(*.so*)
  [ "${#files[@]}" -gt 0 ] || { echo "lib/ no tiene ningún .so" >&2; exit 1; }
  if command -v readelf > /dev/null; then
    for f in "${files[@]}"; do
      so="$(readelf -d -- "$f" 2> /dev/null | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')"
      [ -z "$so" ] || [ "$so" = "$f" ] || { echo "$f tiene SONAME $so: el archivo debe llamarse $so" >&2; exit 1; }
    done
  else
    echo "aviso: no hay readelf; no se comprobó que cada archivo se llame como su SONAME" >&2
  fi
) || exit 1
[ -d "$W/src/share/licenses/$ID" ] || echo "aviso: falta share/licenses/$ID (licencia de la biblioteca)" >&2
[ -z "$(find "$W/src" -type l -print -quit)" ] || { echo "quedaron enlaces simbólicos:" >&2; find "$W/src" -type l >&2; exit 1; }

printf '{"id":"%s","package_kind":"library","version":"%s","arch":"%s","description":"%s"%s}\n' "$ID" "$VERSION" "$ARCH" "$DESC" \
  "${DEPS_JSON:+,\"dependencies\":[$DEPS_JSON]}" > "$W/src/manifest.in.json"

"$ENG" build --src "$W/src" --out "$OUT" --key "$SECRET" ${PASSARG[@]+"${PASSARG[@]}"}
PKG="$OUT/$ID-$VERSION-$ARCH.sps"
[ -f "$PKG" ] && [ -f "$PKG.sig" ] || { echo "no se generó $PKG(.sig)" >&2; exit 1; }
echo "LISTO: $PKG"
