#!/usr/bin/env bash
# Construye y firma el .sps de una herramienta (package_kind "tool") a partir de un árbol ya compilado.
# El árbol es la raíz del paquete: bin/<id> más lo que necesite (share/...). Sin enlaces simbólicos.
# Uso:  mk-tool-package.sh <id> <arbol> <arch: x86_64|arm64|riscv64> <versión> <carpeta-salida> <secreta.asc> [descripción]
# Variables: SPS_KEY_PASS_ENV=<VAR con la frase de la clave>   (la frase NUNCA va como argumento)
#            SPS_ENGINE_BIN=<ruta a sps-engine>   (por defecto compila el de este repo, en el equipo)
#            SPS_PERMISSIONS=<lista separada por comas>   permisos que declara la tool (p. ej. hardware-info)
#            SPS_DEPENDENCIES=<lista separada por comas>   bibliotecas que necesita (p. ej. libopus,libdav1d>=1.4,libx<2)
# Deja <salida>/<id>-<versión>-<arch>.sps y su .sig.
set -Eeuo pipefail
trap 'rc=$?; echo "ERROR: falló (código $rc) en la línea $LINENO: $BASH_COMMAND" >&2' ERR
[ "$#" -ge 6 ] || { sed -n '2,9p' "$0" >&2; exit 2; }
ID="$1" TREE="$(realpath "$2")" ARCH="$3" VERSION="$4" OUT="$(mkdir -p "$5" && cd "$5" && pwd)" SECRET="$(realpath "$6")"
DESC="${7:-$ID}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "$ARCH" in x86_64|arm64|riscv64) ;; *) echo "arquitectura '$ARCH' no válida (x86_64|arm64|riscv64)" >&2; exit 2 ;; esac
case "$ID" in ""|*[!abcdefghijklmnopqrstuvwxyz0123456789_-]*) echo "id no válido: '$ID'" >&2; exit 2 ;; esac
case "$VERSION" in ""|*[!0123456789A-Za-z._+~-]*) echo "versión no válida: '$VERSION'" >&2; exit 2 ;; esac
[ -d "$TREE" ] || { echo "no existe el árbol: $TREE" >&2; exit 1; }
[ -x "$TREE/bin/$ID" ] || { echo "falta $TREE/bin/$ID (ejecutable)" >&2; exit 1; }
[ -f "$SECRET" ] || { echo "no existe la clave secreta: $SECRET" >&2; exit 1; }
[ -z "$(find "$TREE" -type l -print -quit)" ] || { echo "el árbol tiene enlaces simbólicos y .sps no los admite:" >&2; find "$TREE" -type l >&2; exit 1; }
PERMS_JSON=""
if [ -n "${SPS_PERMISSIONS:-}" ]; then
  IFS=',' read -ra _perms <<< "$SPS_PERMISSIONS"
  for pm in "${_perms[@]}"; do
    case "$pm" in ""|*[!abcdefghijklmnopqrstuvwxyz0123456789-]*) echo "permiso no válido: '$pm'" >&2; exit 2 ;; esac
    PERMS_JSON="${PERMS_JSON:+$PERMS_JSON,}\"$pm\""
  done
fi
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

# Copia del árbol sin archivos de trabajo (.version) y con el manifiesto de entrada plano.
mkdir -p "$W/src"
tar -C "$TREE" --exclude=./.version -cf - . | tar -C "$W/src" -xf -
printf '{"id":"%s","package_kind":"tool","version":"%s","arch":"%s","description":"%s"%s%s}\n' "$ID" "$VERSION" "$ARCH" "$DESC" \
  "${PERMS_JSON:+,\"declared_permissions\":[$PERMS_JSON]}" \
  "${DEPS_JSON:+,\"dependencies\":[$DEPS_JSON]}" > "$W/src/manifest.in.json"

"$ENG" build --src "$W/src" --out "$OUT" --key "$SECRET" ${PASSARG[@]+"${PASSARG[@]}"}
PKG="$OUT/$ID-$VERSION-$ARCH.sps"
[ -f "$PKG" ] && [ -f "$PKG.sig" ] || { echo "no se generó $PKG(.sig)" >&2; exit 1; }
echo "LISTO: $PKG"
