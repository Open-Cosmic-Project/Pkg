#!/usr/bin/env bash
# Construye sps-<version>-<arch>.sps: la CLI (sps) y el motor (sps-engine) JUNTOS, misma versión, en un solo paquete,
# lo firma, y (si la arquitectura es la del equipo) lo prueba: instalar en una raíz temporal, ejecutar el sps instalado
# SIN SPS_ENGINE (el motor se encuentra junto al ejecutable) y autoactualizarse con otra versión.
# Uso:  mk-sps-package.sh <arch: x86_64|arm64|riscv64> <carpeta-salida> <secreta.asc> <publica.asc> [versión]
# Variables: SPS_KEY_PASS_ENV=<VAR con la frase de la clave>   (la frase NUNCA va como argumento)
# Para otra arquitectura hace falta el destino de Rust (rustup target add ...) y un enlazador cruzado configurado.
set -Eeuo pipefail
trap 'rc=$?; echo "ERROR: falló (código $rc) en la línea $LINENO: $BASH_COMMAND" >&2' ERR
[ "$#" -ge 4 ] || { sed -n '2,8p' "$0" >&2; exit 2; }
ARCH="$1" OUT="$(mkdir -p "$2" && cd "$2" && pwd)" SECRET="$(realpath "$3")" PUBLIC="$(realpath "$4")"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="${5:-$(sed -n 's/^var version = "\(.*\)"$/\1/p' "$HERE/sps-cli/cmd/sps/main.go")}"
[ -n "$VERSION" ] || { echo "no pude deducir la versión; pásala como 5.º argumento" >&2; exit 2; }
case "$ARCH" in
  x86_64) GOARCH=amd64;   TRIPLE=x86_64-unknown-linux-gnu ;;
  arm64)  GOARCH=arm64;   TRIPLE=aarch64-unknown-linux-gnu ;;
  riscv64) GOARCH=riscv64; TRIPLE=riscv64gc-unknown-linux-gnu ;;
  *) echo "arquitectura '$ARCH' no válida (x86_64|arm64|riscv64)" >&2; exit 2 ;;
esac
HOST="$(uname -m)"; [ "$HOST" = aarch64 ] && HOST=arm64
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
export NO_COLOR=1
PASSARG=(); [ -n "${SPS_KEY_PASS_ENV:-}" ] && PASSARG=(--passphrase-env "$SPS_KEY_PASS_ENV")

echo "==> 1/5 compilando (motor nativo para empaquetar; motor y CLI de $ARCH para el paquete)"
cargo build --release --manifest-path "$HERE/sps-engine/Cargo.toml" -q
TOOL="$HERE/sps-engine/target/release/sps-engine"
if [ "$ARCH" = "$HOST" ]; then
  ENG="$TOOL"
else
  cargo build --release --target "$TRIPLE" --manifest-path "$HERE/sps-engine/Cargo.toml" -q
  ENG="$HERE/sps-engine/target/$TRIPLE/release/sps-engine"
fi
CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go -C "$HERE/sps-cli" build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$W/sps" ./cmd/sps

echo "==> 2/5 armando el paquete (sps y sps-engine en el mismo directorio)"
mk_src() { # destino versión
  mkdir -p "$1/bin"; install -m 0755 "$W/sps" "$1/bin/sps"; install -m 0755 "$ENG" "$1/bin/sps-engine"
  printf '{"id":"sps","package_kind":"tool","version":"%s","arch":"%s","description":"Secure-Package-System: CLI (sps) y motor (sps-engine), siempre juntos"}\n' "$2" "$ARCH" > "$1/manifest.in.json"
}
mk_src "$W/src" "$VERSION"

echo "==> 3/5 construyendo y firmando"
"$TOOL" build --src "$W/src" --out "$OUT" --key "$SECRET" ${PASSARG[@]+"${PASSARG[@]}"}
PKG="$OUT/sps-$VERSION-$ARCH.sps"
[ -f "$PKG" ] && [ -f "$PKG.sig" ] || { echo "no se generó $PKG(.sig)" >&2; exit 1; }
echo "    $PKG"

if [ "$ARCH" != "$HOST" ]; then
  echo "==> 4/5 y 5/5 omitidas: $ARCH no es la arquitectura de este equipo ($HOST); pruébalo en el destino"
  exit 0
fi

echo "==> 4/5 prueba: instalar en una raíz temporal y ejecutar el sps INSTALADO sin SPS_ENGINE"
R="$W/root"; mkdir -p "$R/etc/sps.d/keys"; cp "$PUBLIC" "$R/etc/sps.d/keys/dev.asc"
SPS_ENGINE="$ENG" "$W/sps" -U "$PKG" --root "$R" >/dev/null
INST="$R/usr/apps/tools/sps/bin"
[ -x "$INST/sps" ] && [ -x "$INST/sps-engine" ] || { echo "faltan binarios instalados en $INST" >&2; exit 1; }
[ "$(env -u SPS_ENGINE "$INST/sps" -Qq --root "$R")" = "sps" ] || { echo "el sps instalado no encontró su motor o no lista 'sps'" >&2; exit 1; }
[ "$(env -u SPS_ENGINE "$INST/sps" --version)" = "sps $VERSION" ] || { echo "la versión del sps instalado no es $VERSION" >&2; exit 1; }
echo "    ok: el sps instalado encuentra el motor que viene en su mismo paquete"

echo "==> 5/5 prueba: el sps instalado se actualiza a sí mismo"
mk_src "$W/src2" "$VERSION.selftest"
"$TOOL" build --src "$W/src2" --out "$W/out2" --key "$SECRET" ${PASSARG[@]+"${PASSARG[@]}"} >/dev/null
env -u SPS_ENGINE "$INST/sps" -U "$W/out2/sps-$VERSION.selftest-$ARCH.sps" --root "$R" >/dev/null
[ "$(env -u SPS_ENGINE "$INST/sps" --version)" = "sps $VERSION" ] || { echo "(el binario sigue siendo el mismo: solo cambió el manifiesto)" >&2; }
env -u SPS_ENGINE "$INST/sps" -Q --root "$R" | grep -qx "sps $VERSION.selftest" || { echo "la autoactualización no quedó registrada" >&2; exit 1; }
[ -x "$INST/sps-engine" ] && echo "    ok: tras autoactualizarse, sps y sps-engine siguen juntos y ejecutables"
echo "LISTO: $PKG"
