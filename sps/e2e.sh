#!/usr/bin/env bash
# Prueba de punta a punta: compila motor y CLI, y ejercita instalación firmada, ataques y (si hay gpg) interoperabilidad.
set -euo pipefail
cd "$(dirname "$0")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
export NO_COLOR=1
(cd sps-engine && cargo build --release -q) && CGO_ENABLED=0 go -C sps-cli build -o "$W/sps" ./cmd/sps
E="$PWD/sps-engine/target/release/sps-engine"; export SPS_ENGINE="$E"; S="$W/sps"
ok(){ echo "  ok  - $1"; }; fail(){ echo "FALLA - $1"; exit 1; }
mkdir -p "$W/src/bin"; echo 'echo hola' > "$W/src/bin/hola"; chmod 755 "$W/src/bin/hola"
echo '{"id":"hola","version":"1.0.0","arch":"any"}' > "$W/src/manifest.in.json"
"$E" keygen --out "$W/k" >/dev/null; "$E" keygen --out "$W/k2" >/dev/null
R="$W/root"; mkdir -p "$R/etc/sps.d/keys"; cp "$W/k/public.asc" "$R/etc/sps.d/keys/repo.asc"
"$S" -B "$W/src" -o "$W/out" --key "$W/k/secret.asc" >/dev/null
P="$W/out/hola-1.0.0-any.sps"
"$S" -U "$P" --root "$R" >/dev/null && [ -x "$R/usr/apps/hola/bin/hola" ] && ok "instalación firmada" || fail "instalación firmada"
[ "$("$S" -Qq --root "$R")" = "hola" ] && ok "consulta -Q" || fail "consulta"
R2="$W/root2"; mkdir -p "$R2/etc/sps.d/keys"; cp "$W/k/public.asc" "$R2/etc/sps.d/keys/repo.asc"
refuse(){ if "$S" -U "$1" --root "$R2" >/dev/null 2>&1; then fail "debió rechazarse: $2"; elif [ -e "$R2/usr/apps/hola" ]; then fail "instaló pese a fallar: $2"; else ok "rechaza $2"; fi; }
cp "$P" "$W/a.sps"; refuse "$W/a.sps" "paquete sin firma"
cp "$P" "$W/b.sps"; cp "$P.sig" "$W/b.sps.sig"; printf '\x01' | dd of="$W/b.sps" bs=1 seek=100 conv=notrunc 2>/dev/null; refuse "$W/b.sps" "paquete alterado"
"$E" build --src "$W/src" --out "$W/o2" --key "$W/k2/secret.asc" >/dev/null; refuse "$W/o2/hola-1.0.0-any.sps" "firmante no confiable"
"$S" -R hola --root "$R" --noconfirm >/dev/null && [ ! -e "$R/usr/apps/hola" ] && ok "eliminación" || fail "eliminación"
if command -v gpg >/dev/null; then
  export GNUPGHOME="$(mktemp -d /tmp/e2eg.XXXX)"; chmod 700 "$GNUPGHOME"
  gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key "E2E <e@x>" ed25519 cert never 2>/dev/null
  F=$(gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')
  gpg --batch --pinentry-mode loopback --passphrase '' --quick-add-key "$F" ed25519 sign never 2>/dev/null
  mkdir -p "$W/kg" "$W/og"; gpg --armor --export "$F" > "$W/kg/gpg.asc"
  "$E" build --src "$W/src" --out "$W/og" >/dev/null
  gpg --batch --pinentry-mode loopback --passphrase '' --armor --detach-sign -o "$W/og/hola-1.0.0-any.sps.sig" "$W/og/hola-1.0.0-any.sps" 2>/dev/null
  "$S" -U "$W/og/hola-1.0.0-any.sps" --root "$W/rootg" --keys "$W/kg" >/dev/null && ok "verifica una firma hecha con gpg" || fail "interop gpg"
  gpg --batch --import "$W/k/public.asc" 2>/dev/null
  gpg --batch --status-fd 1 --verify "$P.sig" "$P" 2>/dev/null | grep -q '^\[GNUPG:\] GOODSIG' && ok "gpg verifica una firma hecha por el motor" || fail "interop motor->gpg"
  rm -rf "$GNUPGHOME"
else echo "  --  gpg no instalado: se omite la interoperabilidad"; fi
echo "TODO BIEN"
