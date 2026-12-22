#!/usr/bin/env bash
# Prueba real de sps -S: CLI Go + motor Rust + HTTP + índice firmado (gpg) + .sps firmados por el motor.
# Uso: e2e-install.sh <sps> <sps-engine>
set -euo pipefail
SPS="$1"; ENG="$2"; export NO_COLOR=1
W="$(mktemp -d)"; export GNUPGHOME="$W/g"; mkdir -m 700 "$GNUPGHOME"
pids=(); trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$W"' EXIT
ok(){ echo "  ok  - $1"; }; fail(){ echo "FALLA - $1"; exit 1; }
gpg --batch --quiet --passphrase '' --quick-generate-key 'Repo <r@t>' ed25519 sign 1y 2>/dev/null
RFPR="$(gpg --batch --with-colons --list-keys Repo | awk -F: '/^fpr:/{print $10; exit}')"
"$ENG" keygen --out "$W/dev" >/dev/null; "$ENG" keygen --out "$W/evil" >/dev/null
DFPR="$(gpg --show-keys --with-colons "$W/dev/public.asc" | awk -F: '/^fpr:/{print $10; exit}')"
mkpkg() { # nombre version dir clave [tipo=app]
  local s="$W/src-$1-$2" k="${5:-app}"; rm -rf "$s"; mkdir -p "$s/bin"; echo "echo $1 $2" > "$s/bin/st"; chmod 755 "$s/bin/st"
  echo "{\"id\":\"$1\",\"package_kind\":\"$k\",\"version\":\"$2\",\"arch\":\"arm64\"}" > "$s/manifest.in.json"
  mkdir -p "$3"; "$ENG" build --src "$s" --out "$3" --key "$4/secret.asc" >/dev/null
}
mkindex() { # dir generated  (todos los .sps de apps/, tools/ y libs/; el tipo sale del manifiesto firmado)
  local d="$1" list="[]" f
  for f in "$d"/apps/*.sps "$d"/tools/*.sps "$d"/libs/*.sps; do
    [ -f "$f" ] || continue
    local b base n v k; b="$(basename "$f")"; base="${b%-arm64.sps}"; n="${base%-*}"; v="${base##*-}"
    k="$(tar --zstd -xOf "$f" .SPS/manifest.json | jq -r .package_kind)"
    [ "$n" = liar-test ] && k=tool   # prueba 12: el índice miente sobre el tipo
    list="$(jq -n --argjson l "$list" --arg n "$n" --arg k "$k" --arg v "$v" --arg f "$b" --argjson s "$(stat -c %s "$f")" \
      --arg h "$(sha256sum "$f" | cut -d' ' -f1)" --arg m "$(tar --zstd -xOf "$f" .SPS/manifest.json | sha256sum | cut -d' ' -f1)" --arg dv "$DFPR" \
      '$l + [{name:$n,package_kind:$k,version:$v,file:$f,size:$s,sha256:$h,manifest_sha256:$m,tag:"t",developer:$dv}]')"
  done
  jq -n --arg g "$2" --arg e "$(date -u -d '+7 days' +%FT%TZ)" --argjson p "$list" \
    '{format:2,channel:"nebula",repo:"main",arch:"arm64",generated_at:$g,expires_at:$e,revoked_keys:[],packages:$p}' > "$d/index.json"
  rm -f "$d/index.json.sig"; gpg --batch --yes --local-user "$RFPR" --detach-sign --output "$d/index.json.sig" "$d/index.json"
}
A="$W/mirA/pkg/nebula/main/arm64"; B="$W/mirB/pkg/nebula/main/arm64"; mkdir -p "$A/apps"
mkpkg sps-test 1.0.0 "$A/apps" "$W/dev"; mkindex "$A" "$(date -u -d '-2 hours' +%FT%TZ)"
mkdir -p "$(dirname "$B")"; cp -r "$A" "$B"
serve() { (cd "$1" && exec python3 -m http.server "$2" --bind 127.0.0.1 >/dev/null 2>&1) & pids+=($!); }
serve "$W/mirA" 18091; serve "$W/mirB" 18092; sleep 1
ROOT="$W/root"; mkdir -p "$ROOT/etc/sps.d/repo-keys" "$ROOT/etc/sps.d/keys"
gpg --batch --armor --export "$RFPR" > "$ROOT/etc/sps.d/repo-keys/repo.asc"; cp "$W/dev/public.asc" "$ROOT/etc/sps.d/keys/dev.asc"
printf 'Channel = nebula\nArch = arm64\n' > "$ROOT/etc/sps.d/sps.conf"
ml() { printf '%s\n' "$@" | sed 's/^/Server = /' > "$ROOT/etc/sps.d/mirrorlist"; }
S() { SPS_ENGINE="$ENG" "$SPS" --root "$ROOT" --noconfirm "$@"; }
ver() { cat "$ROOT/usr/apps/sps-test/bin/st" 2>/dev/null | awk '{print $3}'; }

echo "== 1. -Sy sin paquetes y -S sin índice"
ml http://127.0.0.1:18091
if S -S sps-test >/dev/null 2>&1; then fail "instaló sin índice sincronizado"; else ok "sin -Sy no hay plan"; fi
S -Sy >/dev/null && ok "-Sy"
echo "== 2. -S sps-test"
S -S sps-test >/dev/null && [ "$(ver)" = "1.0.0" ] && ok "instalado 1.0.0" || fail "instalación"
[ "$(S -Q sps-test | awk '{print $2}')" = "1.0.0" ] && ok "-Q" || fail "-Q"
S -Qi sps-test | grep -qi "$DFPR" && ok "firmante registrado = huella del desarrollador" || fail "firmante"
echo "== 3. paquete inexistente / versión inexistente"
if S -S nada >/dev/null 2>&1; then fail "aceptó paquete inexistente"; else ok "inexistente rechazado"; fi
if S -S sps-test=9.9.9 >/dev/null 2>&1; then fail "aceptó versión inexistente"; else ok "versión inexistente rechazada"; fi
echo "== 4. -Syu con 1.1.0 nuevo"
mkpkg sps-test 1.1.0 "$A/apps" "$W/dev"; mkindex "$A" "$(date -u -d '-1 hour' +%FT%TZ)"; rm -rf "$B"; cp -r "$A" "$B"
S -Syu >/dev/null && [ "$(ver)" = "1.1.0" ] && ok "actualizó a 1.1.0" || fail "-Syu"
S -Su | grep -q "nada que hacer" && ok "-Su sin cambios" || fail "-Su"
echo "== 5. versión fijada"
S -S sps-test=1.0.0 >/dev/null && [ "$(ver)" = "1.0.0" ] && ok "sps-test=1.0.0" || fail "versión fijada"
echo "== 6. mirror A sirve un .sps alterado, B bueno -> conmuta a B"
S -S sps-test=1.1.0 >/dev/null; S -R sps-test >/dev/null
printf '\x01' | dd of="$A/apps/sps-test-1.1.0-arm64.sps" bs=1 seek=100 conv=notrunc 2>/dev/null
ml http://127.0.0.1:18091 http://127.0.0.1:18092
S -S sps-test >/dev/null 2>&1 && [ "$(ver)" = "1.1.0" ] && ok "failover a mirror buena" || fail "failover"
echo "== 7. solo la mirror manipulada -> rechaza y no instala"
S -R sps-test >/dev/null; ml http://127.0.0.1:18091
if S -S sps-test >/dev/null 2>&1; then fail "instaló paquete alterado"; elif [ -e "$ROOT/usr/apps/sps-test" ]; then fail "dejó archivos"; else ok "alterado rechazado"; fi
echo "== 8. paquete firmado por OTRA clave (aunque el índice y el hash cuadren)"
cp "$B"/apps/sps-test-1.1.0-arm64.sps "$A"/apps/; rm -f "$A/apps/sps-test-1.1.0-arm64.sps.sig"
EV="$W/evsrc"; mkdir -p "$EV"; mkpkg sps-test 1.1.0 "$EV" "$W/evil"; cp "$EV/sps-test-1.1.0-arm64.sps" "$EV/sps-test-1.1.0-arm64.sps.sig" "$A/apps/"
mkindex "$A" "$(date -u -d '-30 min' +%FT%TZ)"; S -Sy >/dev/null
if S -S sps-test=1.1.0 >/dev/null 2>&1; then fail "aceptó firma de otro desarrollador"; elif [ -e "$ROOT/usr/apps/sps-test" ]; then fail "dejó archivos"; else ok "firma de otro desarrollador rechazada"; fi
echo "== 9. tamaño mayor al declarado"
cp "$B/apps/sps-test-1.0.0-arm64.sps"* "$A/apps/"; head -c 100000 /dev/zero >> "$A/apps/sps-test-1.0.0-arm64.sps"
if S -S sps-test=1.0.0 >/dev/null 2>&1; then fail "aceptó tamaño distinto"; else ok "tamaño distinto rechazado"; fi
echo "== 10. utilidad de terminal (tool): carpeta tools/ en la mirror y /usr/apps/tools/ en el sistema"
rm -rf "$A/apps" "$B"; mkpkg sps-test 1.0.0 "$A/apps" "$W/dev"; mkpkg tool-test 1.0.0 "$A/tools" "$W/dev" tool
mkindex "$A" "$(date -u -d '-20 min' +%FT%TZ)"; cp -r "$A" "$B"; ml http://127.0.0.1:18091; S -Sy >/dev/null
S -S tool-test >/dev/null && [ -x "$ROOT/usr/apps/tools/tool-test/bin/st" ] && [ ! -e "$ROOT/usr/apps/tool-test" ] && ok "tool instalada en usr/apps/tools/tool-test" || fail "instalación de tool"
S -Q tool-test | grep -q "tool-test 1.0.0" && ok "-Q ve la tool" || fail "-Q tool"
[ -f "$ROOT/var/lib/sps/manifests/tool-test.json" ] && [ "$(jq -r .package_kind "$ROOT/var/lib/sps/manifests/tool-test.json")" = tool ] && [ ! -e "$ROOT/usr/apps/tools/tool-test/.SPS" ] && ok "el manifiesto verificado quedó en var/lib/sps/manifests, fuera de la app" || fail "manifiesto guardado"
S -S tool-test >/dev/null && [ -x "$ROOT/usr/apps/tools/tool-test/bin/st" ] && ok "-S repetido reinstala sin cambiar de tipo" || fail "reinstalar tool"
S -R tool-test >/dev/null && [ ! -e "$ROOT/usr/apps/tools/tool-test" ] && [ ! -e "$ROOT/var/lib/sps/manifests/tool-test.json" ] && ok "eliminada de usr/apps/tools (y su manifiesto)" || fail "eliminar tool"
echo "== 11. la mirror pone la tool en la carpeta equivocada (apps/)"
mkpkg tool-test 2.0.0 "$A/apps" "$W/dev" tool; mkindex "$A" "$(date -u -d '-10 min' +%FT%TZ)"; rm -rf "$B"; cp -r "$A" "$B"; S -Sy >/dev/null
if S -S tool-test=2.0.0 >/dev/null 2>&1; then fail "instaló una tool desde la carpeta de apps"; elif [ -e "$ROOT/usr/apps/tools/tool-test" ]; then fail "dejó archivos"; else ok "carpeta equivocada rechazada (no está en tools/)"; fi
echo "== 12. el índice dice tool pero el manifiesto firmado dice app"
mkpkg liar-test 1.0.0 "$A/tools" "$W/dev" app; mkindex "$A" "$(date -u -d '-5 min' +%FT%TZ)"; rm -rf "$B"; cp -r "$A" "$B"; S -Sy >/dev/null
out="$(S -S liar-test 2>&1)" && fail "aceptó un índice que miente sobre el tipo"
if [ -e "$ROOT/usr/apps/tools/liar-test" ] || [ -e "$ROOT/usr/apps/liar-test" ]; then fail "dejó archivos"
elif echo "$out" | grep -q "el manifiesto dice app y el índice dice tool"; then ok "tipo distinto entre índice y manifiesto rechazado (por esa razón)"; else fail "se rechazó, pero por otra razón: $out"; fi
echo "temporales que quedaron: $(ls "$ROOT/var/cache/sps" | wc -l)"
echo; echo "E2E INSTALL OK"
