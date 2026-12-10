#!/usr/bin/env bash
# Prueba real: CLI Go + motor Rust + servidor HTTP + índice firmado con gpg. Uso: e2e-sync.sh <sps> <sps-engine>
set -euo pipefail
SPS="$1"; ENG="$2"
W="$(mktemp -d)"; export GNUPGHOME="$W/g"; mkdir -m 700 "$GNUPGHOME"
pids=(); trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$W"' EXIT
gpg --batch --quiet --passphrase '' --quick-generate-key 'Repo <r@t>' ed25519 sign 1y 2>/dev/null
FPR="$(gpg --batch --with-colons --list-keys Repo | awk -F: '/^fpr:/{print $10; exit}')"
mkidx() { # dir generated expires
  mkdir -p "$1"; jq -n --arg g "$2" --arg e "$3" '{format:1,channel:"nebula",repo:"main",arch:"arm64",generated_at:$g,expires_at:$e,revoked_keys:[],packages:[]}' > "$1/index.json"
  gpg --batch --yes --local-user "$FPR" --detach-sign --output "$1/index.json.sig" "$1/index.json"
}
A="$W/mirA/pkg/nebula/main/arm64"; B="$W/mirB/pkg/nebula/main/arm64"; OLD="$W/old"
exp="$(date -u -d '+7 days' +%FT%TZ)"
mkidx "$A" "$(date -u -d '-1 hour' +%FT%TZ)" "$exp"; mkdir -p "$(dirname "$B")" && cp -r "$A" "$B"
mkidx "$OLD" "$(date -u -d '-3 hours' +%FT%TZ)" "$exp"
serve() { (cd "$1" && exec python3 -m http.server "$2" --bind 127.0.0.1 >/dev/null 2>&1) & pids+=($!); }
serve "$W/mirA" 18081; serve "$W/mirB" 18082; sleep 1
ROOT="$W/root"; mkdir -p "$ROOT/etc/sps.d/repo-keys"
gpg --batch --armor --export "$FPR" > "$ROOT/etc/sps.d/repo-keys/repo.asc"
printf 'Channel = nebula\nArch = arm64\n' > "$ROOT/etc/sps.d/sps.conf"
S() { SPS_ENGINE="$ENG" "$SPS" --root "$ROOT" --noconfirm -Sy; }
ml() { printf '%s\n' "$@" | sed 's/^/Server = /' > "$ROOT/etc/sps.d/mirrorlist"; }
D="$ROOT/var/lib/sps/sync/main"
echo "== 1. mirror buena"; ml http://127.0.0.1:18081; S; cmp "$A/index.json" "$D/index.json" && echo "ok  guardado"
echo "== 2. mirror A manipulada, B buena -> conmuta a B"
echo '{"format":1}' > "$A/index.json"; ml http://127.0.0.1:18081 http://127.0.0.1:18082; S; echo "ok  failover"
echo "== 3. solo la manipulada -> falla y no toca lo guardado"
ml http://127.0.0.1:18081; if S; then echo "FALLO: debió fallar"; exit 1; else echo "ok  rechazado"; fi
cmp "$B/index.json" "$D/index.json" && echo "ok  intacto"
echo "== 4. mirror atrasada (rollback) -> rechazada"
cp "$OLD/index.json" "$OLD/index.json.sig" "$A/"; ml http://127.0.0.1:18081
if S; then echo "FALLO: aceptó rollback"; exit 1; else echo "ok  rollback rechazado"; fi
cmp "$B/index.json" "$D/index.json" && echo "ok  se conserva el más nuevo"
echo "== 5. servidor caído"; ml http://127.0.0.1:1; if S; then echo "FALLO"; exit 1; else echo "ok  falla limpio"; fi
echo "temporales que quedaron: $(ls "$ROOT/var/cache/sps" | wc -l)"
echo; echo "E2E OK"
