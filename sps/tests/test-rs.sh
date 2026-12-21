#!/usr/bin/env bash
# Prueba del verificador Rust contra claves/firmas hechas por gpg REAL y un PostgreSQL desechable.
# Uso: test-rs.sh <ruta-a-sps-engine> <carpeta-repo-con-schema.sql-y-scripts>
set -euo pipefail
BIN="$1"; here="$2"
W="$(mktemp -d)"; chmod 755 "$W"
PGBIN="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | tail -1 || true)"; [ -n "$PGBIN" ] && export PATH="$PGBIN:$PATH"
run_pg() { if [ "$(id -u)" = 0 ]; then runuser -u postgres -- "$@"; else "$@"; fi; }
trap 'run_pg pg_ctl -D "$W/pg" stop -m immediate >/dev/null 2>&1 || true; rm -rf "$W"' EXIT
[ "$(id -u)" = 0 ] && chown postgres "$W"
run_pg initdb -D "$W/pg" -A trust >/dev/null
run_pg pg_ctl -D "$W/pg" -o "-p 54330 -k $W -c listen_addresses=''" -l "$W/pg.log" -w start >/dev/null
export PGHOST="$W" PGPORT=54330 PGUSER="$(if [ "$(id -u)" = 0 ]; then echo postgres; else id -un; fi)" PGDATABASE=postgres
psql -X -q -v ON_ERROR_STOP=1 -f "$here/schema.sql"
export GNUPGHOME="$W/gnupg"; mkdir -m 700 "$GNUPGHOME"
fpr() { gpg --batch --with-colons --list-keys "$1" | awk -F: '/^fpr:/{print $10; exit}'; }
mk() { gpg --batch --quiet --passphrase '' --quick-generate-key "$1" ed25519 sign "${2:-1y}" 2>/dev/null; fpr "$1"; }
REPO="$(mk 'Repo <r@t>')"; DEV1="$(mk 'Dev1 <1@t>')"; DEV2="$(mk 'Dev2 <2@t>')"
DEV3="$(mk 'Dev3 <3@t>' 2d)"                      # caduca en 2 días
# DEV4: primaria solo [C] + subclave de firma (la disposición típica de GPG y de keygen de sps-engine)
gpg --batch --quiet --passphrase '' --quick-generate-key 'Dev4 <4@t>' ed25519 cert 1y 2>/dev/null; DEV4="$(fpr 'Dev4 <4@t>')"
gpg --batch --quiet --passphrase '' --quick-add-key "$DEV4" ed25519 sign 1y 2>/dev/null
SUB4="$(gpg --batch --with-colons --list-keys "$DEV4" | awk -F: '/^sub/{f=1} f&&/^fpr:/{print $10; exit}')"
DEV5="$(mk 'Dev5 <5@t>')"                          # se revocará
printf 'y\n0\n\ny\n' | gpg --no-tty --command-fd 0 --yes --output "$W/rev5.asc" --gen-revoke "$DEV5" >/dev/null 2>&1
mkdir -p "$W/repokeys" "$W/pub"
gpg --batch --armor --export "$REPO" > "$W/repokeys/repo.asc"
i=0; for d in $DEV1 $DEV2 $DEV3 $DEV4 $DEV5; do i=$((i+1)); gpg --batch --armor --export "$d" > "$W/pub/d$i.asc"; done
mkdir "$W/pool"
psql -X -q -c "insert into developers(name,fingerprint) select 'd'||n, f from (values (1,'$DEV1'),(2,'$DEV2'),(3,'$DEV3'),(4,'$DEV4'),(5,'$DEV5')) v(n,f)"
mkpkg() { # nombre devfpr signkey [tipo=app]
  local f="$1-1.0-arm64.sps"; head -c 3000 /dev/urandom > "$W/pool/$f"
  gpg --batch --local-user "$3" --detach-sign --output "$W/pool/$f.sig" "$W/pool/$f" 2>/dev/null
  local sh; sh="$(sha256sum "$W/pool/$f" | cut -d' ' -f1)"
  psql -X -q -v ON_ERROR_STOP=1 -c "insert into packages(name,repo,package_kind) values ('$1','main','${4:-app}')" -c "insert into package_versions(package_id,developer_id,version,channel,arch,filename,size_bytes,sha256,manifest_sha256,published) select p.id,d.id,'1.0','nebula','arm64','$f',3000,'$sh','$sh',true from packages p, developers d where p.name='$1' and d.fingerprint='$2'"
}
V() { "$BIN" verify-repo --src "$1" --repo-keys "$W/repokeys" --keys "$W/pub" "${@:2}"; }
exp_fail() { local n="$1"; shift; if "$@" >"$W/o" 2>&1; then echo "FALLO: '$n' debió rechazarse"; cat "$W/o"; exit 1; else echo "ok  rechazado -> $n: $(tail -1 "$W/o")"; fi; }
mkpkg uno "$DEV1" "$DEV1"; mkpkg dos "$DEV2" "$DEV2"; mkpkg cuatro "$DEV4" "${SUB4}!"
mkpkg herr "$DEV1" "$DEV1" tool; mkpkg biblio "$DEV2" "$DEV2" library
"$here/repo-export.sh" nebula main arm64 "$W/pool" "$W/out" >/dev/null; "$here/repo-sign.sh" "$W/out" "$REPO" >/dev/null
echo "== camino feliz (incluye firma hecha con SUBCLAVE)"; V "$W/out"
echo "== tipos: cada paquete queda en la carpeta de su tipo"
for pair in uno:apps herr:tools biblio:libs; do [ -f "$W/out/${pair#*:}/${pair%:*}-1.0-arm64.sps" ] || { echo "FALLO: ${pair%:*} no está en ${pair#*:}/"; exit 1; }; done
jq -e '.format==2 and ([.packages[]|select(.name=="herr")|.package_kind]==["tool"]) and ([.packages[]|select(.name=="biblio")|.package_kind]==["library"])' "$W/out/index.json" >/dev/null && echo "ok  índice formato 2 con package_kind"
echo "== negativos"
cp -r "$W/out" "$W/k1"; mv "$W/k1/tools/herr-1.0-arm64.sps" "$W/k1/apps/"; mv "$W/k1/tools/herr-1.0-arm64.sps.sig" "$W/k1/apps/"; exp_fail "herramienta en la carpeta de apps" V "$W/k1"
cp -r "$W/out" "$W/k2"; jq '.packages += [(.packages[]|select(.name=="uno")|.package_kind="tool")]' "$W/k2/index.json" > "$W/k2/i.json" && mv "$W/k2/i.json" "$W/k2/index.json"
gpg --batch --yes --local-user "$REPO" --detach-sign --output "$W/k2/index.json.sig" "$W/k2/index.json"; exp_fail "mismo nombre como app y como tool (índice bien firmado)" V "$W/k2"
cp -r "$W/out" "$W/k3"; jq '(.packages[]|select(.name=="uno")|.package_kind)="daemon"' "$W/k3/index.json" > "$W/k3/i.json" && mv "$W/k3/i.json" "$W/k3/index.json"
gpg --batch --yes --local-user "$REPO" --detach-sign --output "$W/k3/index.json.sig" "$W/k3/index.json"; exp_fail "tipo desconocido en el índice" V "$W/k3"
cp -r "$W/out" "$W/k4"; jq '.format=1 | .packages|=map(del(.package_kind))' "$W/k4/index.json" > "$W/k4/i.json" && mv "$W/k4/i.json" "$W/k4/index.json"
gpg --batch --yes --local-user "$REPO" --detach-sign --output "$W/k4/index.json.sig" "$W/k4/index.json"; exp_fail "índice formato 1 (sin package_kind)" V "$W/k4"
cp -r "$W/out" "$W/a"; printf x >> "$W/a/apps/uno-1.0-arm64.sps";                       exp_fail "paquete con 1 byte de más" V "$W/a"
cp -r "$W/out" "$W/b"; head -c 3000 /dev/urandom > "$W/b/apps/uno-1.0-arm64.sps";       exp_fail "paquete del mismo tamaño, otro contenido" V "$W/b"
cp -r "$W/out" "$W/c"; sed -i 's/"uno"/"unx"/' "$W/c/index.json";                  exp_fail "índice alterado" V "$W/c"
exp_fail "índice caducado" V "$W/out" --now $(( $(date +%s) + 10*86400 ))
cp -r "$W/out" "$W/d"; cp "$W/pool/dos-1.0-arm64.sps.sig" "$W/d/apps/uno-1.0-arm64.sps.sig"; exp_fail "firma de otro desarrollador" V "$W/d"
mkdir "$W/pub2"; cp "$W/pub/d2.asc" "$W/pub/d4.asc" "$W/pub2/"
exp_fail "desarrollador desconocido" "$BIN" verify-repo --src "$W/out" --repo-keys "$W/repokeys" --keys "$W/pub2"
cp -r "$W/out" "$W/e"; gpg --batch --yes --local-user "$DEV1" --detach-sign --output "$W/e/index.json.sig" "$W/e/index.json"; exp_fail "índice firmado por clave de desarrollador" V "$W/e"
cp -r "$W/out" "$W/f"; sed -i 's#"file": "uno-1.0-arm64.sps"#"file": "../uno-1.0-arm64.sps"#' "$W/f/index.json"
gpg --batch --yes --local-user "$REPO" --detach-sign --output "$W/f/index.json.sig" "$W/f/index.json"; exp_fail "ruta con .. en el índice (aunque esté bien firmado)" V "$W/f"
echo "== claves caducadas/revocadas (firmas de gpg)"
mkpkg tres "$DEV3" "$DEV3"; mkpkg cinco "$DEV5" "$DEV5"
gpg --batch --quiet --import "$W/rev5.asc" 2>/dev/null; gpg --batch --armor --export "$DEV5" > "$W/pub/d5.asc"
gpg --list-keys "$DEV5" 2>/dev/null | grep -q revoked && echo "(DEV5 revocada tras firmar)" || { echo "NO se pudo revocar DEV5"; exit 1; }
psql -X -q -c "update package_versions set published=false where filename like 'cinco%'"
"$here/repo-export.sh" nebula main arm64 "$W/pool" "$W/o3" >/dev/null; "$here/repo-sign.sh" "$W/o3" "$REPO" >/dev/null
V "$W/o3" && echo "ok  DEV3 (caduca en 2 días) aceptado hoy"
exp_fail "DEV3 caducada (now+3d)" V "$W/o3" --now $(( $(date +%s) + 3*86400 ))
psql -X -q -c "update package_versions set published=true where filename like 'cinco%'"
"$here/repo-export.sh" nebula main arm64 "$W/pool" "$W/o5" >/dev/null; "$here/repo-sign.sh" "$W/o5" "$REPO" >/dev/null
exp_fail "DEV5 revocada con gpg" V "$W/o5"
psql -X -q -c "update package_versions set published=false where filename like 'cinco%' or filename like 'tres%'" -c "update developers set status='cryo' where name='d1'"
"$here/repo-export.sh" nebula main arm64 "$W/pool" "$W/o6" >/dev/null 2>&1 || true; "$here/repo-sign.sh" "$W/o6" "$REPO" >/dev/null
exp_fail "DEV1 en criogenia según el índice" V "$W/o6"
echo "== sps -Sy (subcomando sync): solo índice, sin .sps"
ROOT="$W/root"; D="$ROOT/var/lib/sps/sync/main"
S() { "$BIN" sync --src "$1" --repo "${REPONAME:-main}" --repo-keys "$W/repokeys" --root "$ROOT" "${@:2}"; }
mkdir "$W/idxonly"; cp "$W/out/index.json" "$W/out/index.json.sig" "$W/idxonly/"
S "$W/idxonly"; cmp "$W/out/index.json" "$D/index.json" && cmp "$W/out/index.json.sig" "$D/index.json.sig" && echo "ok  índice guardado byte a byte"
cp -r "$W/idxonly" "$W/tam"; sed -i 's/"uno"/"unx"/' "$W/tam/index.json"
exp_fail "sync con índice alterado" S "$W/tam"
cmp "$W/out/index.json" "$D/index.json" && echo "ok  el índice anterior quedó intacto tras el rechazo"
exp_fail "sync con índice caducado" S "$W/idxonly" --now $(( $(date +%s) + 10*86400 ))
cmp "$W/out/index.json" "$D/index.json" && echo "ok  intacto tras el caducado"
cp -r "$W/idxonly" "$W/nosig"; rm "$W/nosig/index.json.sig"; exp_fail "sync sin firma" S "$W/nosig"
REPONAME='../x' exp_fail "nombre de repo con .." S "$W/idxonly"
mkdir "$W/emptyring"; exp_fail "sync sin clave del repo" "$BIN" sync --src "$W/idxonly" --repo main --repo-keys "$W/emptyring" --root "$W/root2"
test ! -e "$W/root2/var/lib/sps/sync/main/index.json" && echo "ok  no se escribió nada sin clave"
echo; echo "TODAS LAS PRUEBAS RUST PASARON"
echo "== anti-rollback del índice"
sleep 1
"$here/repo-export.sh" nebula main arm64 "$W/pool" "$W/newer" >/dev/null 2>&1 || true; "$here/repo-sign.sh" "$W/newer" "$REPO" >/dev/null
mkdir "$W/newer-idx"; cp "$W/newer/index.json" "$W/newer/index.json.sig" "$W/newer-idx/"
S "$W/newer-idx" && cmp "$W/newer/index.json" "$D/index.json" && echo "ok  índice más nuevo aceptado"
exp_fail "índice más viejo (rollback)" S "$W/idxonly"
cmp "$W/newer/index.json" "$D/index.json" && echo "ok  se conservó el más nuevo"
S "$W/newer-idx" && echo "ok  el mismo índice otra vez se acepta"
echo; echo "TODAS LAS PRUEBAS RUST PASARON (con rollback)"
