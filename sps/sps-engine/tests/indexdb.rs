//! Índice SQLite (`index.db.zst`): ida y vuelta, firma, anti-rollback, convivencia con index.json y base manipulada.
use sps_engine::{index, indexdb, sign};
use std::{fs, path::Path};
use tempfile::TempDir;

struct Keys { _d: TempDir, sec: std::path::PathBuf, ring: sign::Keyring, other_sec: std::path::PathBuf }

fn keys() -> Keys {
    let d = TempDir::new().unwrap();
    let (s, p, _) = sign::keygen("Repo <r@x>", None).unwrap();
    let (s2, _, _) = sign::keygen("Intruso <i@x>", None).unwrap();
    fs::write(d.path().join("repo.sec"), s).unwrap();
    fs::write(d.path().join("otra.sec"), s2).unwrap();
    fs::create_dir_all(d.path().join("rk")).unwrap();
    fs::write(d.path().join("rk/repo.asc"), p).unwrap();
    let ring = sign::Keyring::load(&d.path().join("rk")).unwrap();
    Keys { sec: d.path().join("repo.sec"), other_sec: d.path().join("otra.sec"), ring, _d: d }
}

fn index_json(generated: &str, expires: &str, pkgs: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"format":2,"channel":"eventhorizon","repo":"main","arch":"arm64",
        "generated_at":generated,"expires_at":expires,"revoked_keys":["BB","AA"],"packages":pkgs})).unwrap()
}

fn pkgs() -> serde_json::Value {
    serde_json::json!([
        {"name":"libvpx","package_kind":"library","version":"1.17.0-1","file":"libvpx-1.17.0-1-arm64.sps","size":10,"sha256":"aa","manifest_sha256":"bb","tag":"","developer":"AA"},
        {"name":"ffmpeg-libs","package_kind":"library","version":"9.1-1","file":"ffmpeg-libs-9.1-1-arm64.sps","size":20,"sha256":"cc","manifest_sha256":"dd","tag":"","developer":"AA",
         "dependencies":["libdav1d>=1.5","libopus","libvpx>=1.14"]},
        {"name":"ffmpeg","package_kind":"tool","version":"9.1-1","file":"ffmpeg-9.1-1-arm64.sps","size":30,"sha256":"ee","manifest_sha256":"ff","tag":"","developer":"AA",
         "dependencies":["ffmpeg-libs>=9"]}
    ])
}

/// Carpeta de descarga con index.db.zst + .sig (firmado con `sec`).
fn dl_db(json: &[u8], sec: &Path) -> TempDir {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("index.json"), json).unwrap();
    indexdb::make_db(&d.path().join("index.json"), &d.path().join("index.db.zst"), 10).unwrap();
    sign::sign_file(&d.path().join("index.db.zst"), sec, None).unwrap();
    fs::remove_file(d.path().join("index.json")).unwrap();
    d
}

fn dl_json(json: &[u8], sec: &Path) -> TempDir {
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("index.json"), json).unwrap();
    sign::sign_file(&d.path().join("index.json"), sec, None).unwrap();
    d
}

const OK_FROM: &str = "2026-01-01T00:00:00Z";
const FAR: &str = "2099-01-01T00:00:00Z";

#[test]
fn ida_y_vuelta_conserva_todo_incluido_el_orden_de_las_dependencias() {
    let k = keys();
    let json = index_json(OK_FROM, FAR, pkgs());
    let want: index::Index = serde_json::from_slice::<index::Index>(&json).unwrap().canonical();
    let dl = dl_db(&json, &k.sec);
    let dest = TempDir::new().unwrap();
    let got = index::sync_index(dl.path(), &k.ring, dest.path(), sign::now_unix()).unwrap();
    assert_eq!(got.canonical(), want);
    let again = index::load_stored(dest.path(), &k.ring, sign::now_unix()).unwrap().unwrap();
    assert_eq!(again.packages[1].dependencies, ["libdav1d>=1.5", "libopus", "libvpx>=1.14"]);
    assert_eq!(again.canonical(), want);
    assert!(dest.path().join("index.db.zst").is_file() && dest.path().join("index.db.zst.sig").is_file());
    assert!(!dest.path().join("index.json").exists());
}

#[test]
fn una_base_alterada_o_firmada_por_otro_se_rechaza_y_lo_guardado_queda_intacto() {
    let k = keys();
    let now = sign::now_unix();
    let dest = TempDir::new().unwrap();
    let good = dl_db(&index_json(OK_FROM, FAR, pkgs()), &k.sec);
    index::sync_index(good.path(), &k.ring, dest.path(), now).unwrap();
    let before = fs::read(dest.path().join("index.db.zst")).unwrap();
    // 1) un byte cambiado
    let bad = dl_db(&index_json("2026-02-01T00:00:00Z", FAR, pkgs()), &k.sec);
    let mut z = fs::read(bad.path().join("index.db.zst")).unwrap();
    let n = z.len() / 2; z[n] ^= 1;
    fs::write(bad.path().join("index.db.zst"), z).unwrap();
    assert!(index::sync_index(bad.path(), &k.ring, dest.path(), now).unwrap_err().to_string().contains("firma") );
    // 2) firmada por una clave que no es del repositorio
    let other = dl_db(&index_json("2026-02-01T00:00:00Z", FAR, pkgs()), &k.other_sec);
    assert!(index::sync_index(other.path(), &k.ring, dest.path(), now).is_err());
    // 3) sin firma
    let nosig = dl_db(&index_json("2026-02-01T00:00:00Z", FAR, pkgs()), &k.sec);
    fs::remove_file(nosig.path().join("index.db.zst.sig")).unwrap();
    assert!(index::sync_index(nosig.path(), &k.ring, dest.path(), now).unwrap_err().to_string().contains("falta la firma"));
    assert_eq!(fs::read(dest.path().join("index.db.zst")).unwrap(), before);
}

#[test]
fn firma_valida_pero_contenido_basura_o_de_otro_esquema_da_error_limpio() {
    let k = keys();
    let now = sign::now_unix();
    let dest = TempDir::new().unwrap();
    // no es zstd
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("index.db.zst"), b"esto no es zstd").unwrap();
    sign::sign_file(&d.path().join("index.db.zst"), &k.sec, None).unwrap();
    assert!(index::sync_index(d.path(), &k.ring, dest.path(), now).unwrap_err().to_string().contains("zstd"));
    // zstd de algo que no es SQLite
    fs::write(d.path().join("index.db.zst"), zstd::bulk::compress(&[7u8; 5000], 3).unwrap()).unwrap();
    sign::sign_file(&d.path().join("index.db.zst"), &k.sec, None).unwrap();
    assert!(index::sync_index(d.path(), &k.ring, dest.path(), now).is_err());
    // SQLite válido pero ajeno (otro application_id) y otro con esquema futuro
    for (app, ver, quiere) in [(1i64, 1i64, "no es una base de SPS"), (0x5350_5344, 99, "esquema 99")] {
        let raw = TempDir::new().unwrap();
        let c = rusqlite::Connection::open(raw.path().join("x.db")).unwrap();
        c.pragma_update(None, "application_id", app).unwrap();
        c.pragma_update(None, "user_version", ver).unwrap();
        c.execute_batch("create table t(a)").unwrap();
        c.close().unwrap();
        fs::write(d.path().join("index.db.zst"), zstd::bulk::compress(&fs::read(raw.path().join("x.db")).unwrap(), 3).unwrap()).unwrap();
        sign::sign_file(&d.path().join("index.db.zst"), &k.sec, None).unwrap();
        let e = index::sync_index(d.path(), &k.ring, dest.path(), now).unwrap_err().to_string();
        assert!(e.contains(quiere), "{e}");
    }
    assert!(!dest.path().join("index.db.zst").exists());
}

#[test]
fn bomba_zstd_firmada_se_corta_en_el_tope() {
    let k = keys();
    let d = TempDir::new().unwrap();
    let big = vec![0u8; (indexdb::MAX_DB_BYTES + 4096) as usize];
    fs::write(d.path().join("index.db.zst"), zstd::bulk::compress(&big, 19).unwrap()).unwrap();
    sign::sign_file(&d.path().join("index.db.zst"), &k.sec, None).unwrap();
    let e = index::sync_index(d.path(), &k.ring, TempDir::new().unwrap().path(), sign::now_unix()).unwrap_err().to_string();
    assert!(e.contains("pasa de"), "{e}");
}

#[test]
fn caducado_o_con_datos_invalidos_se_rechaza_igual_que_el_json() {
    let k = keys();
    let now = sign::now_unix();
    let dest = TempDir::new().unwrap();
    let old = dl_db(&index_json("2020-01-01T00:00:00Z", "2020-02-01T00:00:00Z", pkgs()), &k.sec);
    assert!(index::sync_index(old.path(), &k.ring, dest.path(), now).unwrap_err().to_string().contains("caducó"));
    // nombre de archivo con ../ y dependencias mal escritas: pasa por la misma validación que el JSON
    let mut p = pkgs();
    p[0]["file"] = serde_json::json!("../x.sps");
    let d1 = dl_db(&index_json(OK_FROM, FAR, p), &k.sec);
    assert!(index::sync_index(d1.path(), &k.ring, dest.path(), now).unwrap_err().to_string().contains("no permitido"));
    let mut p = pkgs();
    p[2]["dependencies"] = serde_json::json!(["Mala=1"]);
    let d2 = dl_db(&index_json(OK_FROM, FAR, p), &k.sec);
    assert!(index::sync_index(d2.path(), &k.ring, dest.path(), now).is_err());
}

#[test]
fn rollback_se_detecta_entre_las_dos_formas() {
    let k = keys();
    let now = sign::now_unix();
    // guardado: SQLite de marzo -> ofrecer JSON de febrero
    let dest = TempDir::new().unwrap();
    index::sync_index(dl_db(&index_json("2026-03-01T00:00:00Z", FAR, pkgs()), &k.sec).path(), &k.ring, dest.path(), now).unwrap();
    let e = index::sync_index(dl_json(&index_json("2026-02-01T00:00:00Z", FAR, pkgs()), &k.sec).path(), &k.ring, dest.path(), now).unwrap_err().to_string();
    assert!(e.contains("más viejo"), "{e}");
    // guardado: JSON de marzo -> ofrecer SQLite de febrero
    let dest2 = TempDir::new().unwrap();
    index::sync_index(dl_json(&index_json("2026-03-01T00:00:00Z", FAR, pkgs()), &k.sec).path(), &k.ring, dest2.path(), now).unwrap();
    let e = index::sync_index(dl_db(&index_json("2026-02-01T00:00:00Z", FAR, pkgs()), &k.sec).path(), &k.ring, dest2.path(), now).unwrap_err().to_string();
    assert!(e.contains("más viejo"), "{e}");
    // uno igual o más nuevo sí pasa, y reemplaza la forma anterior
    index::sync_index(dl_db(&index_json("2026-03-01T00:00:00Z", FAR, pkgs()), &k.sec).path(), &k.ring, dest2.path(), now).unwrap();
    assert!(dest2.path().join("index.db.zst").is_file() && !dest2.path().join("index.json").exists());
    // y si la mirror deja de ofrecer el SQLite, el JSON lo sustituye y desaparece el .db
    index::sync_index(dl_json(&index_json("2026-04-01T00:00:00Z", FAR, pkgs()), &k.sec).path(), &k.ring, dest2.path(), now).unwrap();
    assert!(dest2.path().join("index.json").is_file() && !dest2.path().join("index.db.zst").exists());
    assert_eq!(index::load_stored(dest2.path(), &k.ring, now).unwrap().unwrap().generated_at, "2026-04-01T00:00:00Z");
}

#[test]
fn load_stored_sin_nada_devuelve_none_y_un_disco_manipulado_falla() {
    let k = keys();
    let now = sign::now_unix();
    let dest = TempDir::new().unwrap();
    assert!(index::load_stored(dest.path(), &k.ring, now).unwrap().is_none());
    index::sync_index(dl_db(&index_json(OK_FROM, FAR, pkgs()), &k.sec).path(), &k.ring, dest.path(), now).unwrap();
    let mut z = fs::read(dest.path().join("index.db.zst")).unwrap();
    let n = z.len() / 3; z[n] ^= 0xff;
    fs::write(dest.path().join("index.db.zst"), z).unwrap();
    assert!(index::load_stored(dest.path(), &k.ring, now).is_err());
}

#[test]
fn verify_dir_exige_que_el_sqlite_describa_lo_mismo_que_el_json() {
    let k = keys();
    let now = sign::now_unix();
    let dk = TempDir::new().unwrap();
    fs::create_dir_all(dk.path().join("dk")).unwrap();
    let devs = sign::Keyring::load(&dk.path().join("dk")).unwrap_or_else(|_| sign::Keyring::load(&k._d.path().join("rk")).unwrap());
    let json = index_json(OK_FROM, FAR, serde_json::json!([]));
    let d = dl_json(&json, &k.sec);
    index::verify_dir(d.path(), &k.ring, &devs, now).unwrap();
    // mismo contenido en SQLite: bien
    let ok = dl_db(&json, &k.sec);
    fs::copy(ok.path().join("index.db.zst"), d.path().join("index.db.zst")).unwrap();
    fs::copy(ok.path().join("index.db.zst.sig"), d.path().join("index.db.zst.sig")).unwrap();
    index::verify_dir(d.path(), &k.ring, &devs, now).unwrap();
    // SQLite de otro momento, bien firmado: mal
    let other = dl_db(&index_json("2026-05-05T00:00:00Z", FAR, serde_json::json!([])), &k.sec);
    fs::copy(other.path().join("index.db.zst"), d.path().join("index.db.zst")).unwrap();
    fs::copy(other.path().join("index.db.zst.sig"), d.path().join("index.db.zst.sig")).unwrap();
    assert!(index::verify_dir(d.path(), &k.ring, &devs, now).unwrap_err().to_string().contains("no describe lo mismo"));
}

#[test]
fn make_db_rechaza_versiones_repetidas() {
    let d = TempDir::new().unwrap();
    let mut p = pkgs();
    let dup = p[0].clone();
    p.as_array_mut().unwrap().push(dup);
    fs::write(d.path().join("index.json"), index_json(OK_FROM, FAR, p)).unwrap();
    let e = indexdb::make_db(&d.path().join("index.json"), &d.path().join("o.zst"), 3).unwrap_err().to_string();
    assert!(e.contains("repetida"), "{e}");
}
