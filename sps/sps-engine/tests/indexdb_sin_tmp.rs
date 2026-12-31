//! El cliente no debe necesitar ningún directorio temporal escribible: bajo `sudo` el perfil de sps no tiene /tmp
//! (regresión: "índice SQLite rechazado (E/S: Permission denied at path /tmp/index-db-...)").
//! Va solo en su propio binario de pruebas porque cambia TMPDIR para todo el proceso.
use sps_engine::{index, indexdb, sign};
use std::fs;
use tempfile::TempDir;

#[test]
fn sync_y_carga_del_sqlite_funcionan_sin_tmp_escribible() {
    let d = TempDir::new().unwrap();
    let (s, p, _) = sign::keygen("Repo <r@x>", None).unwrap();
    fs::write(d.path().join("repo.sec"), s).unwrap();
    fs::create_dir_all(d.path().join("rk")).unwrap();
    fs::write(d.path().join("rk/repo.asc"), p).unwrap();
    let ring = sign::Keyring::load(&d.path().join("rk")).unwrap();
    let dl = d.path().join("dl");
    fs::create_dir_all(&dl).unwrap();
    fs::write(dl.join("index.json"), br#"{"format":2,"channel":"e","repo":"main","arch":"arm64","generated_at":"2026-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z","revoked_keys":[],"packages":[]}"#).unwrap();
    indexdb::make_db(&dl.join("index.json"), &dl.join("index.db.zst"), 3).unwrap();
    sign::sign_file(&dl.join("index.db.zst"), &d.path().join("repo.sec"), None).unwrap();
    fs::remove_file(dl.join("index.json")).unwrap();
    // A partir de aquí no hay dónde escribir temporales.
    std::env::set_var("TMPDIR", "/nonexistent-sps-tmp");
    let dest = d.path().join("dest");
    index::sync_index(&dl, &ring, &dest, sign::now_unix()).unwrap();
    assert!(index::load_stored(&dest, &ring, sign::now_unix()).unwrap().is_some());
}
