//! `sps -Ss/-Si/-Sq`: consultas al catálogo de los índices ya sincronizados.
use sps_engine::{ops, repoops, report::Reporter, sign};
use std::{fs, path::Path};
use tempfile::TempDir;

fn ctx(root: &Path) -> ops::Ctx { ops::Ctx { root: root.to_path_buf(), rep: Reporter { json: true } } }
fn s(v: &[&str]) -> Vec<String> { v.iter().map(|x| x.to_string()).collect() }

/// Repo firmado con las dos formas posibles de índice; `db` = guardar index.db.zst en vez de index.json.
fn repo(root: &Path, db: bool) -> sign::Keyring {
    let k = TempDir::new().unwrap();
    let (sec, publ, _) = sign::keygen("Repo <r@x>", None).unwrap();
    fs::write(k.path().join("repo.sec"), sec).unwrap();
    fs::create_dir_all(k.path().join("rk")).unwrap();
    fs::write(k.path().join("rk/repo.asc"), publ).unwrap();
    let p = |n: &str, k: &str, v: &str, d: &[&str]| serde_json::json!({"name":n,"package_kind":k,"version":v,"file":format!("{n}-{v}.sps"),"size":2048,
        "sha256":"","manifest_sha256":"","tag":"","developer":"AA","dependencies":d});
    let idx = serde_json::json!({"format":2,"channel":"eventhorizon","repo":"main","arch":"arm64","generated_at":"2026-01-01T00:00:00Z",
        "expires_at":"2099-01-01T00:00:00Z","revoked_keys":[],"packages":[
            p("ffmpeg","tool","9.0",&["ffmpeg-libs"]), p("ffmpeg","tool","9.1",&["ffmpeg-libs>=9"]), p("ffmpeg-libs","library","9.1",&["libopus"]),
            p("libopus","library","1.6.1",&[]), p("hola","app","1",&[])]});
    let ring = sign::Keyring::load(&k.path().join("rk")).unwrap();
    let dir = root.join("var/lib/sps/sync/main");
    fs::create_dir_all(&dir).unwrap();
    let src = k.path().join("index.json");
    fs::write(&src, serde_json::to_vec(&idx).unwrap()).unwrap();
    let out = if db {
        let o = dir.join("index.db.zst");
        sps_engine::indexdb::make_db(&src, &o, 3).unwrap();
        o
    } else {
        fs::copy(&src, dir.join("index.json")).unwrap();
        dir.join("index.json")
    };
    sign::sign_file(&out, &k.path().join("repo.sec"), None).unwrap();
    ring
}

fn names(h: &[repoops::Hit]) -> Vec<String> { h.iter().map(|x| format!("{} {}", x.entry.name, x.entry.version)).collect() }

#[test]
fn busca_por_trozos_del_nombre_con_la_version_mas_alta_y_en_ambas_formas_de_indice() {
    for db in [false, true] {
        let root = TempDir::new().unwrap();
        let ring = repo(root.path(), db);
        let q = |p: &[&str], info| repoops::catalog_query(&ctx(root.path()), &s(&["main"]), &ring, &s(p), info, sign::now_unix());
        assert_eq!(names(&q(&["FFMPEG"], false).unwrap()), ["ffmpeg 9.1", "ffmpeg-libs 9.1"], "db={db}");
        assert_eq!(names(&q(&["ffmpeg", "libs"], false).unwrap()), ["ffmpeg-libs 9.1"]);
        assert_eq!(q(&["nada"], false).unwrap().len(), 0);
        assert_eq!(q(&[], false).unwrap().len(), 4, "sin patrón: todo el catálogo, un resultado por nombre");
        let i = q(&["ffmpeg"], true).unwrap();
        assert_eq!((i[0].entry.version.as_str(), i[0].entry.dependencies.clone()), ("9.1", vec!["ffmpeg-libs>=9".to_string()]));
        assert!(i[0].installed.is_none());
    }
}

#[test]
fn info_exige_nombres_exactos_y_existentes() {
    let root = TempDir::new().unwrap();
    let ring = repo(root.path(), false);
    let c = ctx(root.path());
    let now = sign::now_unix();
    let e = repoops::catalog_query(&c, &s(&["main"]), &ring, &s(&["ffmp"]), true, now).err().unwrap().to_string();
    assert!(e.contains("no se encontró el paquete 'ffmp'"), "{e}");
    assert!(repoops::catalog_query(&c, &s(&["main"]), &ring, &[], true, now).is_err());
    assert!(repoops::catalog_query(&c, &s(&["main"]), &ring, &s(&["../x"]), true, now).is_err(), "nombre no válido");
    fs::create_dir_all(root.path().join("var/lib/sps")).unwrap();
    let h = repoops::catalog_query(&c, &s(&["main"]), &ring, &s(&["hola"]), true, now).unwrap();
    assert_eq!(h[0].repo, "main");
}

#[test]
fn sin_indice_sincronizado_pide_sps_sy_y_un_indice_manipulado_se_rechaza() {
    let root = TempDir::new().unwrap();
    let ring = repo(root.path(), true);
    let c = ctx(root.path());
    let now = sign::now_unix();
    let e = repoops::catalog_query(&c, &s(&["space"]), &ring, &[], false, now).err().unwrap().to_string();
    assert!(e.contains("sps -Sy"), "{e}");
    let f = root.path().join("var/lib/sps/sync/main/index.db.zst");
    let mut b = fs::read(&f).unwrap();
    let n = b.len() / 2;
    b[n] ^= 1;
    fs::write(&f, b).unwrap();
    assert!(repoops::catalog_query(&c, &s(&["main"]), &ring, &[], false, now).is_err(), "la firma ya no corresponde");
}
