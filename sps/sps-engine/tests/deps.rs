//! Dependencias entre paquetes: resolución (`deps::expand`), manifiesto y comprobación al instalar.
use sps_engine::{deps, index::{Entry, Index}, manifest::*, ops, pkg, repoops, report::Reporter, sign};
use std::{fs, path::{Path, PathBuf}};
use tempfile::TempDir;

fn ctx(root: &Path) -> ops::Ctx { ops::Ctx { root: root.to_path_buf(), rep: Reporter { json: true } } }

/// (nombre, tipo, versión, dependencias)
type P<'a> = (&'a str, &'a str, &'a str, &'a [&'a str]);

fn idx(pkgs: &[P]) -> Index {
    let list: Vec<serde_json::Value> = pkgs
        .iter()
        .map(|(n, k, v, d)| {
            let mut o = serde_json::json!({"name":n,"package_kind":k,"version":v,"file":format!("{n}-{v}.sps"),"size":1,"sha256":"","manifest_sha256":"","tag":"","developer":"AA"});
            if !d.is_empty() { o["dependencies"] = serde_json::json!(d); }
            o
        })
        .collect();
    serde_json::from_value(serde_json::json!({"format":2,"channel":"eventhorizon","repo":"main","arch":"arm64",
        "generated_at":"2026-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z","revoked_keys":[],"packages":list}))
    .unwrap()
}

fn entry<'a>(i: &'a Index, name: &str, ver: &str) -> &'a Entry { i.packages.iter().find(|e| e.name == name && e.version == ver).unwrap() }

/// Planifica `name ver` contra `repos`, con `installed` = [(id, tipo, versión)]. Devuelve "id version" en orden de instalación.
fn plan(repos: &[(&str, &Index)], name: &str, ver: &str, installed: &[(&str, &str, &str)]) -> Result<Vec<String>, String> {
    let idxs: Vec<(String, Index)> = repos.iter().map(|(r, i)| ((*r).to_string(), clone_index(i))).collect();
    let inst = |id: &str| installed.iter().find(|(i, _, _)| *i == id).map(|(_, k, v)| ((*k).to_string(), (*v).to_string()));
    let mut chosen = deps::Chosen::new();
    let e = entry(&idxs[0].1, name, ver).clone();
    let mut v: Vec<String> = deps::expand(&idxs, &inst, &mut chosen, &e, "(pedido)")
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|p| format!("{} {}", p.entry.name, p.entry.version))
        .collect();
    v.push(format!("{name} {ver}"));
    Ok(v)
}

fn clone_index(i: &Index) -> Index {
    Index { format: i.format, channel: i.channel.clone(), repo: i.repo.clone(), arch: i.arch.clone(), generated_at: i.generated_at.clone(),
        expires_at: i.expires_at.clone(), revoked_keys: i.revoked_keys.clone(), packages: i.packages.clone() }
}

#[test]
fn las_dependencias_salen_antes_y_en_orden() {
    let i = idx(&[
        ("nvim", "tool", "0.13.0", &["libuv", "utf8proc>=2.9"]),
        ("libuv", "library", "1.48.0", &[]),
        ("utf8proc", "library", "2.9.0", &["libbase"]),
        ("libbase", "library", "1.0", &[]),
    ]);
    assert_eq!(plan(&[("main", &i)], "nvim", "0.13.0", &[]).unwrap(), ["libuv 1.48.0", "libbase 1.0", "utf8proc 2.9.0", "nvim 0.13.0"]);
}

#[test]
fn indice_sin_el_campo_dependencies_sigue_valiendo() {
    let i = idx(&[("fastfetch", "tool", "2.73.1-5", &[])]);
    assert!(i.packages[0].dependencies.is_empty());
    assert_eq!(plan(&[("main", &i)], "fastfetch", "2.73.1-5", &[]).unwrap(), ["fastfetch 2.73.1-5"]);
}

#[test]
fn elige_la_version_mas_alta_que_cumple() {
    let i = idx(&[
        ("app", "app", "1", &["libx>=1.40", "liby<2"]),
        ("libx", "library", "1.40", &[]),
        ("libx", "library", "1.50", &[]),
        ("liby", "library", "1.9", &[]),
        ("liby", "library", "1.10", &[]),
        ("liby", "library", "2.0", &[]),
    ]);
    assert_eq!(plan(&[("main", &i)], "app", "1", &[]).unwrap(), ["libx 1.50", "liby 1.10", "app 1"]);
}

#[test]
fn diamante_instala_la_base_una_sola_vez() {
    let i = idx(&[
        ("a", "app", "1", &["b", "c"]),
        ("b", "library", "1", &["d"]),
        ("c", "library", "1", &["d>=1"]),
        ("d", "library", "1", &[]),
    ]);
    assert_eq!(plan(&[("main", &i)], "a", "1", &[]).unwrap(), ["d 1", "b 1", "c 1", "a 1"]);
}

#[test]
fn dependencia_instalada_que_cumple_no_se_vuelve_a_planificar() {
    let i = idx(&[("app", "app", "1", &["libx>=1.0"]), ("libx", "library", "2.0", &[])]);
    assert_eq!(plan(&[("main", &i)], "app", "1", &[("libx", "library", "1.5")]).unwrap(), ["app 1"]);
}

#[test]
fn dependencia_instalada_demasiado_vieja_se_actualiza() {
    let i = idx(&[("app", "app", "1", &["libx>=2.0"]), ("libx", "library", "2.0", &[])]);
    let idxs = vec![("main".to_string(), clone_index(&i))];
    let inst = |id: &str| (id == "libx").then(|| ("library".to_string(), "1.5".to_string()));
    let mut chosen = deps::Chosen::new();
    let out = deps::expand(&idxs, &inst, &mut chosen, entry(&idxs[0].1, "app", "1"), "(pedido)").unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].entry.name.as_str(), out[0].installed.as_deref(), out[0].required_by.as_str()), ("libx", Some("1.5"), "app"));
}

#[test]
fn ciclo_rechazado_con_la_cadena() {
    let i = idx(&[("a", "library", "1", &["b"]), ("b", "library", "1", &["c"]), ("c", "library", "1", &["a"])]);
    let e = plan(&[("main", &i)], "a", "1", &[]).unwrap_err();
    assert!(e.contains("ciclo") && e.contains("a -> b -> c -> a"), "{e}");
}

#[test]
fn conflicto_entre_dos_paquetes() {
    let i = idx(&[
        ("app", "app", "1", &["x>=2", "y"]),
        ("y", "library", "1", &["x<2"]),
        ("x", "library", "1", &[]),
        ("x", "library", "2", &[]),
    ]);
    let e = plan(&[("main", &i)], "app", "1", &[]).unwrap_err();
    assert!(e.contains("conflicto") && e.contains("x<2"), "{e}");
}

#[test]
fn errores_claros_cuando_no_se_puede_cumplir() {
    let i = idx(&[
        ("falta", "app", "1", &["nada"]),
        ("vieja", "app", "1", &["libx>=3"]),
        ("tipo", "app", "1", &["otraapp"]),
        ("instalada", "app", "1", &["libx"]),
        ("libx", "library", "1", &[]),
        ("otraapp", "app", "1", &[]),
    ]);
    let r = |n: &str, inst: &[(&str, &str, &str)]| plan(&[("main", &i)], n, "1", inst).unwrap_err();
    assert!(r("falta", &[]).contains("no está en los repositorios"));
    let e = r("vieja", &[]);
    assert!(e.contains("libx>=3") && e.contains("solo ofrece 1"), "{e}");
    assert!(r("tipo", &[]).contains("no una biblioteca"));
    assert!(r("instalada", &[("libx", "app", "1")]).contains("no como biblioteca"));
}

#[test]
fn primer_repo_que_tiene_el_nombre_manda() {
    let main = idx(&[("app", "app", "1", &["libx"]), ("libx", "library", "1", &[])]);
    let otro = idx(&[("libx", "library", "9", &[])]);
    assert_eq!(plan(&[("main", &main), ("otro", &otro)], "app", "1", &[]).unwrap(), ["libx 1", "app 1"]);
}

// --- manifiesto e instalación local (sps -U) ---

fn mk_src(id: &str, version: &str, extra: &str) -> TempDir {
    let d = TempDir::new().unwrap();
    fs::create_dir_all(d.path().join("bin")).unwrap();
    fs::write(d.path().join("bin/x"), "#!/bin/sh\necho x\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(d.path().join("bin/x"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(d.path().join(INPUT_NAME), format!(r#"{{"id":"{id}","version":"{version}","arch":"any"{extra}}}"#)).unwrap();
    d
}

fn build(root: &Path, src: &Path) -> sps_engine::error::Result<PathBuf> {
    let out = TempDir::new().unwrap();
    let (p, _) = pkg::build(src, out.path(), 3)?;
    let keep = root.join("_paquetes");
    fs::create_dir_all(&keep)?;
    let dst = keep.join(p.file_name().unwrap());
    fs::copy(&p, &dst)?;
    Ok(dst)
}

fn install(root: &Path, p: &Path) -> sps_engine::error::Result<()> { ops::install(&ctx(root), &[p.to_path_buf()], None, true) }

#[test]
fn el_manifiesto_guarda_las_dependencias_y_rechaza_las_invalidas() {
    let root = TempDir::new().unwrap();
    let p = build(root.path(), mk_src("hola", "1", r#","dependencies":["libx>=1.0","liby"]"#).path()).unwrap();
    assert_eq!(pkg::read_manifest(&p).unwrap().dependencies, ["libx>=1.0", "liby"]);
    let sin = build(root.path(), mk_src("sola", "1", "").path()).unwrap();
    assert!(pkg::read_manifest(&sin).unwrap().dependencies.is_empty());
    for (extra, why) in [
        (r#","dependencies":["hola"]"#, "de sí mismo"),
        (r#","dependencies":["libx=1.0"]"#, "operador"),
        (r#","dependencies":["libx","libx>=1"]"#, "repetida"),
        (r#","dependencies":"libx""#, "lista"),
        (r#","dependencies":[1]"#, "lista"),
    ] {
        assert!(build(root.path(), mk_src("hola", "1", extra).path()).is_err(), "debía rechazar ({why}): {extra}");
    }
}

#[test]
fn instalar_sin_la_dependencia_falla_y_con_ella_funciona() {
    let root = TempDir::new().unwrap();
    let app = build(root.path(), mk_src("hola", "1", r#","dependencies":["libx>=1.0"]"#).path()).unwrap();
    let e = install(root.path(), &app).unwrap_err().to_string();
    assert!(e.contains("falta la dependencia libx>=1.0"), "{e}");
    assert!(!root.path().join("usr/apps/hola").exists(), "no debe quedar nada a medias");

    let lib = build(root.path(), mk_src("libx", "0.9", r#","package_kind":"library""#).path()).unwrap();
    install(root.path(), &lib).unwrap();
    let e = install(root.path(), &app).unwrap_err().to_string();
    assert!(e.contains("no se cumple") && e.contains("0.9"), "{e}");

    let lib = build(root.path(), mk_src("libx", "1.2", r#","package_kind":"library""#).path()).unwrap();
    install(root.path(), &lib).unwrap();
    install(root.path(), &app).unwrap();
    assert!(root.path().join("usr/apps/hola/bin/x").is_file());
}

#[test]
fn no_se_cumple_con_algo_que_no_es_una_biblioteca() {
    let root = TempDir::new().unwrap();
    let other = build(root.path(), mk_src("libx", "1", "").path()).unwrap(); // una app llamada libx
    install(root.path(), &other).unwrap();
    let app = build(root.path(), mk_src("hola", "1", r#","dependencies":["libx"]"#).path()).unwrap();
    let e = install(root.path(), &app).unwrap_err().to_string();
    assert!(e.contains("no como biblioteca"), "{e}");
}

// --- repositorio firmado de prueba: `plan` e `install_repo` ---

/// Crea un repo firmado (índice + .sps + .sig) y deja el índice sincronizado bajo `root`.
/// Cada paquete puede llevar unas dependencias "mentirosas" en el índice (`Some`) en vez de las de su manifiesto.
fn mk_repo(root: &Path, pkgs: &[(&Path, Option<&[&str]>)]) -> (TempDir, TempDir, sign::Keyring, sign::Keyring) {
    let k = TempDir::new().unwrap();
    let pool = TempDir::new().unwrap();
    let (rsec, rpub, _) = sign::keygen("Repo <r@x>", None).unwrap();
    let (dsec, dpub, _) = sign::keygen("Dev <d@x>", None).unwrap();
    fs::write(k.path().join("repo.sec"), rsec).unwrap();
    fs::write(k.path().join("dev.sec"), dsec).unwrap();
    fs::create_dir_all(k.path().join("rk")).unwrap();
    fs::create_dir_all(k.path().join("dk")).unwrap();
    fs::write(k.path().join("rk/repo.asc"), rpub).unwrap();
    fs::write(k.path().join("dk/dev.asc"), dpub).unwrap();
    let mut list = vec![];
    for (p, lie) in pkgs {
        let dst = pool.path().join(p.file_name().unwrap());
        fs::copy(p, &dst).unwrap();
        let (_, fpr) = sign::sign_file(&dst, &k.path().join("dev.sec"), None).unwrap();
        let (m, msha) = pkg::read_manifest_hashed(&dst).unwrap();
        let deps: Vec<String> = match lie { Some(l) => l.iter().map(|s| s.to_string()).collect(), None => m.dependencies.clone() };
        list.push(serde_json::json!({"name":m.id,"package_kind":m.package_kind,"version":m.version,"file":dst.file_name().unwrap().to_str().unwrap(),
            "size":fs::metadata(&dst).unwrap().len(),"sha256":pkg::hash_file(&dst).unwrap(),"manifest_sha256":msha,"tag":"","developer":fpr.to_ascii_uppercase(),
            "dependencies":deps}));
    }
    let idx = serde_json::json!({"format":2,"channel":"eventhorizon","repo":"main","arch":"arm64","generated_at":"2026-01-01T00:00:00Z",
        "expires_at":"2099-01-01T00:00:00Z","revoked_keys":[],"packages":list});
    let dir = root.join("var/lib/sps/sync/main");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("index.json"), serde_json::to_vec(&idx).unwrap()).unwrap();
    sign::sign_file(&dir.join("index.json"), &k.path().join("repo.sec"), None).unwrap();
    let (rr, dr) = (sign::Keyring::load(&k.path().join("rk")).unwrap(), sign::Keyring::load(&k.path().join("dk")).unwrap());
    (k, pool, rr, dr)
}

fn targets(t: &[&str]) -> Vec<String> { t.iter().map(|s| s.to_string()).collect() }

#[test]
fn install_repo_instala_dependencias_en_orden_y_exige_que_esten() {
    let root = TempDir::new().unwrap();
    let lib = build(root.path(), mk_src("libx", "1.2", r#","package_kind":"library""#).path()).unwrap();
    let app = build(root.path(), mk_src("hola", "1", r#","dependencies":["libx>=1.0"]"#).path()).unwrap();
    let (_k, pool, rr, dr) = mk_repo(root.path(), &[(&lib, None), (&app, None)]);
    let c = ctx(root.path());
    let now = sign::now_unix();
    let e = repoops::install_repo(&c, "main", pool.path(), &targets(&["hola=1"]), &rr, &dr, now).unwrap_err().to_string();
    assert!(e.contains("falta la dependencia libx>=1.0"), "{e}");
    assert!(!root.path().join("usr/apps/hola").exists());
    repoops::install_repo(&c, "main", pool.path(), &targets(&["libx=1.2", "hola=1"]), &rr, &dr, now).unwrap();
    assert!(root.path().join("usr/apps/libs/libx/bin/x").is_file());
    assert!(root.path().join("usr/apps/hola/bin/x").is_file());
}

#[test]
fn install_repo_rechaza_un_indice_que_cambia_las_dependencias() {
    let root = TempDir::new().unwrap();
    let lib = build(root.path(), mk_src("libx", "1.2", r#","package_kind":"library""#).path()).unwrap();
    let app = build(root.path(), mk_src("hola", "1", r#","dependencies":["libx>=1.0"]"#).path()).unwrap();
    // El índice (repo comprometido) dice que "hola" no necesita nada: el manifiesto firmado por el desarrollador manda.
    let (_k, pool, rr, dr) = mk_repo(root.path(), &[(&lib, None), (&app, Some(&[]))]);
    let c = ctx(root.path());
    let now = sign::now_unix();
    repoops::install_repo(&c, "main", pool.path(), &targets(&["libx=1.2"]), &rr, &dr, now).unwrap();
    let e = repoops::install_repo(&c, "main", pool.path(), &targets(&["hola=1"]), &rr, &dr, now).unwrap_err().to_string();
    assert!(e.contains("no coinciden con las del índice"), "{e}");
    assert!(!root.path().join("usr/apps/hola").exists());
}

#[test]
fn plan_resuelve_dependencias_o_falla_antes_de_instalar() {
    let root = TempDir::new().unwrap();
    let lib = build(root.path(), mk_src("libx", "1.2", r#","package_kind":"library""#).path()).unwrap();
    let app = build(root.path(), mk_src("hola", "1", r#","dependencies":["libx>=1.0"]"#).path()).unwrap();
    let (_k, _pool, rr, _dr) = mk_repo(root.path(), &[(&lib, None), (&app, None)]);
    let c = ctx(root.path());
    repoops::plan(&c, &["main".into()], &rr, &targets(&["hola"]), false, sign::now_unix()).unwrap();

    let root2 = TempDir::new().unwrap();
    let (_k2, _p2, rr2, _d2) = mk_repo(root2.path(), &[(&app, None)]); // el repo no trae libx
    let e = repoops::plan(&ctx(root2.path()), &["main".into()], &rr2, &targets(&["hola"]), false, sign::now_unix()).unwrap_err().to_string();
    assert!(e.contains("libx>=1.0") && e.contains("no está en los repositorios"), "{e}");
}

#[test]
fn no_se_quita_una_biblioteca_que_otro_paquete_necesita() {
    let root = TempDir::new().unwrap();
    let lib = build(root.path(), mk_src("libx", "1.2", r#","package_kind":"library""#).path()).unwrap();
    let app = build(root.path(), mk_src("hola", "1", r#","dependencies":["libx"]"#).path()).unwrap();
    install(root.path(), &lib).unwrap();
    install(root.path(), &app).unwrap();
    let c = ctx(root.path());
    let e = ops::remove(&c, &["libx".into()]).unwrap_err().to_string();
    assert!(e.contains("libx lo necesitan: hola"), "{e}");
    assert!(root.path().join("usr/apps/libs/libx/bin/x").is_file(), "no debe borrarse nada");
    // juntos, en cualquier orden, sí
    ops::remove(&c, &["libx".into(), "hola".into()]).unwrap();
    assert!(!root.path().join("usr/apps/libs/libx").exists() && !root.path().join("usr/apps/hola").exists());
}

#[test]
fn quitar_primero_el_consumidor_libera_la_biblioteca() {
    let root = TempDir::new().unwrap();
    let lib = build(root.path(), mk_src("libx", "1.2", r#","package_kind":"library""#).path()).unwrap();
    let app = build(root.path(), mk_src("hola", "1", r#","dependencies":["libx"]"#).path()).unwrap();
    install(root.path(), &lib).unwrap();
    install(root.path(), &app).unwrap();
    let c = ctx(root.path());
    ops::remove(&c, &["hola".into()]).unwrap();
    ops::remove(&c, &["libx".into()]).unwrap();
}
