use sps_engine::{manifest::*, ops, pkg, report::Reporter, sign};
use std::{fs, io::Write, path::{Path, PathBuf}};
use tempfile::TempDir;

fn ctx(root: &Path) -> ops::Ctx { ops::Ctx { root: root.to_path_buf(), rep: Reporter { json: true } } }

fn mk_src(version: &str) -> TempDir {
    let d = TempDir::new().unwrap();
    fs::create_dir_all(d.path().join("bin")).unwrap();
    fs::write(d.path().join("bin/hola"), format!("#!/bin/sh\necho v{version}\n")).unwrap();
    set_mode(&d.path().join("bin/hola"), 0o755);
    fs::write(d.path().join("LEEME"), "texto\n").unwrap();
    fs::write(d.path().join(INPUT_NAME), format!(r#"{{"id":"hola","version":"{version}","arch":"any","permissions":["red"]}}"#)).unwrap();
    d
}

fn set_mode(p: &Path, m: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
}

fn sha(s: &str) -> String { use sha2::{Digest, Sha256}; hex::encode(Sha256::digest(s.as_bytes())) }

#[test]
fn roundtrip_and_deterministic() {
    let src = mk_src("1.0.0");
    let (o1, o2) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (p1, h1) = pkg::build(src.path(), o1.path(), 3).unwrap();
    let (_, h2) = pkg::build(src.path(), o2.path(), 3).unwrap();
    assert_eq!(h1, h2, "el empaquetado no es reproducible");
    assert!(p1.to_string_lossy().ends_with("hola-1.0.0-any.sps"));
    let dest = TempDir::new().unwrap();
    let m = pkg::extract(&p1, dest.path()).unwrap();
    assert_eq!(fs::read_to_string(dest.path().join("hola/bin/hola")).unwrap(), "#!/bin/sh\necho v1.0.0\n");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(dest.path().join("hola/bin/hola")).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(m.meta["permissions"], serde_json::json!(["red"]));
    pkg::extract(&p1, dest.path()).unwrap(); // reinstalar encima
    assert_eq!(fs::read_dir(dest.path()).unwrap().count(), 1, "restos en destino");
}

#[test]
fn build_rejects_symlink_and_bad_id() {
    let src = mk_src("1.0.0");
    std::os::unix::fs::symlink("/etc/passwd", src.path().join("enlace")).unwrap();
    assert!(pkg::build(src.path(), TempDir::new().unwrap().path(), 3).is_err());
    let bad = TempDir::new().unwrap();
    fs::write(bad.path().join(INPUT_NAME), r#"{"id":"../x","version":"1","arch":"any"}"#).unwrap();
    assert!(pkg::build(bad.path(), TempDir::new().unwrap().path(), 3).is_err());
}

struct Raw { name: &'static str, kind: tar::EntryType, data: &'static str }

/// Construye a mano un .sps con el manifiesto y las entradas indicadas (permite nombres con `..`).
fn evil(m: &Manifest, ents: &[Raw]) -> (TempDir, PathBuf) {
    let d = TempDir::new().unwrap();
    let p = d.path().join("x.sps");
    let enc = zstd::Encoder::new(fs::File::create(&p).unwrap(), 3).unwrap().auto_finish();
    let mut tb = tar::Builder::new(enc);
    let mj = serde_json::to_vec(m).unwrap();
    let mut add = |name: &str, kind: tar::EntryType, data: &[u8], link: Option<&str>| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(0o644);
        h.set_size(if link.is_some() { 0 } else { data.len() as u64 });
        let nb = name.as_bytes();
        h.as_old_mut().name[..nb.len()].copy_from_slice(nb);
        if let Some(l) = link { h.as_old_mut().linkname[..l.len()].copy_from_slice(l.as_bytes()); }
        h.set_cksum();
        tb.append(&h, if link.is_some() { &[][..] } else { data }).unwrap();
    };
    add(MANIFEST_PATH, tar::EntryType::Regular, &mj, None);
    for e in ents {
        if e.kind == tar::EntryType::Symlink { add(e.name, e.kind, b"", Some(e.data)); } else { add(e.name, e.kind, e.data.as_bytes(), None); }
    }
    tb.into_inner().unwrap().flush().unwrap();
    (d, p)
}

fn fe(path: &str, data: &str) -> FileEntry { FileEntry { path: path.into(), kind: "file".into(), mode: 0o644, size: data.len() as u64, sha256: sha(data) } }
fn man(files: Vec<FileEntry>) -> Manifest { Manifest { format: 1, id: "mal".into(), package_kind: "app".into(), version: "1".into(), arch: "any".into(), meta: Default::default(), dependencies: vec![], files } }
const REG: tar::EntryType = tar::EntryType::Regular;

#[test]
fn extract_rejects_malicious() {
    let cases: Vec<(&str, Manifest, Vec<Raw>)> = vec![
        ("hash alterado", man(vec![fe("a", "a")]), vec![Raw { name: "a", kind: REG, data: "b" }]),
        ("entrada de más", man(vec![fe("a", "a")]), vec![Raw { name: "a", kind: REG, data: "a" }, Raw { name: "extra", kind: REG, data: "x" }]),
        ("entrada de menos", man(vec![fe("a", "a")]), vec![]),
        ("traversal en tar", man(vec![fe("a", "a")]), vec![Raw { name: "../../evil", kind: REG, data: "a" }]),
        ("traversal en manifiesto", man(vec![fe("../evil", "a")]), vec![Raw { name: "../evil", kind: REG, data: "a" }]),
        ("ruta absoluta", man(vec![fe("/etc/x", "a")]), vec![Raw { name: "/etc/x", kind: REG, data: "a" }]),
        ("enlace simbólico", man(vec![fe("a", "a")]), vec![Raw { name: "a", kind: tar::EntryType::Symlink, data: "/etc/passwd" }]),
        ("tamaño mentido", man(vec![FileEntry { size: 1, ..fe("a", "aaaa") }]), vec![Raw { name: "a", kind: REG, data: "aaaa" }]),
        ("setuid", man(vec![FileEntry { mode: 0o4755, ..fe("a", "a") }]), vec![Raw { name: "a", kind: REG, data: "a" }]),
        ("ruta reservada", man(vec![fe(".SPS/x", "a")]), vec![Raw { name: ".SPS/x", kind: REG, data: "a" }]),
        ("padre sin declarar", man(vec![fe("d/a", "a")]), vec![Raw { name: "d/a", kind: REG, data: "a" }]),
        ("id malo", Manifest { id: "../x".into(), ..man(vec![]) }, vec![]),
        ("duplicada", man(vec![fe("a", "a")]), vec![Raw { name: "a", kind: REG, data: "a" }, Raw { name: "a", kind: REG, data: "a" }]),
        ("hardlink", man(vec![fe("a", "a")]), vec![Raw { name: "a", kind: tar::EntryType::Link, data: "x" }]),
    ];
    for (name, m, ents) in cases {
        let (_g, p) = evil(&m, &ents);
        let dest = TempDir::new().unwrap();
        let sub = dest.path().join("apps");
        assert!(pkg::extract(&p, &sub).is_err(), "debería rechazarse: {name}");
        let left = if sub.exists() { fs::read_dir(&sub).unwrap().count() } else { 0 };
        assert_eq!(left, 0, "{name}: quedaron restos tras el fallo");
        assert!(!dest.path().join("evil").exists() && !Path::new("/evil").exists(), "{name}: escribió fuera");
    }
}

#[test]
fn failed_update_keeps_old_version() {
    let od = TempDir::new().unwrap();
    let (p, _) = pkg::build(mk_src("1.0.0").path(), od.path(), 3).unwrap();
    let dest = TempDir::new().unwrap();
    pkg::extract(&p, dest.path()).unwrap();
    let m = Manifest { id: "hola".into(), ..man(vec![fe("a", "a")]) };
    let (_g, bad) = evil(&m, &[Raw { name: "a", kind: REG, data: "z" }]);
    assert!(pkg::extract(&bad, dest.path()).is_err());
    assert!(dest.path().join("hola/bin/hola").exists(), "la versión anterior se perdió");
}

#[test]
fn not_a_package() {
    let d = TempDir::new().unwrap();
    let p = d.path().join("x.sps");
    fs::write(&p, "no soy un paquete").unwrap();
    assert!(pkg::extract(&p, d.path()).is_err());
}

#[test]
fn zstd_bomb_is_bounded_by_manifest() {
    // El manifiesto declara 1 byte, el tar trae 10 MiB: se corta y se rechaza sin escribir de más.
    let big: &'static str = Box::leak("x".repeat(10 << 20).into_boxed_str());
    let (_g, p) = evil(&man(vec![fe("a", "x")]), &[Raw { name: "a", kind: REG, data: big }]);
    let dest = TempDir::new().unwrap();
    assert!(pkg::extract(&p, dest.path()).is_err());
    assert_eq!(fs::read_dir(dest.path()).unwrap().count(), 0);
}

fn setup_keys() -> (TempDir, PathBuf, PathBuf) {
    let d = TempDir::new().unwrap();
    let (sec, publ, _) = sign::keygen("SPS test <t@x>", None).unwrap();
    fs::write(d.path().join("secret.asc"), sec).unwrap();
    fs::create_dir(d.path().join("keys")).unwrap();
    fs::write(d.path().join("keys/repo.asc"), publ).unwrap();
    let (s, k) = (d.path().join("secret.asc"), d.path().join("keys"));
    (d, s, k)
}

#[test]
fn signed_flow_end_to_end() {
    let (_kd, secret, keys) = setup_keys();
    let root = TempDir::new().unwrap();
    let c = ctx(root.path());
    let out = TempDir::new().unwrap();
    ops::build(&c, mk_src("1.0.0").path(), out.path(), 3, Some((&secret, None))).unwrap();
    let pk = out.path().join("hola-1.0.0-any.sps");
    assert!(out.path().join("hola-1.0.0-any.sps.sig").exists());
    ops::install(&c, &[pk.clone()], Some(&keys), false).unwrap();
    assert!(root.path().join("usr/apps/hola/bin/hola").exists());
    let db: serde_json::Value = serde_json::from_slice(&fs::read(root.path().join("var/lib/sps/local.json")).unwrap()).unwrap();
    assert_ne!(db["hola"]["signer"], "sin-firma");
    // actualización firmada
    ops::build(&c, mk_src("2.0.0").path(), out.path(), 3, Some((&secret, None))).unwrap();
    ops::install(&c, &[out.path().join("hola-2.0.0-any.sps")], Some(&keys), false).unwrap();
    // datos de usuario intactos al eliminar
    let data = root.path().join("home/u/.var/capps/hola");
    fs::create_dir_all(&data).unwrap();
    fs::write(data.join("datos"), "mios").unwrap();
    ops::remove(&c, &["hola".into()]).unwrap();
    assert!(!root.path().join("usr/apps/hola").exists());
    assert!(data.join("datos").exists());
    assert!(ops::remove(&c, &["hola".into()]).is_err());
    assert!(ops::remove(&c, &["../etc".into()]).is_err());
}

fn installed(root: &Path) -> bool { root.join("usr/apps/hola").exists() }

#[test]
fn signature_attacks_are_refused() {
    let (_kd, secret, keys) = setup_keys();
    let (_kd2, secret2, _keys2) = setup_keys(); // otro firmante, NO confiable
    let out = TempDir::new().unwrap();
    let c0 = ctx(TempDir::new().unwrap().path());
    ops::build(&c0, mk_src("1.0.0").path(), out.path(), 3, Some((&secret, None))).unwrap();
    let pk = out.path().join("hola-1.0.0-any.sps");
    let sig = out.path().join("hola-1.0.0-any.sps.sig");
    let try_install = |pk: &Path| -> (bool, TempDir) {
        let root = TempDir::new().unwrap();
        let r = ops::install(&ctx(root.path()), &[pk.to_path_buf()], Some(&keys), false);
        let inst = installed(root.path());
        assert!(!(r.is_err() && inst), "falló pero instaló");
        (r.is_ok(), root)
    };
    assert!(try_install(&pk).0, "el caso bueno debe instalarse");

    // 1) sin .sig
    let d = TempDir::new().unwrap();
    fs::copy(&pk, d.path().join("a.sps")).unwrap();
    assert!(!try_install(&d.path().join("a.sps")).0, "sin firma debe rechazarse");

    // 2) paquete alterado tras firmar (se vuelve a comprimir con otro contenido, misma firma)
    let (alt, _) = pkg::build(mk_src("1.0.1").path(), d.path(), 3).unwrap();
    fs::copy(&sig, format!("{}.sig", alt.display())).unwrap();
    assert!(!try_install(&alt).0, "firma de otro paquete debe rechazarse");

    // 3) un solo byte cambiado en el .sps
    let mut b = fs::read(&pk).unwrap();
    let n = b.len() / 2;
    b[n] ^= 1;
    fs::write(d.path().join("b.sps"), &b).unwrap();
    fs::copy(&sig, d.path().join("b.sps.sig")).unwrap();
    assert!(!try_install(&d.path().join("b.sps")).0, "byte alterado debe rechazarse");

    // 4) firmado por una clave que no está en el anillo
    let out2 = TempDir::new().unwrap();
    ops::build(&c0, mk_src("1.0.0").path(), out2.path(), 3, Some((&secret2, None))).unwrap();
    assert!(!try_install(&out2.path().join("hola-1.0.0-any.sps")).0, "firmante no confiable debe rechazarse");

    // 5) .sig basura
    fs::copy(&pk, d.path().join("c.sps")).unwrap();
    fs::write(d.path().join("c.sps.sig"), "basura").unwrap();
    assert!(!try_install(&d.path().join("c.sps")).0);

    // 6) anillo vacío: no se instala nada aunque la firma sea buena
    let root = TempDir::new().unwrap();
    let empty = TempDir::new().unwrap();
    assert!(ops::install(&ctx(root.path()), &[pk.clone()], Some(empty.path()), false).is_err());
    assert!(!installed(root.path()));

    // 7) --allow-unsigned sí permite (y lo anota en la base)
    let root = TempDir::new().unwrap();
    ops::install(&ctx(root.path()), &[d.path().join("a.sps")], Some(empty.path()), true).unwrap();
    let db: serde_json::Value = serde_json::from_slice(&fs::read(root.path().join("var/lib/sps/local.json")).unwrap()).unwrap();
    assert_eq!(db["hola"]["signer"], "sin-firma");
}

#[test]
fn passphrase_protected_key() {
    let d = TempDir::new().unwrap();
    let (sec, publ, _) = sign::keygen("Con clave <p@x>", Some("secreto")).unwrap();
    fs::write(d.path().join("s.asc"), sec).unwrap();
    fs::create_dir(d.path().join("keys")).unwrap();
    fs::write(d.path().join("keys/r.asc"), publ).unwrap();
    let out = TempDir::new().unwrap();
    let c = ctx(TempDir::new().unwrap().path());
    assert!(ops::build(&c, mk_src("1.0.0").path(), out.path(), 3, Some((&d.path().join("s.asc"), Some("mala".into())))).is_err(), "frase incorrecta");
    ops::build(&c, mk_src("1.0.0").path(), out.path(), 3, Some((&d.path().join("s.asc"), Some("secreto".into())))).unwrap();
    let root = TempDir::new().unwrap();
    ops::install(&ctx(root.path()), &[out.path().join("hola-1.0.0-any.sps")], Some(&d.path().join("keys")), false).unwrap();
}

fn de(path: &str) -> FileEntry { FileEntry { path: path.into(), kind: "dir".into(), mode: 0o755, size: 0, sha256: String::new() } }

#[test]
fn dot_and_dotdot_dirs_are_rejected() {
    for p in ["..", ".", "a/..", "./a"] {
        let (_g, pk) = evil(&man(vec![de(p)]), &[Raw { name: p, kind: tar::EntryType::Directory, data: "" }]);
        let dest = TempDir::new().unwrap();
        let sub = dest.path().join("apps");
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(pkg::extract(&pk, &sub).is_err(), "debe rechazar el directorio {p:?}");
        assert_eq!(fs::metadata(&sub).unwrap().permissions().mode() & 0o777, 0o750, "{p:?}: cambió permisos fuera del paquete");
    }
}

#[test]
fn modes_are_masked() {
    use std::os::unix::fs::PermissionsExt;
    let mut m = man(vec![FileEntry { mode: 0o666, ..fe("w", "x") }, FileEntry { mode: 0o777, ..fe("x", "y") }]);
    m.id = "modos".into();
    let (_g, pk) = evil(&m, &[Raw { name: "w", kind: REG, data: "x" }, Raw { name: "x", kind: REG, data: "y" }]);
    let dest = TempDir::new().unwrap();
    pkg::extract(&pk, dest.path()).unwrap();
    let mode = |p: &str| fs::metadata(dest.path().join("modos").join(p)).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode("w"), 0o644, "otros/grupo no deben poder escribir");
    assert_eq!(mode("x"), 0o755);
}

#[test]
fn signing_subkey_layout() {
    // keygen crea [C] + subclave [S] como GPG: firmar usa la subclave y se verifica con la clave pública completa.
    let (sec, publ, _) = sign::keygen("Sub <s@x>", None).unwrap();
    assert!(sec.contains("BEGIN PGP PRIVATE KEY") && publ.contains("BEGIN PGP PUBLIC KEY"));
}

#[test]
fn dir_modes_are_masked() {
    use std::os::unix::fs::PermissionsExt;
    let mut m = man(vec![FileEntry { mode: 0o777, ..de("d") }, fe("d/f", "x")]);
    m.id = "dmodo".into();
    let (_g, pk) = evil(&m, &[Raw { name: "d/", kind: tar::EntryType::Directory, data: "" }, Raw { name: "d/f", kind: REG, data: "x" }]);
    let dest = TempDir::new().unwrap();
    pkg::extract(&pk, dest.path()).unwrap();
    assert_eq!(fs::metadata(dest.path().join("dmodo/d")).unwrap().permissions().mode() & 0o777, 0o755);
}

// ---- tipos de paquete (app / tool / library) ----

fn mk_kind_src(id: &str, version: &str, extra: &str) -> TempDir {
    let d = TempDir::new().unwrap();
    fs::create_dir_all(d.path().join("bin")).unwrap();
    fs::write(d.path().join("bin/x"), "#!/bin/sh\necho x\n").unwrap();
    set_mode(&d.path().join("bin/x"), 0o755);
    fs::write(d.path().join(INPUT_NAME), format!(r#"{{"id":"{id}","version":"{version}","arch":"any"{extra}}}"#)).unwrap();
    d
}

fn build_and_install(root: &Path, src: &Path) -> sps_engine::error::Result<PathBuf> {
    let out = TempDir::new().unwrap();
    let (p, _) = pkg::build(src, out.path(), 3)?;
    let keep = root.join("_paquetes");
    fs::create_dir_all(&keep)?;
    let dst = keep.join(p.file_name().unwrap());
    fs::copy(&p, &dst)?;
    ops::install(&ctx(root), &[dst.clone()], None, true)?;
    Ok(dst)
}

#[test]
fn tool_se_instala_en_usr_apps_tools_y_se_elimina_de_ahi() {
    let root = TempDir::new().unwrap();
    let src = mk_kind_src("fastfetch", "2.0", r#","package_kind":"tool","tool_class":"system-info","declared_permissions":["system.info.read"]"#);
    build_and_install(root.path(), src.path()).unwrap();
    assert!(root.path().join("usr/apps/tools/fastfetch/bin/x").is_file());
    assert!(!root.path().join("usr/apps/fastfetch").exists(), "no debe quedar como app");
    let db = fs::read_to_string(root.path().join("var/lib/sps/local.json")).unwrap();
    assert!(db.contains(r#""package_kind": "tool""#), "{db}");
    ops::remove(&ctx(root.path()), &["fastfetch".to_string()]).unwrap();
    assert!(!root.path().join("usr/apps/tools/fastfetch").exists());
}

#[test]
fn biblioteca_va_a_libs_y_app_sigue_en_usr_apps() {
    let root = TempDir::new().unwrap();
    build_and_install(root.path(), mk_kind_src("libfoo", "1.0", r#","package_kind":"library""#).path()).unwrap();
    build_and_install(root.path(), mk_kind_src("camara", "1.0", r#","app_class":"camera""#).path()).unwrap();
    assert!(root.path().join("usr/apps/libs/libfoo/bin/x").is_file());
    assert!(root.path().join("usr/apps/camara/bin/x").is_file(), "sin package_kind se toma app, como siempre");
}

#[test]
fn rechazos_al_construir() {
    let out = TempDir::new().unwrap();
    // biblioteca con permisos
    let lib = mk_kind_src("libbad", "1", r#","package_kind":"library","declared_permissions":["red"]"#);
    assert!(pkg::build(lib.path(), out.path(), 3).is_err());
    // clase de otro tipo
    let t = mk_kind_src("tbad", "1", r#","package_kind":"tool","app_class":"camera""#);
    assert!(pkg::build(t.path(), out.path(), 3).is_err());
    // tipo desconocido, tipo que no es texto, nombre reservado
    assert!(pkg::build(mk_kind_src("k1", "1", r#","package_kind":"daemon""#).path(), out.path(), 3).is_err());
    assert!(pkg::build(mk_kind_src("k2", "1", r#","package_kind":3"#).path(), out.path(), 3).is_err());
    assert!(pkg::build(mk_kind_src("tools", "1", "").path(), out.path(), 3).is_err());
}

#[test]
fn cambiar_de_tipo_en_una_actualizacion_se_rechaza() {
    let root = TempDir::new().unwrap();
    build_and_install(root.path(), mk_kind_src("algo", "1.0", "").path()).unwrap();
    let err = build_and_install(root.path(), mk_kind_src("algo", "2.0", r#","package_kind":"tool""#).path());
    assert!(err.is_err(), "app -> tool debe rechazarse");
    assert!(root.path().join("usr/apps/algo/bin/x").is_file(), "la versión anterior se conserva");
    assert!(!root.path().join("usr/apps/tools/algo").exists());
}

#[test]
fn el_manifiesto_verificado_queda_fuera_de_la_carpeta_de_la_app() {
    use std::os::unix::fs::PermissionsExt;
    let root = TempDir::new().unwrap();
    let extra = r#","package_kind":"tool","tool_class":"system-info","declared_permissions":["system.info.read"]"#;
    build_and_install(root.path(), mk_kind_src("fastfetch", "2.0", extra).path()).unwrap();
    let mp = root.path().join("var/lib/sps/manifests/fastfetch.json");
    let v: serde_json::Value = serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
    assert_eq!(v["id"], "fastfetch");
    assert_eq!(v["version"], "2.0");
    assert_eq!(v["package_kind"], "tool");
    assert_eq!(v["meta"]["tool_class"], "system-info");
    assert_eq!(v["meta"]["declared_permissions"][0], "system.info.read");
    assert_eq!(fs::metadata(&mp).unwrap().permissions().mode() & 0o777, 0o644);
    assert_eq!(fs::metadata(mp.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o755);
    // la app no ve ni puede cambiar su propio manifiesto: no está en su carpeta
    assert!(!root.path().join("usr/apps/tools/fastfetch/.SPS").exists());
    // una versión nueva lo reemplaza
    build_and_install(root.path(), mk_kind_src("fastfetch", "2.1", extra).path()).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
    assert_eq!(v["version"], "2.1");
    // no quedan temporales
    let left: Vec<_> = fs::read_dir(mp.parent().unwrap()).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(left.len(), 1, "{left:?}");
    // al eliminar, se va
    ops::remove(&ctx(root.path()), &["fastfetch".to_string()]).unwrap();
    assert!(!mp.exists());
}

// ---- acceso directo (cshim) de las tools ----

/// Deja un `cshim` de mentira en la raíz de prueba (lo que traería la imagen base) y devuelve sus bytes.
fn poner_cshim(root: &Path) -> Vec<u8> {
    let p = root.join("usr/libexec/sps/cshim");
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let bytes = b"#!/bin/sh\n# cshim de prueba\n".to_vec();
    fs::write(&p, &bytes).unwrap();
    set_mode(&p, 0o755);
    bytes
}

const TOOL_EXTRA: &str = r#","package_kind":"tool","tool_class":"system-info","declared_permissions":["system.info.read"]"#;

#[test]
fn tool_recibe_acceso_directo_y_se_borra_al_eliminarla() {
    use std::os::unix::fs::PermissionsExt;
    let root = TempDir::new().unwrap();
    let bytes = poner_cshim(root.path());
    build_and_install(root.path(), mk_kind_src("fastfetch", "2.0", TOOL_EXTRA).path()).unwrap();
    let shim = root.path().join("usr/apps/bin/fastfetch");
    assert_eq!(fs::read(&shim).unwrap(), bytes, "es una copia de cshim");
    assert_eq!(fs::metadata(&shim).unwrap().permissions().mode() & 0o777, 0o755);
    assert!(!fs::symlink_metadata(&shim).unwrap().file_type().is_symlink(), "nunca un symlink");
    ops::remove(&ctx(root.path()), &["fastfetch".to_string()]).unwrap();
    assert!(!shim.exists(), "al eliminar la tool se borra su acceso directo");
}

#[test]
fn apps_y_bibliotecas_no_reciben_acceso_directo() {
    let root = TempDir::new().unwrap();
    poner_cshim(root.path());
    build_and_install(root.path(), mk_kind_src("camara", "1.0", r#","app_class":"camera""#).path()).unwrap();
    build_and_install(root.path(), mk_kind_src("libfoo", "1.0", r#","package_kind":"library""#).path()).unwrap();
    assert!(!root.path().join("usr/apps/bin").exists());
}

#[test]
fn sin_cshim_en_la_imagen_la_tool_se_instala_igual() {
    let root = TempDir::new().unwrap();
    build_and_install(root.path(), mk_kind_src("fastfetch", "2.0", TOOL_EXTRA).path()).unwrap();
    assert!(root.path().join("usr/apps/tools/fastfetch/bin/x").is_file());
    assert!(!root.path().join("usr/apps/bin/fastfetch").exists());
}
