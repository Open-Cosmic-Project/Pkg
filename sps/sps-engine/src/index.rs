//! Verificación del índice firmado del repositorio (formato 1). Ver repo-format.md.
//! Dos etapas, cualquier fallo rechaza:
//!   `parse_verified` (sps -Sy):  firma del índice con el anillo del REPOSITORIO, formato, vigencia, nombres seguros
//!   `verify_package` (instalar): tamaño y SHA-256, clave no revocada por el índice, firma del .sps hecha por
//!                                EXACTAMENTE la huella que declara el índice (anillo de DESARROLLADORES)
use crate::{bail, error::Result, sign::Keyring};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Entry {
    pub name: String,
    /// `app` | `tool` | `library`. Obligatorio (índice formato 2): el cliente compara este valor con el del manifiesto firmado.
    pub package_kind: String,
    pub version: String,
    pub file: String,
    pub size: u64,
    pub sha256: String,
    pub manifest_sha256: String,
    pub tag: String,
    pub developer: String,
    /// Dependencias del paquete (`nombre`, `nombre>=v`, `nombre<v`), copiadas del manifiesto. Opcional en el índice;
    /// al instalar se comprueba que coincidan EXACTAMENTE con las del manifiesto firmado por el desarrollador.
    #[serde(default)]
    pub dependencies: Vec<String>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct Index {
    pub format: u32,
    pub channel: String,
    pub repo: String,
    pub arch: String,
    pub generated_at: String,
    pub expires_at: String,
    pub revoked_keys: Vec<String>,
    pub packages: Vec<Entry>,
}

/// "YYYY-MM-DDTHH:MM:SSZ" (UTC) -> segundos desde la época. Sin dependencias de fechas.
pub fn parse_utc(s: &str) -> Result<u64> {
    let b = s.as_bytes();
    let ok = b.len() == 20 && b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':' && b[19] == b'Z';
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse::<i64>().ok() };
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) = (num(0..4), num(5..7), num(8..10), num(11..13), num(14..16), num(17..19)) else {
        bail!("fecha inválida '{s}'");
    };
    if !ok || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        bail!("fecha inválida '{s}'");
    }
    // días desde 1970-01-01 (algoritmo de Howard Hinnant)
    let (y2, m2) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let t = days * 86400 + h * 3600 + mi * 60 + se;
    if t < 0 {
        bail!("fecha anterior a 1970 '{s}'");
    }
    Ok(t as u64)
}

fn safe_name(f: &str) -> bool {
    !f.is_empty() && f.len() <= 255 && !f.starts_with('.') && f.ends_with(".sps")
        && f.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+'))
}

fn sha256_file(p: &Path) -> Result<String> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

impl Index {
    /// `revoked_keys` es un conjunto: el SQLite lo guarda ordenado y sin repetidos, así que para comparar dos índices
    /// hay que normalizar antes.
    pub fn canonical(mut self) -> Index {
        for k in self.revoked_keys.iter_mut() { *k = k.to_ascii_uppercase(); }
        self.revoked_keys.sort();
        self.revoked_keys.dedup();
        self
    }
}

/// Comprobaciones de contenido comunes al índice JSON y al SQLite (la firma ya está verificada).
pub fn validate(idx: &Index, now: u64) -> Result<()> {
    if idx.format != 2 {
        bail!("formato de índice {} no soportado (se espera 2: con package_kind)", idx.format);
    }
    let exp = parse_utc(&idx.expires_at)?;
    if exp <= now {
        bail!("el índice caducó el {}", idx.expires_at);
    }
    let mut kind_of: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for e in &idx.packages {
        if !safe_name(&e.file) {
            bail!("nombre de archivo no permitido en el índice: '{}'", e.file);
        }
        crate::manifest::valid_kind(&e.package_kind).map_err(|er| crate::error::Error(format!("índice: {} {}: {er}", e.name, e.version)))?;
        crate::deps::parse_all(&e.dependencies).map_err(|er| crate::error::Error(format!("índice: {} {}: {er}", e.name, e.version)))?;
        // Un nombre, un solo tipo: una app y una herramienta no pueden llamarse igual (evita confusiones y typosquatting entre tipos).
        if let Some(prev) = kind_of.insert(&e.name, &e.package_kind) {
            if prev != e.package_kind {
                bail!("índice: '{}' aparece como {prev} y como {}", e.name, e.package_kind);
            }
        }
    }
    Ok(())
}

/// Etapa 1. Verifica los BYTES del índice y devuelve el índice ya confiable (se parsea el mismo buffer que se verificó).
pub fn parse_verified(index_bytes: &[u8], sig_bytes: &[u8], repo_keys: &Keyring, now: u64) -> Result<Index> {
    repo_keys.verify_bytes_as(index_bytes, sig_bytes, None, now).map_err(|e| crate::error::Error(format!("índice: {e}")))?;
    let idx: Index = serde_json::from_slice(index_bytes)?;
    validate(&idx, now)?;
    Ok(idx)
}

/// Etapa 2. Verifica un .sps descargado (`file` + `file.sig`) contra su entrada del índice ya confiable.
pub fn verify_package(idx: &Index, e: &Entry, file: &Path, sig: &Path, dev_keys: &Keyring, now: u64) -> Result<()> {
    let meta = fs::metadata(file).map_err(|_| crate::error::Error(format!("falta {}", e.file)))?;
    if meta.len() != e.size {
        bail!("{}: el tamaño no coincide con el índice", e.file);
    }
    if sha256_file(file)? != e.sha256.to_ascii_lowercase() {
        bail!("{}: el SHA-256 no coincide con el índice", e.file);
    }
    let dev = e.developer.to_ascii_uppercase();
    if idx.revoked_keys.iter().any(|k| k.to_ascii_uppercase() == dev) {
        bail!("{}: la clave {} está en cuarentena o revocada", e.file, dev);
    }
    dev_keys.verify_file_as(file, sig, Some(&dev), now).map_err(|er| crate::error::Error(format!("{}: {er}", e.file)))?;
    Ok(())
}

/// Verifica una carpeta completa (index.json, index.json.sig, .sps y .sig): útil para una mirror local o pruebas.
/// Si también hay `index.db.zst`, se verifica y debe describir EXACTAMENTE el mismo índice que el JSON.
pub fn verify_dir(dir: &Path, repo_keys: &Keyring, dev_keys: &Keyring, now: u64) -> Result<Index> {
    let idx = parse_verified(&fs::read(dir.join("index.json"))?, &read_sig(&dir.join("index.json.sig"))?, repo_keys, now)?;
    if dir.join("index.db.zst").exists() {
        let dbi = crate::indexdb::parse_verified_db(&fs::read(dir.join("index.db.zst"))?, &read_sig(&dir.join("index.db.zst.sig"))?, repo_keys, now)?;
        if dbi.canonical() != idx_canon(&fs::read(dir.join("index.json"))?)? {
            bail!("index.db.zst no describe lo mismo que index.json (generado de otro momento o alterado)");
        }
    }
    for e in &idx.packages {
        let f = dir.join(crate::manifest::kind_repo_dir(&e.package_kind)).join(&e.file);
        let mut sig = f.clone().into_os_string();
        sig.push(".sig");
        verify_package(&idx, e, &f, Path::new(&sig), dev_keys, now)?;
    }
    Ok(idx)
}

fn read_sig(p: &Path) -> Result<Vec<u8>> {
    match fs::read(p) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("índice: falta la firma ({})", p.display()),
        Err(e) => Err(e.into()),
    }
}

fn idx_canon(b: &[u8]) -> Result<Index> { Ok(serde_json::from_slice::<Index>(b)?.canonical()) }

const DB_FILES: [&str; 2] = ["index.db.zst", "index.db.zst.sig"];
const JSON_FILES: [&str; 2] = ["index.json", "index.json.sig"];

/// Índice guardado, con la firma verificada pero SIN comprobar vigencia ni contenido (solo para el anti-rollback).
fn stored_unvalidated(dir: &Path, repo_keys: &Keyring, now: u64) -> Option<Index> {
    if let (Ok(z), Ok(s)) = (fs::read(dir.join("index.db.zst")), fs::read(dir.join("index.db.zst.sig"))) {
        return crate::indexdb::parse_signed_unvalidated(&z, &s, repo_keys, now).ok();
    }
    let (b, s) = (fs::read(dir.join("index.json")).ok()?, fs::read(dir.join("index.json.sig")).ok()?);
    repo_keys.verify_bytes_as(&b, &s, None, now).ok()?;
    serde_json::from_slice(&b).ok()
}

/// Índice guardado por `sps -Sy`, vuelto a verificar ahora (firma, vigencia y contenido). Prefiere el SQLite;
/// `None` si no hay ninguno de los dos.
pub fn load_stored(dir: &Path, repo_keys: &Keyring, now: u64) -> Result<Option<Index>> {
    if let (Ok(z), Ok(s)) = (fs::read(dir.join("index.db.zst")), fs::read(dir.join("index.db.zst.sig"))) {
        return crate::indexdb::parse_verified_db(&z, &s, repo_keys, now).map(Some);
    }
    match (fs::read(dir.join("index.json")), fs::read(dir.join("index.json.sig"))) {
        (Ok(i), Ok(s)) => parse_verified(&i, &s, repo_keys, now).map(Some),
        _ => Ok(None),
    }
}

/// `sps -Sy`: verifica el índice descargado en `src` y SOLO si es válido lo guarda en `dest` con rename atómico.
/// `src` trae `index.db.zst` + `.sig` (preferido) o `index.json` + `.sig`. Se escriben los mismos bytes que se verificaron.
/// Si falla, `dest` queda intacto. Al guardar una forma se borra la otra, para que nunca convivan dos versiones.
pub fn sync_index(src: &Path, repo_keys: &Keyring, dest: &Path, now: u64) -> Result<Index> {
    let use_db = src.join("index.db.zst").exists();
    let (idx, files, stale) = if use_db {
        let (zb, sb) = (fs::read(src.join("index.db.zst"))?, read_sig(&src.join("index.db.zst.sig"))?);
        let idx = crate::indexdb::parse_signed_unvalidated(&zb, &sb, repo_keys, now)?;
        validate(&idx, now)?;
        (idx, [("index.db.zst.sig", sb), ("index.db.zst", zb)], JSON_FILES)
    } else {
        let (ib, sb) = (fs::read(src.join("index.json"))?, read_sig(&src.join("index.json.sig"))?);
        (parse_verified(&ib, &sb, repo_keys, now)?, [("index.json.sig", sb), ("index.json", ib)], DB_FILES)
    };
    // Anti-rollback del índice: una mirror atrasada (o maliciosa) puede servir un índice viejo con firma válida.
    // Se compara con el que ya tenemos guardado (en cualquiera de sus dos formas), si su firma sigue siendo válida y es
    // del mismo canal y arquitectura (cambiar de canal sí está permitido). Un índice igual de reciente se acepta.
    if let Some(old) = stored_unvalidated(dest, repo_keys, now) {
        if old.channel == idx.channel && old.arch == idx.arch {
            if let (Ok(o), Ok(n)) = (parse_utc(&old.generated_at), parse_utc(&idx.generated_at)) {
                if n < o {
                    bail!("el índice ofrecido ({}) es más viejo que el que ya tienes ({}); la mirror está atrasada o intenta un rollback", idx.generated_at, old.generated_at);
                }
            }
        }
    }
    fs::create_dir_all(dest)?;
    for (name, bytes) in &files {
        let mut t = tempfile::NamedTempFile::new_in(dest)?;
        std::io::Write::write_all(&mut t, bytes)?;
        t.as_file().sync_all()?;
        fs::set_permissions(t.path(), <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o644))?;
        t.persist(dest.join(name)).map_err(|e| e.error)?;
    }
    for f in stale {
        let _ = fs::remove_file(dest.join(f));
    }
    Ok(idx)
}
