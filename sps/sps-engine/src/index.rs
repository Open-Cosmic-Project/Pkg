//! Verificación del índice firmado del repositorio (formato 1). Ver repo-format.md.
//! Dos etapas, cualquier fallo rechaza:
//!   `parse_verified` (sps -Sy):  firma del índice con el anillo del REPOSITORIO, formato, vigencia, nombres seguros
//!   `verify_package` (instalar): tamaño y SHA-256, clave no revocada por el índice, firma del .sps hecha por
//!                                EXACTAMENTE la huella que declara el índice (anillo de DESARROLLADORES)
use crate::{bail, error::Result, sign::Keyring};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path};

#[derive(Debug, Clone, Deserialize)]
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
}

#[derive(Debug, Deserialize)]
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

/// Etapa 1. Verifica los BYTES del índice y devuelve el índice ya confiable (se parsea el mismo buffer que se verificó).
pub fn parse_verified(index_bytes: &[u8], sig_bytes: &[u8], repo_keys: &Keyring, now: u64) -> Result<Index> {
    repo_keys.verify_bytes_as(index_bytes, sig_bytes, None, now).map_err(|e| crate::error::Error(format!("índice: {e}")))?;
    let idx: Index = serde_json::from_slice(index_bytes)?;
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
        // Un nombre, un solo tipo: una app y una herramienta no pueden llamarse igual (evita confusiones y typosquatting entre tipos).
        if let Some(prev) = kind_of.insert(&e.name, &e.package_kind) {
            if prev != e.package_kind {
                bail!("índice: '{}' aparece como {prev} y como {}", e.name, e.package_kind);
            }
        }
    }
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
pub fn verify_dir(dir: &Path, repo_keys: &Keyring, dev_keys: &Keyring, now: u64) -> Result<Index> {
    let idx = parse_verified(&fs::read(dir.join("index.json"))?, &read_sig(&dir.join("index.json.sig"))?, repo_keys, now)?;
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

/// `sps -Sy`: verifica el índice descargado en `src` y SOLO si es válido lo guarda en `dest` (index.json + index.json.sig)
/// con rename atómico. Se escriben los mismos bytes que se verificaron. Si falla, `dest` queda intacto.
pub fn sync_index(src: &Path, repo_keys: &Keyring, dest: &Path, now: u64) -> Result<Index> {
    let ib = fs::read(src.join("index.json"))?;
    let sb = read_sig(&src.join("index.json.sig"))?;
    let idx = parse_verified(&ib, &sb, repo_keys, now)?;
    // Anti-rollback del índice: una mirror atrasada (o maliciosa) puede servir un índice viejo con firma válida.
    // Se compara con el que ya tenemos guardado, si su firma sigue siendo válida y es del mismo canal y arquitectura
    // (cambiar de canal sí está permitido). Un índice igual de reciente se acepta.
    if let (Ok(ob), Ok(osb)) = (fs::read(dest.join("index.json")), fs::read(dest.join("index.json.sig"))) {
        if repo_keys.verify_bytes_as(&ob, &osb, None, now).is_ok() {
            if let Ok(old) = serde_json::from_slice::<Index>(&ob) {
                if old.channel == idx.channel && old.arch == idx.arch {
                    if let (Ok(o), Ok(n)) = (parse_utc(&old.generated_at), parse_utc(&idx.generated_at)) {
                        if n < o {
                            bail!("el índice ofrecido ({}) es más viejo que el que ya tienes ({}); la mirror está atrasada o intenta un rollback", idx.generated_at, old.generated_at);
                        }
                    }
                }
            }
        }
    }
    fs::create_dir_all(dest)?;
    for (name, bytes) in [("index.json.sig", &sb), ("index.json", &ib)] {
        let mut t = tempfile::NamedTempFile::new_in(dest)?;
        std::io::Write::write_all(&mut t, bytes)?;
        t.as_file().sync_all()?;
        fs::set_permissions(t.path(), <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o644))?;
        t.persist(dest.join(name)).map_err(|e| e.error)?;
    }
    Ok(idx)
}
