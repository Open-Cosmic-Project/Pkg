//! Construcción y extracción segura de paquetes .sps (tar + zstd, manifiesto como primera entrada).
use crate::{bail, error::Result, manifest::*};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub fn hash_file(p: &Path) -> Result<String> {
    hash_reader(&mut fs::File::open(p)?)
}

fn read_input(p: &Path) -> Result<Manifest> {
    let b = fs::read(p).map_err(|e| crate::error::Error(format!("falta {INPUT_NAME} en el directorio del paquete: {e}")))?;
    let v: serde_json::Value = serde_json::from_slice(&b)?;
    let mut obj = match v {
        serde_json::Value::Object(o) => o,
        _ => bail!("{INPUT_NAME} debe ser un objeto JSON"),
    };
    let mut take = |k: &str| -> Result<String> {
        match obj.remove(k) {
            Some(serde_json::Value::String(s)) => Ok(s),
            _ => bail!("{INPUT_NAME}: falta el campo de texto {k:?}"),
        }
    };
    let (id, version, arch) = (take("id")?, take("version")?, take("arch")?);
    let package_kind = match obj.remove("package_kind") {
        None => default_kind(),
        Some(serde_json::Value::String(s)) => s,
        Some(_) => bail!("{INPUT_NAME}: package_kind debe ser un texto (app, tool o library)"),
    };
    let dependencies = match obj.remove("dependencies") {
        None => vec![],
        Some(serde_json::Value::Array(a)) => a
            .into_iter()
            .map(|d| match d {
                serde_json::Value::String(s) => Ok(s),
                _ => bail!("{INPUT_NAME}: dependencies debe ser una lista de textos"),
            })
            .collect::<Result<Vec<_>>>()?,
        Some(_) => bail!("{INPUT_NAME}: dependencies debe ser una lista de textos"),
    };
    Ok(Manifest { format: FORMAT_VERSION, id, package_kind, version, arch, meta: obj.into_iter().collect(), dependencies, files: vec![] })
}

fn walk(base: &Path, rel: &str, out: &mut Vec<FileEntry>) -> Result<()> {
    let dir = if rel.is_empty() { base.to_path_buf() } else { base.join(rel) };
    let mut names: Vec<_> = fs::read_dir(&dir)?.collect::<io::Result<Vec<_>>>()?;
    names.sort_by_key(|e| e.file_name());
    for e in names {
        let name = e.file_name().into_string().map_err(|_| crate::error::Error("nombre de archivo no UTF-8".into()))?;
        let r = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        if rel.is_empty() && name == INPUT_NAME {
            continue;
        }
        valid_path(&r)?;
        let md = fs::symlink_metadata(e.path())?;
        let ft = md.file_type();
        let mode = md.permissions().mode() & 0o777;
        if ft.is_symlink() {
            bail!("enlaces simbólicos no permitidos en el paquete: {r}");
        } else if ft.is_dir() {
            out.push(FileEntry { path: r.clone(), kind: "dir".into(), mode, size: 0, sha256: String::new() });
            walk(base, &r, out)?;
        } else if ft.is_file() {
            out.push(FileEntry { path: r, kind: "file".into(), mode, size: md.len(), sha256: hash_file(&e.path())? });
        } else {
            bail!("tipo de archivo no permitido: {r}");
        }
    }
    Ok(())
}

/// Empaqueta `src` en `out_dir/<id>-<version>-<arch>.sps`. Devuelve (ruta, sha256 del archivo).
pub fn build(src: &Path, out_dir: &Path, level: i32) -> Result<(PathBuf, String)> {
    let mut m = read_input(&src.join(INPUT_NAME))?;
    walk(src, "", &mut m.files)?;
    m.files.sort_by(|a, b| a.path.cmp(&b.path));
    m.validate(u64::MAX)?;
    fs::create_dir_all(out_dir)?;
    let final_path = out_dir.join(format!("{}-{}-{}.sps", m.id, m.version, m.arch));
    let tmp = tempfile::NamedTempFile::new_in(out_dir)?;
    {
        let enc = zstd::Encoder::new(tmp.as_file(), level)?.auto_finish();
        let mut tb = tar::Builder::new(enc);
        let mj = serde_json::to_vec_pretty(&m)?;
        append(&mut tb, MANIFEST_PATH, 0o644, false, &mj[..], mj.len() as u64)?;
        for e in &m.files {
            if e.kind == "dir" {
                append(&mut tb, &e.path, e.mode, true, io::empty(), 0)?;
            } else {
                let f = fs::File::open(src.join(&e.path))?;
                // take(size): si el archivo creció durante el empaquetado, falla en vez de corromperse.
                append(&mut tb, &e.path, e.mode, false, f.take(e.size), e.size)?;
            }
        }
        tb.into_inner()?.flush()?;
    }
    tmp.as_file().sync_all()?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o644))?;
    let sum = hash_file(tmp.path())?;
    tmp.persist(&final_path).map_err(|e| e.error)?;
    Ok((final_path, sum))
}

fn append<W: Write, R: Read>(tb: &mut tar::Builder<W>, path: &str, mode: u32, dir: bool, data: R, size: u64) -> Result<()> {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(if dir { tar::EntryType::Directory } else { tar::EntryType::Regular });
    h.set_mode(mode);
    h.set_size(size);
    h.set_mtime(0);
    h.set_uid(0);
    h.set_gid(0);
    if dir {
        tb.append_data(&mut h, format!("{path}/"), data)?;
    } else {
        tb.append_data(&mut h, path, data)?;
    }
    Ok(())
}

fn open_decoder<'a>(f: impl Read + 'a) -> Result<tar::Archive<impl Read + 'a>> {
    let mut d = zstd::Decoder::new(f)?;
    d.window_log_max(27)?; // acota la memoria del descompresor (128 MiB)
    Ok(tar::Archive::new(d))
}

/// Lee y valida solo el manifiesto.
pub fn read_manifest(archive: &Path) -> Result<Manifest> {
    let mut a = open_decoder(fs::File::open(archive)?)?;
    let mut it = a.entries().map_err(|e| crate::error::Error(format!("no es un paquete .sps válido: {e}")))?;
    first_manifest(&mut it)
}

fn first_manifest<R: Read>(it: &mut tar::Entries<'_, R>) -> Result<Manifest> {
    first_manifest_raw(it).map(|(m, _)| m)
}

/// Igual que `first_manifest`, pero devuelve también los bytes EXACTOS de `.SPS/manifest.json` (para comparar su hash con el índice).
fn first_manifest_raw<R: Read>(it: &mut tar::Entries<'_, R>) -> Result<(Manifest, Vec<u8>)> {
    let mut e = match it.next() {
        Some(Ok(e)) => e,
        _ => bail!("no es un paquete .sps válido"),
    };
    if e.path_bytes().as_ref() != MANIFEST_PATH.as_bytes() || e.header().entry_type() != tar::EntryType::Regular {
        bail!("la primera entrada del paquete no es el manifiesto");
    }
    if e.header().size()? > MAX_MANIFEST_BYTES {
        bail!("manifiesto demasiado grande");
    }
    let mut b = Vec::new();
    (&mut e).take(MAX_MANIFEST_BYTES).read_to_end(&mut b)?;
    let m: Manifest = serde_json::from_slice(&b).map_err(|e| crate::error::Error(format!("manifiesto corrupto: {e}")))?;
    m.validate(DEFAULT_MAX_TOTAL).map_err(|e| crate::error::Error(format!("manifiesto rechazado: {e}")))?;
    Ok((m, b))
}

/// Manifiesto validado + SHA-256 (hex) de sus bytes exactos.
pub fn read_manifest_hashed(archive: &Path) -> Result<(Manifest, String)> {
    let mut a = open_decoder(fs::File::open(archive)?)?;
    let mut it = a.entries().map_err(|e| crate::error::Error(format!("no es un paquete .sps válido: {e}")))?;
    let (m, raw) = first_manifest_raw(&mut it)?;
    Ok((m, hash_reader(&mut &raw[..])?))
}

/// Instala el paquete en `dest_parent/<id>` de forma atómica. Cada archivo se verifica contra el manifiesto;
/// cualquier discrepancia aborta sin tocar `dest_parent/<id>` (y la versión anterior se conserva).
pub fn extract(archive: &Path, dest_parent: &Path) -> Result<Manifest> {
    let mut a = open_decoder(fs::File::open(archive)?)?;
    let mut it = a.entries().map_err(|e| crate::error::Error(format!("no es un paquete .sps válido: {e}")))?;
    let m = first_manifest(&mut it)?;
    fs::create_dir_all(dest_parent)?;
    let stage = tempfile::Builder::new().prefix(".sps-staging-").tempdir_in(dest_parent)?; // se borra solo si falla
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o700))?;

    let want: BTreeMap<&str, &FileEntry> = m.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for ent in it {
        let mut ent = ent.map_err(|e| crate::error::Error(format!("paquete dañado: {e}")))?;
        let raw = ent.path_bytes().into_owned();
        let name = std::str::from_utf8(&raw).map_err(|_| crate::error::Error("entrada con nombre no UTF-8".into()))?;
        let name = name.strip_suffix('/').unwrap_or(name).to_string();
        valid_path(&name).map_err(|e| crate::error::Error(format!("entrada rechazada: {e}")))?;
        let Some(fe) = want.get(name.as_str()) else { bail!("entrada {name:?} no declarada en el manifiesto") };
        if !seen.insert(name.clone()) {
            bail!("entrada duplicada en el paquete: {name:?}");
        }
        let target = stage.path().join(&name);
        let et = ent.header().entry_type();
        match (fe.kind.as_str(), et) {
            ("dir", tar::EntryType::Directory) => fs::create_dir_all(&target)?,
            ("file", tar::EntryType::Regular) => {
                if ent.header().size()? != fe.size {
                    bail!("tamaño de {name:?} no coincide con el manifiesto");
                }
                if let Some(p) = target.parent() { fs::create_dir_all(p)?; }
                write_verified(&target, &mut ent, fe)?;
            }
            _ => bail!("tipo de entrada no permitido o distinto del manifiesto: {name:?}"),
        }
    }
    if let Some(p) = want.keys().find(|p| !seen.contains(**p)) {
        bail!("falta en el paquete la entrada declarada {p:?}");
    }
    // Permisos de directorios al final (los más profundos primero).
    let mut dirs: Vec<&str> = want.iter().filter(|(_, f)| f.kind == "dir").map(|(p, _)| *p).collect();
    dirs.sort_by(|a, b| b.cmp(a));
    for d in dirs {
        fs::set_permissions(stage.path().join(d), fs::Permissions::from_mode(want[d].mode & 0o755 | 0o700))?;
    }
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o755))?;

    let dest = dest_parent.join(&m.id);
    let stage_path = stage.keep();
    let old = {
        let mut o = stage_path.clone().into_os_string();
        o.push(".old");
        PathBuf::from(o)
    };
    let had_old = fs::symlink_metadata(&dest).is_ok();
    if had_old {
        fs::rename(&dest, &old).inspect_err(|_| { let _ = fs::remove_dir_all(&stage_path); })?;
    }
    if let Err(e) = fs::rename(&stage_path, &dest) {
        if had_old { let _ = fs::rename(&old, &dest); }
        let _ = fs::remove_dir_all(&stage_path);
        return Err(e.into());
    }
    if had_old { let _ = fs::remove_dir_all(&old); }
    Ok(m)
}

fn write_verified(target: &Path, r: &mut impl Read, fe: &FileEntry) -> Result<()> {
    // create_new = O_EXCL: nunca sigue ni reemplaza un archivo o enlace ya existente.
    let mut out = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(target)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut r = r.take(fe.size + 1);
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 { break; }
        total += n as u64;
        h.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    if total != fe.size {
        bail!("tamaño real de {:?} no coincide con el manifiesto", fe.path);
    }
    if hex::encode(h.finalize()) != fe.sha256 {
        bail!("SHA-256 de {:?} no coincide con el manifiesto", fe.path);
    }
    out.sync_all()?;
    drop(out);
    fs::set_permissions(target, fs::Permissions::from_mode(fe.mode & 0o755 | 0o400))?;
    Ok(())
}

pub fn hash_reader(r: &mut impl Read) -> Result<String> {
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}
