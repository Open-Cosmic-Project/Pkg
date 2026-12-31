//! `sps -S`: planificar e instalar desde un repositorio ya sincronizado.
//! La red vive en la CLI (Go); aquí se decide TODO lo que es confianza:
//!   `plan`          relee el índice guardado (firma, vigencia) y decide qué versión de qué repo se instalaría
//!   `install_repo`  verifica el .sps descargado contra el índice (tamaño, SHA-256, firma del desarrollador exacta,
//!                   clave no revocada) y que su manifiesto coincida con la entrada del índice, y solo entonces instala.
use crate::{bail, db::{Db, Record}, deps, error::Result, index::{self, Entry, Index}, ops::Ctx, pkg, sign};
use std::{cmp::Ordering, fs, io::Write, path::Path};

fn valid_repo(r: &str) -> Result<()> {
    if r.is_empty() || !r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        bail!("nombre de repositorio no válido: '{r}'");
    }
    Ok(())
}

/// Índice guardado por `sps -Sy`, vuelto a verificar ahora (el disco no es de confianza por sí solo).
pub fn load_index(c: &Ctx, repo: &str, ring: &sign::Keyring, now: u64) -> Result<Index> {
    valid_repo(repo)?;
    let dir = c.root.join("var/lib/sps/sync").join(repo);
    match index::load_stored(&dir, ring, now) {
        Ok(Some(i)) => Ok(i),
        Ok(None) => bail!("no hay índice de '{repo}': ejecute primero 'sps -Sy'"),
        Err(e) => Err(crate::error::Error(format!("{repo}: {e} (ejecute 'sps -Sy')"))),
    }
}

/// Compara versiones: trozos separados por . - + _ ; numérico contra numérico por valor; un trozo alfabético extra
/// (0.2.0-etapa2) es una pre-versión y vale MENOS que la versión sin él; un trozo numérico extra vale más.
pub fn vercmp(a: &str, b: &str) -> Ordering {
    let toks = |s: &str| -> Vec<String> { s.split(|c: char| matches!(c, '.' | '-' | '+' | '_')).filter(|t| !t.is_empty()).map(str::to_string).collect() };
    let (ta, tb) = (toks(a), toks(b));
    let num = |t: &str| t.bytes().all(|c| c.is_ascii_digit());
    for (x, y) in ta.iter().zip(tb.iter()) {
        let o = match (num(x), num(y)) {
            (true, true) => {
                let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                x.len().cmp(&y.len()).then_with(|| x.cmp(y))
            }
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    match ta.len().cmp(&tb.len()) {
        Ordering::Equal => Ordering::Equal,
        Ordering::Greater => if num(&ta[tb.len()]) { Ordering::Greater } else { Ordering::Less },
        Ordering::Less => if num(&tb[ta.len()]) { Ordering::Less } else { Ordering::Greater },
    }
}

/// "nombre" o "nombre=versión".
fn split_target(t: &str) -> Result<(&str, Option<&str>)> {
    let (n, v) = match t.split_once('=') { Some((n, v)) => (n, Some(v)), None => (t, None) };
    crate::manifest::valid_id(n)?;
    if let Some(v) = v { crate::manifest::valid_version(v)?; }
    Ok((n, v))
}

/// Primer repositorio (en el orden de sps.conf) que contiene el nombre; dentro de él, la versión pedida o la más alta.
fn resolve<'a>(idxs: &'a [(String, Index)], name: &str, ver: Option<&str>) -> Result<(&'a str, &'a Entry)> {
    for (repo, idx) in idxs {
        let mut cands = idx.packages.iter().filter(|e| e.name == name);
        let best = match ver {
            Some(v) => cands.find(|e| e.version == v),
            None => cands.max_by(|a, b| vercmp(&a.version, &b.version)),
        };
        if let Some(e) = best { return Ok((repo.as_str(), e)); }
        if ver.is_some() && idx.packages.iter().any(|e| e.name == name) {
            bail!("'{name}' existe en '{repo}' pero no en la versión {}", ver.unwrap());
        }
    }
    bail!("no se encontró el paquete '{name}' en los repositorios sincronizados")
}

/// Emite primero las dependencias que faltan (en orden de instalación) y después el paquete.
#[allow(clippy::too_many_arguments)]
fn plan_with_deps(c: &Ctx, idxs: &[(String, Index)], installed: deps::InstalledFn, chosen: &mut deps::Chosen, seen: &mut std::collections::BTreeSet<String>,
    repo: &str, e: &Entry, inst: Option<&str>, by: &str) -> Result<()> {
    for p in deps::expand(idxs, installed, chosen, e, by)? {
        if seen.insert(p.entry.name.clone()) {
            c.rep.plan_dep(&p.repo, &p.entry, p.installed.as_deref(), &p.required_by);
        }
    }
    c.rep.plan(repo, e, inst);
    Ok(())
}

/// `sps -S`/`-Su`: emite un evento `plan` por cada paquete a instalar (las dependencias, antes del paquete que las pide).
pub fn plan(c: &Ctx, repos: &[String], ring: &sign::Keyring, targets: &[String], upgrade: bool, now: u64) -> Result<()> {
    if repos.is_empty() { bail!("falta --repo"); }
    let idxs = repos.iter().map(|r| Ok((r.clone(), load_index(c, r, ring, now)?))).collect::<Result<Vec<_>>>()?;
    let db = Db::open(&c.db_path())?;
    let installed = |id: &str| db.get(id).map(|r| (r.package_kind.clone(), r.version.clone()));
    let mut chosen = deps::Chosen::new();
    let mut seen = std::collections::BTreeSet::new();
    for t in targets {
        let (n, v) = split_target(t)?;
        let (repo, e) = resolve(&idxs, n, v)?;
        if !seen.insert(e.name.clone()) {
            // Ya entró como dependencia de otro: sirve solo si es la misma versión.
            if let Some((cv, who)) = chosen.get(&e.name) {
                if cv != &e.version { bail!("conflicto: se pide {} {} pero {who} ya lleva la {cv}", e.name, e.version); }
            }
            continue;
        }
        if let Some(r) = db.get(n) {
            if r.package_kind != e.package_kind {
                bail!("'{n}' está instalado como {} y el repositorio lo ofrece como {}: elimínelo antes", r.package_kind, e.package_kind);
            }
        }
        let inst = db.get(n).map(|r| r.version.as_str());
        match inst {
            Some(iv) if iv == e.version => c.rep.warn(format!("{n} {iv} ya está instalado: se reinstalará")),
            _ => {}
        }
        plan_with_deps(c, &idxs, &installed, &mut chosen, &mut seen, repo, e, inst, "(pedido)")?;
    }
    if upgrade {
        for r in db.list() {
            if seen.contains(&r.id) { continue; }
            // Si el primer repo que lo tiene ya no lo ofrece, no se toca.
            let Ok((repo, e)) = resolve(&idxs, &r.id, None) else { continue };
            if vercmp(&e.version, &r.version) == Ordering::Greater {
                seen.insert(r.id.clone());
                plan_with_deps(c, &idxs, &installed, &mut chosen, &mut seen, repo, e, Some(&r.version), "(actualización)")?;
            }
        }
    }
    Ok(())
}

/// Un resultado de `-Ss`/`-Si`/`-Sq`: el repositorio, la entrada del índice y la versión instalada, si la hay.
pub struct Hit { pub repo: String, pub entry: Entry, pub installed: Option<String> }

/// `sps -Ss/-Si/-Sq`: consulta los índices ya sincronizados (y vueltos a verificar). Una entrada por (repo, nombre), con la
/// versión más alta, ordenada por nombre. `info == false`: `patterns` son trozos del nombre (todos deben aparecer, sin
/// distinguir mayúsculas; vacío = todo el catálogo). `info == true`: `patterns` son nombres exactos y todos deben existir.
pub fn catalog_query(c: &Ctx, repos: &[String], ring: &sign::Keyring, patterns: &[String], info: bool, now: u64) -> Result<Vec<Hit>> {
    if repos.is_empty() { bail!("falta --repo"); }
    if info && patterns.is_empty() { bail!("-Si necesita al menos un nombre de paquete"); }
    let idxs = repos.iter().map(|r| Ok((r.clone(), load_index(c, r, ring, now)?))).collect::<Result<Vec<_>>>()?;
    let db = Db::open(&c.db_path())?;
    let mk = |repo: &str, e: &Entry| Hit { repo: repo.to_string(), entry: e.clone(), installed: db.get(&e.name).map(|r| r.version.clone()) };
    let mut out = vec![];
    if info {
        for n in patterns {
            crate::manifest::valid_id(n)?;
            let (repo, e) = resolve(&idxs, n, None)?;
            out.push(mk(repo, e));
        }
        return Ok(out);
    }
    let pats: Vec<String> = patterns.iter().map(|p| p.to_lowercase()).collect();
    for (repo, idx) in &idxs {
        let mut best: std::collections::BTreeMap<&str, &Entry> = Default::default();
        for e in &idx.packages {
            let lower = e.name.to_lowercase();
            if !pats.iter().all(|p| lower.contains(p.as_str())) { continue; }
            match best.get(e.name.as_str()) {
                Some(b) if vercmp(&b.version, &e.version) != Ordering::Less => {}
                _ => { best.insert(e.name.as_str(), e); }
            }
        }
        out.extend(best.values().map(|e| mk(repo, e)));
    }
    Ok(out)
}

/// Igual que `catalog_query`, pero emitiendo los resultados (eventos `cat` en --json).
pub fn catalog(c: &Ctx, repos: &[String], ring: &sign::Keyring, patterns: &[String], info: bool, now: u64) -> Result<()> {
    for h in catalog_query(c, repos, ring, patterns, info, now)? { c.rep.catalog(&h.repo, &h.entry, h.installed.as_deref()); }
    Ok(())
}

/// Instala `targets` ("nombre=versión", versión obligatoria) desde `dir`, donde la CLI dejó `<archivo>.sps` y `<archivo>.sps.sig`.
pub fn install_repo(c: &Ctx, repo: &str, dir: &Path, targets: &[String], repo_ring: &sign::Keyring, dev_ring: &sign::Keyring, now: u64) -> Result<()> {
    if dev_ring.is_empty() {
        bail!("no hay claves de desarrolladores de confianza en {}", c.default_keys().display());
    }
    let idx = load_index(c, repo, repo_ring, now)?;
    fs::create_dir_all(c.apps_dir())?;
    for t in targets {
        let (n, v) = split_target(t)?;
        let Some(v) = v else { bail!("install-repo necesita 'nombre=versión' (recibido '{t}')") };
        let Some(e) = idx.packages.iter().find(|e| e.name == n && e.version == v) else {
            bail!("{n} {v} no está en el índice de '{repo}'")
        };
        // Copias privadas: todo se verifica y se extrae de los MISMOS bytes (sin ventana TOCTOU).
        let copy = |from: &Path| -> Result<tempfile::NamedTempFile> {
            let mut t = tempfile::Builder::new().prefix(".sps-dl-").tempfile_in(c.apps_dir())?;
            std::io::copy(&mut fs::File::open(from).map_err(|_| crate::error::Error(format!("falta {}", from.display())))?, &mut t)?;
            t.flush()?;
            Ok(t)
        };
        let src = dir.join(&e.file); // `e.file` ya pasó safe_name en parse_verified
        let mut sigsrc = src.clone().into_os_string();
        sigsrc.push(".sig");
        let (tf, ts) = (copy(&src)?, copy(Path::new(&sigsrc))?);
        index::verify_package(&idx, e, tf.path(), ts.path(), dev_ring, now)?;
        c.rep.step(format!("{}: tamaño, SHA-256 y firma del desarrollador {} verificados", e.file, e.developer.to_ascii_uppercase()));
        let (m, msha) = pkg::read_manifest_hashed(tf.path())?;
        if m.id != e.name || m.version != e.version {
            bail!("{}: el manifiesto ({} {}) no coincide con el índice ({} {})", e.file, m.id, m.version, e.name, e.version);
        }
        // El tipo manda en el manifiesto firmado: si la mirror movió el archivo a otra carpeta o el índice dice otra cosa, se rechaza.
        if m.package_kind != e.package_kind {
            bail!("{}: el manifiesto dice {} y el índice dice {}", e.file, m.package_kind, e.package_kind);
        }
        if m.arch != "any" && m.arch != idx.arch {
            bail!("{}: el paquete es para {} y el repositorio es {}", e.file, m.arch, idx.arch);
        }
        if msha != e.manifest_sha256.to_ascii_lowercase() {
            bail!("{}: el hash del manifiesto no coincide con el índice", e.file);
        }
        // Las dependencias las firma el desarrollador (manifiesto); el índice solo las copia: deben ser idénticas.
        if m.dependencies != e.dependencies {
            bail!("{}: las dependencias del manifiesto {:?} no coinciden con las del índice {:?}", e.file, m.dependencies, e.dependencies);
        }
        let mut db = Db::open(&c.db_path())?;
        deps::check_installed(&db, &m.dependencies)?;
        match db.get(&m.id) {
            Some(old) if old.package_kind != m.package_kind => {
                bail!("{} cambió de tipo ({} -> {}): elimínelo antes de instalar la nueva versión", m.id, old.package_kind, m.package_kind)
            }
            Some(old) => c.rep.section(format!("Actualizando {} {} -> {}", m.id, old.version, m.version)),
            None => c.rep.section(format!("Instalando {} {} ({})", m.id, m.version, m.package_kind)),
        }
        let dest = c.kind_dir(&m.package_kind);
        pkg::extract(tf.path(), &dest)?;
        c.finish_install(&m)?;
        let sum = pkg::hash_file(tf.path())?;
        let now_u = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        db.put(Record { id: m.id.clone(), package_kind: m.package_kind.clone(), version: m.version.clone(), arch: m.arch.clone(), archive_sha256: sum,
            signer: e.developer.to_ascii_uppercase(), installed_unix: now_u })?;
        c.rep.step(format!("{} {} instalado en {}", m.id, m.version, dest.join(&m.id).display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lt(a: &str, b: &str) { assert_eq!(vercmp(a, b), Ordering::Less, "{a} < {b}"); assert_eq!(vercmp(b, a), Ordering::Greater); }
    #[test]
    fn versiones() {
        lt("0.2.0", "0.10.0");
        lt("0.2.0-etapa2", "0.2.0");
        lt("0.2.0", "0.2.0.1");
        lt("1.9", "1.10");
        lt("0.3.0-rc1", "0.3.0-rc2");
        lt("0.3.0-etapa3", "0.3.1-etapa2");
        assert_eq!(vercmp("1.0", "1.00"), Ordering::Equal);
    }
}
