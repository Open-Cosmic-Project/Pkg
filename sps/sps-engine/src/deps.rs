//! Dependencias entre paquetes.
//!
//! Sintaxis (en `dependencies` del manifiesto): `nombre`, `nombre>=versión` o `nombre<versión`. Sin `=` a propósito:
//! no se fijan versiones; `<` sirve para marcar una ruptura de ABI conocida. Solo se puede depender de paquetes de tipo
//! `library` (una app o una tool no se instalan "como dependencia" de otra).
//!
//! Confianza: las dependencias que manda el índice (firmado por el REPOSITORIO) solo orientan la planificación; al
//! instalar se exige que sean idénticas a las del manifiesto firmado por el DESARROLLADOR (ver `repoops::install_repo`).
//!
//! Resolución (`expand`): recorrido en profundidad, las dependencias salen ANTES del paquete que las pide, sin
//! retroceso: si dos paquetes piden versiones incompatibles de una misma biblioteca, falla diciendo quién pide qué.
use crate::{bail, db::Db, error::Result, index::{Entry, Index}, manifest, repoops::vercmp};
use std::collections::BTreeMap;

/// Máximo de dependencias directas por paquete y profundidad máxima del árbol (frenan manifiestos hostiles).
pub const MAX_DEPS: usize = 64;
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Any,
    Ge,
    Lt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dep {
    pub name: String,
    pub op: Op,
    pub ver: Option<String>,
}

impl Dep {
    pub fn satisfied_by(&self, version: &str) -> bool {
        use std::cmp::Ordering::*;
        match (&self.op, &self.ver) {
            (Op::Ge, Some(v)) => vercmp(version, v) != Less,
            (Op::Lt, Some(v)) => vercmp(version, v) == Less,
            _ => true,
        }
    }
    /// Texto como se escribió (`libuv>=1.48`), para mensajes.
    pub fn text(&self) -> String {
        match (&self.op, &self.ver) {
            (Op::Ge, Some(v)) => format!("{}>={v}", self.name),
            (Op::Lt, Some(v)) => format!("{}<{v}", self.name),
            _ => self.name.clone(),
        }
    }
}

pub fn parse_dep(s: &str) -> Result<Dep> {
    let Some(i) = s.find(['>', '<', '=']) else {
        manifest::valid_id(s)?;
        return Ok(Dep { name: s.to_string(), op: Op::Any, ver: None });
    };
    let (name, rest) = s.split_at(i);
    manifest::valid_id(name)?;
    let (op, v) = if let Some(v) = rest.strip_prefix(">=") {
        (Op::Ge, v)
    } else if let Some(v) = rest.strip_prefix('<').filter(|v| !v.starts_with('=')) {
        (Op::Lt, v)
    } else {
        bail!("dependencia {s:?}: operador no admitido (solo >= y <)");
    };
    manifest::valid_version(v)?;
    Ok(Dep { name: name.to_string(), op, ver: Some(v.to_string()) })
}

/// Valida y convierte la lista completa: sin repetidos y con tope de tamaño.
pub fn parse_all(list: &[String]) -> Result<Vec<Dep>> {
    if list.len() > MAX_DEPS {
        bail!("demasiadas dependencias ({}, máximo {MAX_DEPS})", list.len());
    }
    let mut out: Vec<Dep> = Vec::with_capacity(list.len());
    for s in list {
        let d = parse_dep(s)?;
        if out.iter().any(|o| o.name == d.name) {
            bail!("dependencia repetida: {:?}", d.name);
        }
        out.push(d);
    }
    Ok(out)
}

/// Las dependencias ya están instaladas (como bibliotecas) y cumplen la versión pedida.
pub fn check_installed(db: &Db, deps: &[String]) -> Result<()> {
    for d in parse_all(deps)? {
        match db.get(&d.name) {
            None => bail!("falta la dependencia {}: instálela antes (con 'sps -S' se instala sola)", d.text()),
            Some(r) if r.package_kind != "library" => bail!("{} está instalado como {}, no como biblioteca", d.name, r.package_kind),
            Some(r) if !d.satisfied_by(&r.version) => bail!("la dependencia {} no se cumple: está instalada la versión {}", d.text(), r.version),
            Some(_) => {}
        }
    }
    Ok(())
}

/// Paquetes instalados (salvo los de `except`, que se van a quitar a la vez) cuyo manifiesto guardado depende de `id`.
/// Un manifiesto ilegible no bloquea nada: se avisa y se sigue, porque quitar una biblioteca no es un riesgo de seguridad.
pub fn dependents(c: &crate::ops::Ctx, db: &Db, id: &str, except: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for r in db.list() {
        if r.id == id || except.contains(&r.id) {
            continue;
        }
        let path = c.manifests_dir().join(format!("{}.json", r.id));
        let m: Option<manifest::Manifest> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
        match m {
            Some(m) if parse_all(&m.dependencies).map(|d| d.iter().any(|x| x.name == id)).unwrap_or(false) => out.push(r.id.clone()),
            Some(_) => {}
            None => c.rep.warn(format!("no pude leer el manifiesto de {}: no sé si necesita {id}", r.id)),
        }
    }
    out
}

/// Un paquete que `plan` debe añadir porque otro lo necesita.
#[derive(Debug, Clone)]
pub struct Planned {
    pub repo: String,
    pub entry: Entry,
    pub installed: Option<String>,
    pub required_by: String,
}

/// nombre -> (versión elegida, quién la pidió).
pub type Chosen = BTreeMap<String, (String, String)>;

/// (tipo, versión) del paquete instalado con ese id, si lo hay.
pub type InstalledFn<'a> = &'a dyn Fn(&str) -> Option<(String, String)>;

/// Dependencias NUEVAS que hay que instalar antes de `e`, en orden de instalación (las hojas primero).
/// Registra en `chosen` a `e` (pedido por `by`) y a cada dependencia que añade.
pub fn expand(idxs: &[(String, Index)], installed: InstalledFn, chosen: &mut Chosen, e: &Entry, by: &str) -> Result<Vec<Planned>> {
    match chosen.get(&e.name) {
        Some((v, who)) if v != &e.version => bail!("conflicto: {by} pide {} {} pero {who} ya lleva la {v}", e.name, e.version),
        Some(_) => {}
        None => {
            chosen.insert(e.name.clone(), (e.version.clone(), by.to_string()));
        }
    }
    let mut out = Vec::new();
    let mut stack = vec![e.name.clone()];
    visit(idxs, installed, chosen, e, &mut stack, &mut out)?;
    Ok(out)
}

fn visit(idxs: &[(String, Index)], installed: InstalledFn, chosen: &mut Chosen, e: &Entry, stack: &mut Vec<String>, out: &mut Vec<Planned>) -> Result<()> {
    if stack.len() > MAX_DEPTH {
        bail!("árbol de dependencias demasiado profundo (más de {MAX_DEPTH} niveles): {}", stack.join(" -> "));
    }
    for d in parse_all(&e.dependencies).map_err(|er| crate::error::Error(format!("{} {}: {er}", e.name, e.version)))? {
        if stack.contains(&d.name) {
            bail!("ciclo de dependencias: {} -> {}", stack.join(" -> "), d.name);
        }
        if let Some((v, who)) = chosen.get(&d.name) {
            if d.satisfied_by(v) {
                continue;
            }
            bail!("conflicto: {} necesita {} pero {who} ya lleva {} {v}", e.name, d.text(), d.name);
        }
        let inst = installed(&d.name);
        if let Some((kind, iv)) = &inst {
            if kind != "library" {
                bail!("{} necesita {} pero ese nombre está instalado como {kind}, no como biblioteca", e.name, d.name);
            }
            if d.satisfied_by(iv) {
                continue;
            }
        }
        let (repo, dep_e) = pick(idxs, &d, &e.name)?;
        chosen.insert(dep_e.name.clone(), (dep_e.version.clone(), e.name.clone()));
        stack.push(dep_e.name.clone());
        visit(idxs, installed, chosen, &dep_e, stack, out)?;
        stack.pop();
        out.push(Planned { repo, entry: dep_e, installed: inst.map(|(_, v)| v), required_by: e.name.clone() });
    }
    Ok(())
}

/// Primer repositorio (en el orden de sps.conf) que contiene el nombre; dentro de él, la versión más alta que cumpla.
fn pick(idxs: &[(String, Index)], d: &Dep, by: &str) -> Result<(String, Entry)> {
    for (repo, idx) in idxs {
        let all: Vec<&Entry> = idx.packages.iter().filter(|x| x.name == d.name).collect();
        if all.is_empty() {
            continue;
        }
        let best = all.iter().filter(|x| d.satisfied_by(&x.version)).max_by(|a, b| vercmp(&a.version, &b.version));
        let Some(best) = best else {
            let mut have: Vec<&str> = all.iter().map(|x| x.version.as_str()).collect();
            have.sort_by(|a, b| vercmp(a, b));
            bail!("{by} necesita {} pero '{repo}' solo ofrece {}", d.text(), have.join(", "));
        };
        if best.package_kind != "library" {
            bail!("{by} necesita {} pero en '{repo}' ese paquete es de tipo {}, no una biblioteca", d.name, best.package_kind);
        }
        return Ok((repo.clone(), (*best).clone()));
    }
    bail!("{by} necesita {} y no está en los repositorios sincronizados", d.text())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dep(s: &str) -> Dep {
        parse_dep(s).unwrap()
    }

    #[test]
    fn sintaxis_aceptada() {
        assert_eq!(dep("libuv"), Dep { name: "libuv".into(), op: Op::Any, ver: None });
        assert_eq!(dep("libuv>=1.48").op, Op::Ge);
        assert_eq!(dep("libuv<2").op, Op::Lt);
        assert_eq!(dep("lib+x.y_z>=1.0-rc1").name, "lib+x.y_z");
    }

    #[test]
    fn sintaxis_rechazada() {
        for s in ["", "Libuv", "libuv=1.0", "libuv>1.0", "libuv<=2", "libuv>=", "libuv<", "libuv >= 1", ">=1", "libuv>=x1", "tools", "libuv>=1>=2", "a/b"] {
            assert!(parse_dep(s).is_err(), "debía rechazar {s:?}");
        }
        assert!(parse_all(&["a".into(), "a>=1".into()]).is_err(), "repetida");
        assert!(parse_all(&(0..=MAX_DEPS).map(|i| format!("l{i}")).collect::<Vec<_>>()).is_err(), "demasiadas");
    }

    #[test]
    fn versiones() {
        assert!(dep("x>=1.9").satisfied_by("1.10"));
        assert!(dep("x>=1.9").satisfied_by("1.9"));
        assert!(!dep("x>=1.9").satisfied_by("1.8.9"));
        assert!(dep("x<2").satisfied_by("1.99"));
        assert!(!dep("x<2").satisfied_by("2"));
        assert!(!dep("x<2").satisfied_by("2.0.1"));
        assert!(dep("x").satisfied_by("0.0.1"));
    }
}
