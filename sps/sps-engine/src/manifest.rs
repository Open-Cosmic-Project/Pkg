//! Manifiesto de un .sps y validación de todo lo que viene de un paquete no confiable.
use crate::{bail, error::Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MANIFEST_PATH: &str = ".SPS/manifest.json";
pub const INPUT_NAME: &str = "manifest.in.json";
pub const FORMAT_VERSION: u32 = 1;

/// Tipos de paquete. `app` corre con sandbox de app (su `app_class`), `tool` es una utilidad de terminal
/// (su `tool_class`) y `library` es código que carga otro programa: no tiene permisos propios, hereda los del consumidor.
pub const KINDS: [&str; 3] = ["app", "tool", "library"];

/// Nombres que un paquete no puede usar: son carpetas del propio almacén (`/usr/apps/tools`, `/usr/apps/libs`) o
/// quedan reservadas para exponer ejecutables y bibliotecas compartidas más adelante.
pub const RESERVED_IDS: [&str; 5] = ["tools", "libs", "bin", "lib", "share"];

pub fn default_kind() -> String {
    "app".to_string()
}

pub fn valid_kind(k: &str) -> Result<()> {
    if !KINDS.contains(&k) {
        bail!("tipo de paquete no válido {k:?} (app, tool, library)");
    }
    Ok(())
}

/// Carpeta del tipo dentro de la mirror: `pkg/<canal>/<repo>/<arch>/<carpeta>/`. El tipo que manda es el del
/// manifiesto firmado; la carpeta es solo almacenamiento y el motor comprueba que coincidan.
pub fn kind_repo_dir(k: &str) -> &'static str {
    match k {
        "tool" => "tools",
        "library" => "libs",
        _ => "apps",
    }
}

/// Subcarpeta de `/usr/apps` donde se instala el tipo (`None` = directamente en `/usr/apps/<id>`, como las apps).
pub fn kind_install_subdir(k: &str) -> Option<&'static str> {
    match k {
        "tool" => Some("tools"),
        "library" => Some("libs"),
        _ => None,
    }
}
pub const MAX_MANIFEST_BYTES: u64 = 8 << 20;
/// Tamaño total máximo descomprimido de un paquete (4 GiB).
pub const DEFAULT_MAX_TOTAL: u64 = 4 << 30;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    #[serde(rename = "type")]
    pub kind: String, // "file" | "dir"
    pub mode: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub size: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub format: u32,
    pub id: String,
    /// `app` | `tool` | `library`. Si falta (paquetes anteriores) se toma `app`, la plantilla más restrictiva.
    #[serde(default = "default_kind")]
    pub package_kind: String,
    pub version: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, serde_json::Value>,
    /// Bibliotecas que el paquete necesita: `nombre`, `nombre>=versión` o `nombre<versión` (ver `deps.rs`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    pub files: Vec<FileEntry>,
}

pub fn valid_id(id: &str) -> Result<()> {
    let b = id.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._+-".contains(c))
        && !id.contains("..");
    if !ok {
        bail!("id de paquete no válido {id:?} (solo a-z 0-9 . _ + -, empieza por letra o número, máx. 64)");
    }
    if RESERVED_IDS.contains(&id) {
        bail!("el nombre {id:?} está reservado por el sistema");
    }
    Ok(())
}

pub fn valid_version(v: &str) -> Result<()> {
    let b = v.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_digit()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._+~-".contains(c));
    if !ok {
        bail!("versión no válida {v:?}");
    }
    Ok(())
}

pub fn valid_arch(a: &str) -> Result<()> {
    if !["arm64", "riscv64", "x86_64", "any"].contains(&a) {
        bail!("arquitectura no válida {a:?} (arm64, riscv64, x86_64, any)");
    }
    Ok(())
}

/// Límites de ruta (Linux: NAME_MAX 255 por componente, PATH_MAX 4096).
const MAX_PATH_BYTES: usize = 4096;
const MAX_COMPONENT_BYTES: usize = 255;

/// Caracteres de formato Unicode invisibles o que reordenan el texto (bidi, ancho cero, BOM):
/// permiten que "evil.sps" se vea como otro nombre en una terminal o un log.
fn is_spoof_char(c: char) -> bool {
    matches!(c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xFEFF)
}

/// Clave de equivalencia de una ruta: dos rutas con la misma clave serían "la misma" en un sistema de
/// archivos que ignore mayúsculas (FAT del ESP, medios externos). El manifiesto no puede contener ambas.
pub fn path_fold(p: &str) -> String {
    p.to_lowercase()
}

/// Ruta relativa, normalizada y sin escapes, dentro del paquete.
pub fn valid_path(p: &str) -> Result<()> {
    if p.is_empty() || p == "." {
        bail!("ruta vacía");
    }
    if p.len() > MAX_PATH_BYTES {
        bail!("ruta demasiado larga ({} bytes)", p.len());
    }
    if p.contains('\0') || p.contains('\\') {
        bail!("ruta con caracteres no permitidos: {p:?}");
    }
    // Sin caracteres de control (saltos de línea, ESC...) ni de reordenado/ancho cero: se imprimen en
    // terminales y logs y se pasan a otras herramientas.
    if p.chars().any(|c| c.is_control() || is_spoof_char(c)) {
        bail!("ruta con caracteres de control o invisibles: {p:?}");
    }
    if p.starts_with('/') {
        bail!("ruta absoluta no permitida: {p:?}");
    }
    for c in p.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            bail!("ruta con componente no permitido: {p:?}");
        }
        if c.len() > MAX_COMPONENT_BYTES {
            bail!("componente de ruta demasiado largo en {p:?}");
        }
    }
    // Reservado sin distinguir mayúsculas: ".SPS", ".sps", ".Sps/..." son el mismo espacio de nombres
    // en un sistema de archivos que ignore mayúsculas.
    if p.eq_ignore_ascii_case(".sps") || p.get(..5).is_some_and(|h| h.eq_ignore_ascii_case(".sps/")) {
        bail!("ruta reservada: {p:?}");
    }
    Ok(())
}

impl Manifest {
    /// Reglas por tipo sobre `meta`: cada clase pertenece a su tipo y una biblioteca no declara permisos.
    fn validate_meta_for_kind(&self) -> Result<()> {
        let has = |k: &str| self.meta.contains_key(k);
        if has("app_class") && self.package_kind != "app" {
            bail!("app_class solo es válido en paquetes de tipo app (este es {:?})", self.package_kind);
        }
        if has("tool_class") && self.package_kind != "tool" {
            bail!("tool_class solo es válido en paquetes de tipo tool (este es {:?})", self.package_kind);
        }
        if self.package_kind == "library" && (has("permissions") || has("declared_permissions")) {
            bail!("una biblioteca no declara permisos: hereda los del programa que la carga");
        }
        Ok(())
    }

    pub fn validate(&self, max_total: u64) -> Result<()> {
        if self.format != FORMAT_VERSION {
            bail!("formato de manifiesto {} no soportado", self.format);
        }
        valid_id(&self.id)?;
        valid_version(&self.version)?;
        valid_arch(&self.arch)?;
        valid_kind(&self.package_kind)?;
        self.validate_meta_for_kind()?;
        for d in crate::deps::parse_all(&self.dependencies)? {
            if d.name == self.id {
                bail!("el paquete {:?} no puede depender de sí mismo", self.id);
            }
        }
        let mut kinds: BTreeMap<&str, &str> = BTreeMap::new();
        let mut folded: BTreeMap<String, &str> = BTreeMap::new();
        let mut total: u64 = 0;
        for f in &self.files {
            valid_path(&f.path)?;
            if kinds.insert(&f.path, &f.kind).is_some() {
                bail!("ruta duplicada en el manifiesto: {:?}", f.path);
            }
            if let Some(other) = folded.insert(path_fold(&f.path), f.path.as_str()) {
                bail!("rutas equivalentes ignorando mayúsculas: {other:?} y {:?}", f.path);
            }
            match f.kind.as_str() {
                "dir" => {
                    if f.size != 0 || !f.sha256.is_empty() {
                        bail!("directorio con tamaño o hash: {:?}", f.path);
                    }
                }
                "file" => {
                    if f.sha256.len() != 64 || !f.sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
                        bail!("hash no válido en {:?}", f.path);
                    }
                    total = total.saturating_add(f.size);
                    if total > max_total {
                        bail!("el paquete supera el tamaño máximo permitido ({max_total} bytes)");
                    }
                }
                other => bail!("tipo {other:?} no permitido en {:?}", f.path),
            }
            if f.mode > 0o777 {
                bail!("modo no permitido en {:?} (solo permisos rwx)", f.path);
            }
        }
        // Todo padre de una entrada debe estar declarado como directorio.
        for f in &self.files {
            let mut p = f.path.as_str();
            while let Some((parent, _)) = p.rsplit_once('/') {
                if kinds.get(parent) != Some(&"dir") {
                    bail!("falta declarar el directorio {parent:?} (padre de {:?})", f.path);
                }
                p = parent;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn rutas_rechazadas() {
        for p in ["a/../b", "/abs", "a//b", "a/./b", "a\\b", "a\0b", "nl\nx", "esc\x1b[31m", "x\u{202e}gnp.exe", "z\u{200b}w", ".SPS/x", ".sps/x", ".Sps", ".sPs/m"] {
            assert!(valid_path(p).is_err(), "debía rechazar {p:?}");
        }
        assert!(valid_path(&"a".repeat(256)).is_err());
        assert!(valid_path(&format!("{}/b", "a".repeat(2100)).repeat(3)).is_err());
    }

    #[test]
    fn rutas_aceptadas() {
        for p in ["usr/bin/sps", "usr/lib/libx.so.1", "share/ñandú/ícono.png", ".config/x", "a-b_c+d~e"] {
            assert!(valid_path(p).is_ok(), "debía aceptar {p:?}");
        }
    }

    #[test]
    fn equivalentes_por_mayusculas() {
        let mk = |paths: &[&str]| Manifest {
            format: FORMAT_VERSION,
            id: "x".into(),
            package_kind: "app".into(),
            version: "1".into(),
            arch: "any".into(),
            files: paths.iter().map(|p| FileEntry { path: (*p).into(), kind: "dir".into(), size: 0, sha256: String::new(), mode: 0o755 }).collect(),
            meta: BTreeMap::new(),
            dependencies: vec![],
        };
        assert!(mk(&["Foo", "foo"]).validate(1 << 20).is_err());
        assert!(mk(&["foo", "bar"]).validate(1 << 20).is_ok());
    }
}

#[cfg(test)]
mod kind_tests {
    use super::*;

    fn mk(kind: &str, meta: &[(&str, &str)]) -> Manifest {
        Manifest {
            format: FORMAT_VERSION,
            id: "x".into(),
            package_kind: kind.into(),
            version: "1".into(),
            arch: "any".into(),
            meta: meta.iter().map(|(k, v)| ((*k).to_string(), serde_json::Value::String((*v).to_string()))).collect(),
            dependencies: vec![],
            files: vec![],
        }
    }

    #[test]
    fn tipos_validos_y_clases_en_su_sitio() {
        for k in KINDS {
            assert!(mk(k, &[]).validate(1 << 20).is_ok(), "{k}");
        }
        assert!(mk("daemon", &[]).validate(1 << 20).is_err());
        assert!(mk("app", &[("app_class", "camera")]).validate(1 << 20).is_ok());
        assert!(mk("tool", &[("tool_class", "system-info")]).validate(1 << 20).is_ok());
        assert!(mk("tool", &[("app_class", "camera")]).validate(1 << 20).is_err());
        assert!(mk("app", &[("tool_class", "system-info")]).validate(1 << 20).is_err());
        assert!(mk("library", &[("app_class", "camera")]).validate(1 << 20).is_err());
    }

    #[test]
    fn una_biblioteca_no_declara_permisos() {
        assert!(mk("library", &[("permissions", "x")]).validate(1 << 20).is_err());
        assert!(mk("library", &[("declared_permissions", "x")]).validate(1 << 20).is_err());
        assert!(mk("tool", &[("declared_permissions", "system.info.read")]).validate(1 << 20).is_ok());
    }

    #[test]
    fn nombres_reservados_y_carpetas() {
        for id in RESERVED_IDS {
            assert!(valid_id(id).is_err(), "{id}");
        }
        assert!(valid_id("fastfetch").is_ok());
        assert_eq!(kind_repo_dir("app"), "apps");
        assert_eq!(kind_repo_dir("tool"), "tools");
        assert_eq!(kind_repo_dir("library"), "libs");
        assert_eq!(kind_install_subdir("app"), None);
        assert_eq!(kind_install_subdir("tool"), Some("tools"));
        assert_eq!(kind_install_subdir("library"), Some("libs"));
    }

    #[test]
    fn sin_package_kind_se_toma_app() {
        let m: Manifest = serde_json::from_str(r#"{"format":1,"id":"x","version":"1","arch":"any","files":[]}"#).unwrap();
        assert_eq!(m.package_kind, "app");
    }
}
