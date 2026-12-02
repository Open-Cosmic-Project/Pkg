//! Manifiesto de un .sps y validación de todo lo que viene de un paquete no confiable.
use crate::{bail, error::Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MANIFEST_PATH: &str = ".SPS/manifest.json";
pub const INPUT_NAME: &str = "manifest.in.json";
pub const FORMAT_VERSION: u32 = 1;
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
    pub version: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, serde_json::Value>,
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

/// Ruta relativa, normalizada y sin escapes, dentro del paquete.
pub fn valid_path(p: &str) -> Result<()> {
    if p.is_empty() || p == "." {
        bail!("ruta vacía");
    }
    if p.contains('\0') || p.contains('\\') {
        bail!("ruta con caracteres no permitidos: {p:?}");
    }
    if p.starts_with('/') {
        bail!("ruta absoluta no permitida: {p:?}");
    }
    for c in p.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            bail!("ruta con componente no permitido: {p:?}");
        }
    }
    if p == ".SPS" || p.starts_with(".SPS/") {
        bail!("ruta reservada: {p:?}");
    }
    Ok(())
}

impl Manifest {
    pub fn validate(&self, max_total: u64) -> Result<()> {
        if self.format != FORMAT_VERSION {
            bail!("formato de manifiesto {} no soportado", self.format);
        }
        valid_id(&self.id)?;
        valid_version(&self.version)?;
        valid_arch(&self.arch)?;
        let mut kinds: BTreeMap<&str, &str> = BTreeMap::new();
        let mut total: u64 = 0;
        for f in &self.files {
            valid_path(&f.path)?;
            if kinds.insert(&f.path, &f.kind).is_some() {
                bail!("ruta duplicada en el manifiesto: {:?}", f.path);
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
