//! Salida del motor: texto para humanos o líneas JSON para la CLI en Go (`--json`).
use serde_json::json;
use std::io::Write;

pub struct Reporter {
    pub json: bool,
}

impl Reporter {
    fn emit(&self, t: &str, msg: &str) {
        let out = std::io::stdout();
        let mut o = out.lock();
        if self.json {
            let _ = writeln!(o, "{}", json!({"t": t, "msg": msg}));
        } else {
            let pre = match t {
                "section" => ":: ",
                "step" => "==> ",
                "warn" => "advertencia: ",
                "error" => "error: ",
                _ => " ",
            };
            let _ = writeln!(o, "{pre}{msg}");
        }
    }
    pub fn section(&self, m: impl AsRef<str>) { self.emit("section", m.as_ref()) }
    pub fn step(&self, m: impl AsRef<str>) { self.emit("step", m.as_ref()) }
    pub fn info(&self, m: impl AsRef<str>) { self.emit("info", m.as_ref()) }
    pub fn warn(&self, m: impl AsRef<str>) { self.emit("warn", m.as_ref()) }
    pub fn error(&self, m: impl AsRef<str>) { self.emit("error", m.as_ref()) }
    /// Paquete que se instalaría desde un repositorio (`sps -S`). `installed` = versión instalada, si la hay.
    pub fn plan(&self, repo: &str, e: &crate::index::Entry, installed: Option<&str>) {
        let out = std::io::stdout();
        let mut o = out.lock();
        if self.json {
            let _ = writeln!(o, "{}", json!({"t":"plan","repo":repo,"id":e.name,"package_kind":e.package_kind,"version":e.version,"file":e.file,
                "size":e.size,"developer":e.developer,"installed":installed}));
        } else {
            let _ = writeln!(o, "{repo}/{} {}", e.name, e.version);
        }
    }
    /// Como `plan`, para un paquete que entra porque otro lo necesita (`required_by`).
    pub fn plan_dep(&self, repo: &str, e: &crate::index::Entry, installed: Option<&str>, required_by: &str) {
        let out = std::io::stdout();
        let mut o = out.lock();
        if self.json {
            let _ = writeln!(o, "{}", json!({"t":"plan","repo":repo,"id":e.name,"package_kind":e.package_kind,"version":e.version,"file":e.file,
                "size":e.size,"developer":e.developer,"installed":installed,"required_by":required_by}));
        } else {
            let _ = writeln!(o, "{repo}/{} {} (dependencia de {required_by})", e.name, e.version);
        }
    }
    /// Entrada del catálogo de un repositorio (`sps -Ss/-Si/-Sq`).
    pub fn catalog(&self, repo: &str, e: &crate::index::Entry, installed: Option<&str>) {
        let out = std::io::stdout();
        let mut o = out.lock();
        if self.json {
            let _ = writeln!(o, "{}", json!({"t":"cat","repo":repo,"id":e.name,"package_kind":e.package_kind,"version":e.version,"size":e.size,
                "developer":e.developer,"dependencies":e.dependencies,"installed":installed}));
        } else {
            let _ = writeln!(o, "{repo}/{} {} [{}]", e.name, e.version, e.package_kind);
        }
    }
    /// Registro estructurado de un paquete instalado (para -Q).
    pub fn package(&self, rec: &crate::db::Record, extra_files: Option<&[String]>) {
        let out = std::io::stdout();
        let mut o = out.lock();
        if self.json {
            let _ = writeln!(o, "{}", json!({"t":"pkg","id":rec.id,"package_kind":rec.package_kind,"version":rec.version,"arch":rec.arch,
                "installed_unix":rec.installed_unix,"archive_sha256":rec.archive_sha256,"signer":rec.signer,
                "files":extra_files}));
        } else if let Some(fs) = extra_files {
            for f in fs { let _ = writeln!(o, "{} {}", rec.id, f); }
        } else {
            let _ = writeln!(o, "{} {}", rec.id, rec.version);
        }
    }
}
