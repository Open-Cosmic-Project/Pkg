//! Operaciones de alto nivel del motor, siempre relativas a una raíz (`--root`) para poder probarlas sin tocar el sistema.
use crate::{bail, db::{Db, Record}, error::Result, manifest, pkg, report::Reporter, sign};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Ctx {
    pub root: PathBuf,
    pub rep: Reporter,
}

impl Ctx {
    pub fn apps_dir(&self) -> PathBuf { self.root.join("usr/apps") }
    /// Carpeta que contiene `<id>` según el tipo: apps en `usr/apps`, tools en `usr/apps/tools`, bibliotecas en `usr/apps/libs`.
    pub fn kind_dir(&self, kind: &str) -> PathBuf {
        match manifest::kind_install_subdir(kind) {
            Some(s) => self.apps_dir().join(s),
            None => self.apps_dir(),
        }
    }
    pub fn db_path(&self) -> PathBuf { self.root.join("var/lib/sps/local.json") }
    pub fn default_keys(&self) -> PathBuf { self.root.join("etc/sps.d/keys") }
    /// Copia del manifiesto ya verificado de cada paquete instalado (`<id>.json`). Vive FUERA de la carpeta de la app,
    /// que la app podría tocar, y es lo que `clauncher` lee para saber qué clase y qué permisos declaró.
    pub fn manifests_dir(&self) -> PathBuf { self.root.join("var/lib/sps/manifests") }
    /// `cshim` de la imagen base: el binario que se copia como acceso directo de cada tool.
    pub fn shim_src(&self) -> PathBuf { self.root.join("usr/libexec/sps/cshim") }
    /// Carpeta de los accesos directos (`/usr/apps/bin/<id>`); va al FINAL del PATH para no tapar nada del sistema.
    pub fn shim_dir(&self) -> PathBuf { self.apps_dir().join("bin") }

    /// Guarda el manifiesto de forma atómica (archivo temporal + rename), legible por todos y escribible solo por root.
    pub fn save_manifest(&self, m: &manifest::Manifest) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = self.manifests_dir();
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        let mut tmp = tempfile::Builder::new().prefix(".manifest-").tempfile_in(&dir)?;
        tmp.write_all(&serde_json::to_vec_pretty(m).map_err(|e| crate::error::Error(format!("no se pudo serializar el manifiesto: {e}")))?)?;
        tmp.as_file().sync_all()?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o644))?;
        tmp.persist(dir.join(format!("{}.json", m.id))).map_err(|e| crate::error::Error(format!("no se pudo guardar el manifiesto de {}: {e}", m.id)))?;
        Ok(())
    }
    /// Lo que toda instalación debe hacer DESPUÉS de extraer los archivos: guardar el manifiesto verificado y, si es
    /// una tool, crear su acceso directo. Lo usan `install_one` (-U) y `repoops::install_repo` (-S): un único sitio.
    pub fn finish_install(&self, m: &manifest::Manifest) -> Result<()> {
        self.save_manifest(m)?;
        if m.package_kind == "tool" {
            self.install_shim(&m.id)?;
        }
        Ok(())
    }
    /// Crea `usr/apps/bin/<id>` (copia de `cshim`, root, 0755) de forma atómica. Si la imagen no trae `cshim`
    /// solo avisa: la tool se instala igual y se sigue pudiendo lanzar con `clauncher run <id>`.
    fn install_shim(&self, id: &str) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let src = self.shim_src();
        if !src.is_file() {
            self.rep.warn(format!("no existe {}: {id} no tendrá acceso directo (use `clauncher run {id} --`)", src.display()));
            return Ok(());
        }
        let dir = self.shim_dir();
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        let mut tmp = tempfile::Builder::new().prefix(".shim-").tempfile_in(&dir)?;
        std::io::copy(&mut fs::File::open(&src)?, &mut tmp)?;
        tmp.as_file().sync_all()?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
        tmp.persist(dir.join(id)).map_err(|e| crate::error::Error(format!("no se pudo crear el acceso directo de {id}: {e}")))?;
        Ok(())
    }
    fn drop_shim(&self, id: &str) -> Result<()> {
        match fs::remove_file(self.shim_dir().join(id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
    fn drop_manifest(&self, id: &str) -> Result<()> {
        match fs::remove_file(self.manifests_dir().join(format!("{id}.json"))) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        a => a,
    }
}

pub fn build(c: &Ctx, src: &Path, out: &Path, level: i32, key: Option<(&Path, Option<String>)>) -> Result<()> {
    c.rep.section(format!("Construyendo paquete desde {}", src.display()));
    let (path, sum) = pkg::build(src, out, level)?;
    c.rep.step(format!("Paquete: {}", path.display()));
    c.rep.info(format!("SHA-256: {sum}"));
    match key {
        Some((k, pw)) => {
            let (sp, fp) = sign::sign_file(&path, k, pw.as_deref())?;
            c.rep.step(format!("Firma: {} (clave {fp})", sp.display()));
        }
        None => c.rep.warn("paquete sin firmar (use --key para firmarlo)"),
    }
    Ok(())
}

pub fn install(c: &Ctx, files: &[PathBuf], keys_dir: Option<&Path>, allow_unsigned: bool) -> Result<()> {
    let keys_path = keys_dir.map(Path::to_path_buf).unwrap_or_else(|| c.default_keys());
    let ring = sign::Keyring::load(&keys_path)?;
    if !allow_unsigned && ring.is_empty() {
        bail!("no hay claves de confianza en {} (añada la clave pública del repositorio, o use --allow-unsigned solo en desarrollo)", keys_path.display());
    }
    if allow_unsigned {
        c.rep.warn("modo --allow-unsigned: NO se verificarán las firmas");
    }
    for f in files {
        install_one(c, f, &ring, allow_unsigned)?;
    }
    Ok(())
}

fn install_one(c: &Ctx, file: &Path, ring: &sign::Keyring, allow_unsigned: bool) -> Result<()> {
    fs::create_dir_all(c.apps_dir())?;
    // Copia privada: la firma, el hash y la extracción se hacen sobre los MISMOS bytes (sin ventana TOCTOU).
    let mut tmp = tempfile::Builder::new().prefix(".sps-dl-").tempfile_in(c.apps_dir())?;
    {
        let mut src = fs::File::open(file)?;
        std::io::copy(&mut src, &mut tmp)?;
        tmp.flush()?;
    }
    let mut sig_path = file.as_os_str().to_owned();
    sig_path.push(".sig");
    let signer = if allow_unsigned {
        "sin-firma".to_string()
    } else {
        // La firma se comprueba sobre la copia privada, no sobre el archivo original.
        let fp = ring.verify_file(tmp.path(), Path::new(&sig_path))?;
        c.rep.step(format!("Firma válida (clave {fp})"));
        fp
    };
    let sum = pkg::hash_file(tmp.path())?;
    let m = pkg::read_manifest(tmp.path())?;
    if m.arch != "any" && m.arch != host_arch() {
        c.rep.warn(format!("el paquete es para {} y este sistema es {}", m.arch, host_arch()));
    }
    let mut db = Db::open(&c.db_path())?;
    crate::deps::check_installed(&db, &m.dependencies)?;
    match db.get(&m.id) {
        Some(old) if old.package_kind != m.package_kind => {
            bail!("{} cambió de tipo ({} -> {}): elimínelo antes de instalar la nueva versión", m.id, old.package_kind, m.package_kind)
        }
        Some(old) => c.rep.section(format!("Actualizando {} {} -> {}", m.id, old.version, m.version)),
        None => c.rep.section(format!("Instalando {} {} ({})", m.id, m.version, m.package_kind)),
    }
    let dest = c.kind_dir(&m.package_kind);
    pkg::extract(tmp.path(), &dest)?;
    c.finish_install(&m)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    db.put(Record { id: m.id.clone(), package_kind: m.package_kind.clone(), version: m.version.clone(), arch: m.arch.clone(), archive_sha256: sum, signer, installed_unix: now })?;
    c.rep.step(format!("{} {} instalado en {}", m.id, m.version, dest.join(&m.id).display()));
    Ok(())
}

/// Elimina el código de la app. Los datos del usuario (~/.var/capps/<app>) no se tocan.
pub fn remove(c: &Ctx, ids: &[String]) -> Result<()> {
    let mut db = Db::open(&c.db_path())?;
    for id in ids {
        manifest::valid_id(id)?;
        if db.get(id).is_none() {
            bail!("el paquete {id:?} no está instalado");
        }
    }
    for id in ids {
        let users = crate::deps::dependents(c, &db, id, ids);
        if !users.is_empty() {
            bail!("{id} lo necesitan: {}; elimínelos primero (o en el mismo comando)", users.join(", "));
        }
    }
    for id in ids {
        let kind = db.get(id).map(|r| r.package_kind.clone()).unwrap_or_else(manifest::default_kind);
        let p = c.kind_dir(&kind).join(id);
        match fs::remove_dir_all(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        c.drop_manifest(id)?;
        c.drop_shim(id)?;
        db.delete(id)?;
        c.rep.step(format!("{id} eliminado (datos de usuario conservados)"));
    }
    Ok(())
}

pub fn query(c: &Ctx, ids: &[String], list: bool) -> Result<()> {
    let db = Db::open(&c.db_path())?;
    if ids.is_empty() {
        for r in db.list() {
            c.rep.package(r, None);
        }
        return Ok(());
    }
    for id in ids {
        manifest::valid_id(id)?;
        let Some(r) = db.get(id) else { bail!("el paquete {id:?} no está instalado") };
        if list {
            let root = c.kind_dir(&r.package_kind).join(id);
            let mut files = Vec::new();
            collect(&root, &root, &mut files)?;
            c.rep.package(r, Some(&files));
        } else {
            c.rep.package(r, None);
        }
    }
    Ok(())
}

fn collect(base: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    let mut es: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    es.sort_by_key(|e| e.file_name());
    for e in es {
        let ft = e.file_type()?;
        if ft.is_dir() {
            collect(base, &e.path(), out)?;
        } else if let Ok(r) = e.path().strip_prefix(base) {
            out.push(r.to_string_lossy().into_owned());
        }
    }
    Ok(())
}
