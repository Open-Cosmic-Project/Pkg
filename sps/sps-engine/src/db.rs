//! Base local de paquetes instalados (JSON atómico con bloqueo). Temporal: la spec prevé SQLite (WAL).
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io::Write, os::fd::AsRawFd, path::{Path, PathBuf}};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    /// `app` | `tool` | `library`: decide dónde se instaló (`/usr/apps/<id>`, `/usr/apps/tools/<id>` o `/usr/apps/libs/<id>`).
    #[serde(default = "crate::manifest::default_kind")]
    pub package_kind: String,
    pub version: String,
    pub arch: String,
    pub archive_sha256: String,
    /// Huella OpenPGP de quien firmó, o "sin-firma" si se instaló con --allow-unsigned.
    pub signer: String,
    pub installed_unix: u64,
}

pub struct Db {
    path: PathBuf,
    _lock: fs::File,
    recs: BTreeMap<String, Record>,
}

impl Db {
    /// Abre la base y toma un bloqueo exclusivo hasta que se suelte el `Db`.
    pub fn open(path: &Path) -> Result<Db> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut lp = path.as_os_str().to_owned();
        lp.push(".lock");
        let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lp)?;
        // SAFETY: fd válido mientras `lock` viva.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let recs = match fs::read(path) {
            Ok(b) => serde_json::from_slice(&b)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Db { path: path.to_path_buf(), _lock: lock, recs })
    }
    pub fn get(&self, id: &str) -> Option<&Record> { self.recs.get(id) }
    pub fn list(&self) -> impl Iterator<Item = &Record> { self.recs.values() }
    pub fn put(&mut self, r: Record) -> Result<()> { self.recs.insert(r.id.clone(), r); self.save() }
    pub fn delete(&mut self, id: &str) -> Result<()> { self.recs.remove(id); self.save() }

    fn save(&self) -> Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&serde_json::to_vec_pretty(&self.recs)?)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.path).map_err(|e| e.error)?;
        Ok(())
    }
}
