//! Índice en SQLite (`index.db.zst`), el mismo contenido que `index.json` pero consultable.
//!   Servidor:  `make-db` convierte index.json -> index.db.zst (zstd). La firma (OpenPGP, desasociada) es sobre el
//!              ARCHIVO COMPRIMIDO, igual que se firma un .sps.
//!   Cliente:   `parse_verified_db` verifica la firma ANTES de descomprimir o abrir nada; luego descomprime con tope de
//!              tamaño, abre la base en solo lectura con las defensas de SQLite y devuelve el mismo `Index` que el JSON.
//! Las dos formas pasan por `index::validate`, así que las comprobaciones (formato, vigencia, nombres, dependencias)
//! no pueden divergir.
use crate::{bail, error::{Error, Result}, index::{Entry, Index}, sign::Keyring};
use rusqlite::{config::DbConfig, params, Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io::{Read, Write}, path::Path};

/// Versión del esquema de tablas (user_version). Subirla obliga a clientes viejos a caer al JSON.
pub const SCHEMA: i64 = 1;
/// "SPSD": rechaza de entrada cualquier base de SQLite que no sea la nuestra.
const APP_ID: i64 = 0x5350_5344;
/// Tope del archivo descomprimido (protege de bombas zstd); el índice real pesa decenas de KiB.
pub const MAX_DB_BYTES: u64 = 64 << 20;

const DDL: &str = "
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE packages(
  name TEXT NOT NULL, version TEXT NOT NULL, package_kind TEXT NOT NULL, file TEXT NOT NULL,
  size INTEGER NOT NULL, sha256 TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, tag TEXT NOT NULL,
  developer TEXT NOT NULL, ord INTEGER NOT NULL,
  PRIMARY KEY(name, version)) WITHOUT ROWID;
CREATE TABLE dependencies(
  name TEXT NOT NULL, version TEXT NOT NULL, pos INTEGER NOT NULL, dep TEXT NOT NULL,
  PRIMARY KEY(name, version, pos)) WITHOUT ROWID;
CREATE TABLE revoked_keys(fingerprint TEXT PRIMARY KEY) WITHOUT ROWID;
";

fn sql(e: rusqlite::Error) -> Error {
    Error(format!("índice SQLite: {e}"))
}

/// Servidor: escribe la base SQLite con el contenido de `idx`. `index_sha256` (del index.json) queda en `meta`
/// para poder comprobar a posteriori que ambos archivos son del mismo momento.
pub fn write(idx: &Index, index_sha256: &str, out: &Path) -> Result<()> {
    let _ = std::fs::remove_file(out);
    let mut c = Connection::open(out).map_err(sql)?;
    c.pragma_update(None, "page_size", 4096).map_err(sql)?;
    c.pragma_update(None, "journal_mode", "OFF").map_err(sql)?;
    c.pragma_update(None, "synchronous", "OFF").map_err(sql)?;
    c.pragma_update(None, "application_id", APP_ID).map_err(sql)?;
    c.pragma_update(None, "user_version", SCHEMA).map_err(sql)?;
    let tx = c.transaction().map_err(sql)?;
    tx.execute_batch(DDL).map_err(sql)?;
    {
        let mut m = tx.prepare("INSERT INTO meta(key,value) VALUES(?1,?2)").map_err(sql)?;
        for (k, v) in [
            ("schema", SCHEMA.to_string()), ("format", idx.format.to_string()), ("channel", idx.channel.clone()),
            ("repo", idx.repo.clone()), ("arch", idx.arch.clone()), ("generated_at", idx.generated_at.clone()),
            ("expires_at", idx.expires_at.clone()), ("index_sha256", index_sha256.to_string()),
        ] {
            m.execute(params![k, v]).map_err(sql)?;
        }
        let mut p = tx.prepare("INSERT INTO packages VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)").map_err(sql)?;
        let mut d = tx.prepare("INSERT INTO dependencies VALUES(?1,?2,?3,?4)").map_err(sql)?;
        for (i, e) in idx.packages.iter().enumerate() {
            p.execute(params![e.name, e.version, e.package_kind, e.file, e.size as i64, e.sha256, e.manifest_sha256, e.tag, e.developer, i as i64])
                .map_err(|er| Error(format!("índice SQLite: {} {}: {er} (¿versión repetida en el índice?)", e.name, e.version)))?;
            for (j, dep) in e.dependencies.iter().enumerate() {
                d.execute(params![e.name, e.version, j as i64, dep]).map_err(sql)?;
            }
        }
        let mut r = tx.prepare("INSERT OR IGNORE INTO revoked_keys VALUES(?1)").map_err(sql)?;
        for k in &idx.revoked_keys {
            r.execute(params![k]).map_err(sql)?;
        }
    }
    tx.commit().map_err(sql)?;
    c.close().map_err(|(_, e)| sql(e))
}

/// `make-db`: index.json (ya exportado, aún sin firmar) -> index.db.zst. Determinista: mismos datos, mismos bytes
/// mientras no cambie la versión de SQLite/zstd embebida.
pub fn make_db(index_json: &Path, out_zst: &Path, level: i32) -> Result<Index> {
    let bytes = std::fs::read(index_json)?;
    let idx: Index = serde_json::from_slice(&bytes)?;
    let tmp = tempfile::Builder::new().prefix("index-db-").tempfile()?;
    write(&idx, &hex::encode(Sha256::digest(&bytes)), tmp.path())?;
    let raw = std::fs::read(tmp.path())?;
    let z = zstd::bulk::compress(&raw, level)?;
    let mut f = tempfile::NamedTempFile::new_in(out_zst.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))?;
    f.write_all(&z)?;
    f.as_file().sync_all()?;
    f.persist(out_zst).map_err(|e| e.error)?;
    Ok(idx)
}

/// Descomprime con tope de tamaño.
fn inflate(z: &[u8]) -> Result<Vec<u8>> {
    let mut dec = zstd::stream::read::Decoder::new(z).map_err(|e| Error(format!("índice SQLite: zstd inválido: {e}")))?;
    let mut out = Vec::new();
    (&mut dec).take(MAX_DB_BYTES + 1).read_to_end(&mut out).map_err(|e| Error(format!("índice SQLite: zstd inválido: {e}")))?;
    if out.len() as u64 > MAX_DB_BYTES {
        bail!("índice SQLite: descomprimido pasa de {} MiB", MAX_DB_BYTES >> 20);
    }
    Ok(out)
}

/// Abre la base ya verificada EN MEMORIA (sin tocar el disco: el cliente corre en un perfil de sandbox sin /tmp
/// escribible) en solo lectura y con las defensas de SQLite, y la vuelve un `Index`
/// (sin validar fechas ni nombres: eso lo hace `index::validate`).
pub fn load_bytes(raw: &[u8]) -> Result<Index> {
    let mut c = Connection::open_in_memory().map_err(sql)?;
    c.deserialize_read_exact(rusqlite::MAIN_DB, std::io::Cursor::new(raw), raw.len(), true).map_err(sql)?;
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true).map_err(sql)?;
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false).map_err(sql)?;
    c.pragma_update(None, "cell_size_check", true).map_err(sql)?;
    c.pragma_update(None, "query_only", true).map_err(sql)?;
    let app: i64 = c.pragma_query_value(None, "application_id", |r| r.get(0)).map_err(sql)?;
    let ver: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(sql)?;
    if app != APP_ID {
        bail!("índice SQLite: no es una base de SPS (application_id {app:#x})");
    }
    if ver != SCHEMA {
        bail!("índice SQLite: esquema {ver} no soportado (se espera {SCHEMA}); este cliente es viejo para esta mirror");
    }
    let qc: String = c.pragma_query_value(None, "quick_check", |r| r.get(0)).map_err(sql)?;
    if qc != "ok" {
        bail!("índice SQLite: la base está dañada ({qc})");
    }
    let mut meta = BTreeMap::new();
    {
        let mut s = c.prepare("SELECT key, value FROM meta").map_err(sql)?;
        for row in s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(sql)? {
            let (k, v) = row.map_err(sql)?;
            meta.insert(k, v);
        }
    }
    let m = |k: &str| meta.get(k).cloned().ok_or_else(|| Error(format!("índice SQLite: falta meta.{k}")));
    let format: u32 = m("format")?.parse().map_err(|_| Error("índice SQLite: meta.format no es un número".into()))?;
    let mut deps: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    {
        let mut s = c.prepare("SELECT name, version, dep FROM dependencies ORDER BY name, version, pos").map_err(sql)?;
        for row in s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))).map_err(sql)? {
            let (n, v, d) = row.map_err(sql)?;
            deps.entry((n, v)).or_default().push(d);
        }
    }
    let mut packages = Vec::new();
    {
        let mut s = c.prepare("SELECT name, version, package_kind, file, size, sha256, manifest_sha256, tag, developer FROM packages ORDER BY ord").map_err(sql)?;
        for row in s.query_map([], |r| {
            Ok(Entry {
                name: r.get(0)?, version: r.get(1)?, package_kind: r.get(2)?, file: r.get(3)?,
                size: u64::try_from(r.get::<_, i64>(4)?).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(4, r.get::<_, i64>(4).unwrap_or(-1)))?,
                sha256: r.get(5)?, manifest_sha256: r.get(6)?, tag: r.get(7)?, developer: r.get(8)?, dependencies: vec![],
            })
        }).map_err(sql)? {
            let mut e = row.map_err(sql)?;
            e.dependencies = deps.remove(&(e.name.clone(), e.version.clone())).unwrap_or_default();
            packages.push(e);
        }
    }
    if let Some(((n, v), _)) = deps.into_iter().next() {
        bail!("índice SQLite: dependencias de {n} {v}, que no está en la tabla packages");
    }
    let mut revoked_keys = Vec::new();
    {
        let mut s = c.prepare("SELECT fingerprint FROM revoked_keys ORDER BY fingerprint").map_err(sql)?;
        for row in s.query_map([], |r| r.get::<_, String>(0)).map_err(sql)? {
            revoked_keys.push(row.map_err(sql)?);
        }
    }
    Ok(Index { format, channel: m("channel")?, repo: m("repo")?, arch: m("arch")?, generated_at: m("generated_at")?,
        expires_at: m("expires_at")?, revoked_keys, packages })
}

/// Cliente: firma sobre los bytes COMPRIMIDOS, después descomprimir y abrir. Devuelve el índice SIN validar vigencia
/// ni contenido (`sin_validar`), para el chequeo anti-rollback; `parse_verified_db` añade la validación.
pub fn parse_signed_unvalidated(zst: &[u8], sig: &[u8], repo_keys: &Keyring, now: u64) -> Result<Index> {
    repo_keys.verify_bytes_as(zst, sig, None, now).map_err(|e| Error(format!("índice: {e}")))?;
    load_bytes(&inflate(zst)?)
}

pub fn parse_verified_db(zst: &[u8], sig: &[u8], repo_keys: &Keyring, now: u64) -> Result<Index> {
    let idx = parse_signed_unvalidated(zst, sig, repo_keys, now)?;
    crate::index::validate(&idx, now)?;
    Ok(idx)
}
