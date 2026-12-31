//! sps-engine: motor de SPS (formato, firmas, instalación). La CLI de usuario (Go) lo invoca como subproceso.
use sps_engine::{error::Error, index, indexdb, ops, repoops, report::Reporter, sign};
use std::{path::PathBuf, process::ExitCode};

struct Args {
    cmd: String,
    json: bool,
    root: PathBuf,
    src: Option<PathBuf>,
    out: Option<PathBuf>,
    file: Option<PathBuf>,
    key: Option<PathBuf>,
    keys: Option<PathBuf>,
    repo_keys: Option<PathBuf>,
    repo: Option<String>,
    repos: Vec<String>,
    upgrade: bool,
    now: Option<u64>,
    uid: Option<String>,
    pass_env: Option<String>,
    level: i32,
    allow_unsigned: bool,
    list: bool,
    info: bool,
    rest: Vec<String>,
}

fn parse(argv: Vec<String>) -> Result<Args, Error> {
    let mut it = argv.into_iter();
    let cmd = it.next().ok_or_else(|| Error("falta el subcomando (build|sign|install|remove|query|keygen|sync|verify-repo)".into()))?;
    let mut a = Args { cmd, json: false, root: PathBuf::from("/"), src: None, out: None, file: None, key: None, keys: None,
        repo_keys: None, repo: None, repos: vec![], upgrade: false, now: None,
        uid: None, pass_env: None, level: 10, allow_unsigned: false, list: false, info: false, rest: vec![] };
    let mut only_rest = false;
    while let Some(x) = it.next() {
        if only_rest || !x.starts_with("--") { a.rest.push(x); continue; }
        let mut val = |n: &str| it.next().ok_or_else(|| Error(format!("{n} necesita un valor")));
        match x.as_str() {
            "--" => only_rest = true,
            "--json" => a.json = true,
            "--allow-unsigned" => a.allow_unsigned = true,
            "--list" => a.list = true,
            "--info" => a.info = true,
            "--root" => a.root = val("--root")?.into(),
            "--src" => a.src = Some(val("--src")?.into()),
            "--out" => a.out = Some(val("--out")?.into()),
            "--file" => a.file = Some(val("--file")?.into()),
            "--key" => a.key = Some(val("--key")?.into()),
            "--keys" => a.keys = Some(val("--keys")?.into()),
            "--repo-keys" => a.repo_keys = Some(val("--repo-keys")?.into()),
            "--repo" => { let r = val("--repo")?; a.repos.push(r.clone()); a.repo = Some(r) }
            "--upgrade" => a.upgrade = true,
            // SOLO PARA PRUEBAS: fija el reloj (segundos desde la época). La CLI de Go nunca debe pasarlo.
            "--now" => a.now = Some(val("--now")?.parse().map_err(|_| Error("--now debe ser un entero".into()))?),
            "--uid" => a.uid = Some(val("--uid")?),
            "--passphrase-env" => a.pass_env = Some(val("--passphrase-env")?),
            "--level" => a.level = val("--level")?.parse().map_err(|_| Error("--level debe ser un entero".into()))?,
            o => return Err(Error(format!("opción desconocida: {o}"))),
        }
    }
    Ok(a)
}

fn passphrase(a: &Args) -> Result<Option<String>, Error> {
    match &a.pass_env {
        None => Ok(None),
        Some(v) => std::env::var(v).map(Some).map_err(|_| Error(format!("la variable {v} no está definida"))),
    }
}

/// Anillo del REPOSITORIO (solo para firmar índices): `--repo-keys` o `<root>/etc/sps.d/repo-keys`. Nunca vacío.
fn repo_ring(a: &Args) -> Result<sign::Keyring, Error> {
    let p = a.repo_keys.clone().unwrap_or_else(|| a.root.join("etc/sps.d/repo-keys"));
    let r = sign::Keyring::load(&p)?;
    if r.is_empty() {
        return Err(Error(format!("no hay clave del repositorio en {}", p.display())));
    }
    Ok(r)
}

fn run(a: Args) -> Result<(), Error> {
    let c = ops::Ctx { root: a.root.clone(), rep: Reporter { json: a.json } };
    let need = |o: &Option<PathBuf>, n: &str| o.clone().ok_or_else(|| Error(format!("falta {n}")));
    let now = a.now.unwrap_or_else(sign::now_unix);
    match a.cmd.as_str() {
        "build" => {
            let key = match &a.key { Some(k) => Some((k.as_path(), passphrase(&a)?)), None => None };
            ops::build(&c, &need(&a.src, "--src")?, &need(&a.out, "--out")?, a.level, key)
        }
        "sign" => {
            let f = need(&a.file, "--file")?;
            let (p, fp) = sign::sign_file(&f, &need(&a.key, "--key")?, passphrase(&a)?.as_deref())?;
            c.rep.step(format!("Firma: {} (clave {fp})", p.display()));
            Ok(())
        }
        "install" => {
            if a.rest.is_empty() { return Err(Error("install necesita al menos un archivo .sps".into())); }
            let files: Vec<PathBuf> = a.rest.iter().map(PathBuf::from).collect();
            ops::install(&c, &files, a.keys.as_deref(), a.allow_unsigned)
        }
        "remove" => {
            if a.rest.is_empty() { return Err(Error("remove necesita al menos un id".into())); }
            ops::remove(&c, &a.rest)
        }
        "query" => ops::query(&c, &a.rest, a.list),
        "keygen" => {
            let out = need(&a.out, "--out")?;
            std::fs::create_dir_all(&out)?;
            let (sec, publ, fp) = sign::keygen(a.uid.as_deref().unwrap_or("SPS test <sps@localhost>"), passphrase(&a)?.as_deref())?;
            let sp = out.join("secret.asc");
            { use std::os::unix::fs::OpenOptionsExt; use std::io::Write;
              std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&sp)?.write_all(sec.as_bytes())?; }
            std::fs::write(out.join("public.asc"), publ)?;
            c.rep.step(format!("Clave creada en {} (huella {fp})", out.display()));
            Ok(())
        }
        // sps -Sy: `--src` = carpeta con index.json + index.json.sig recién descargados; `--repo` = nombre (main|space|mtl).
        // Guarda en <root>/var/lib/sps/sync/<repo>/ SOLO si todo verifica; si no, lo que había queda intacto.
        "sync" => {
            let repo = a.repo.clone().ok_or_else(|| Error("falta --repo".into()))?;
            if repo.is_empty() || !repo.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return Err(Error(format!("nombre de repositorio no válido: '{repo}'")));
            }
            let dest = a.root.join("var/lib/sps/sync").join(&repo);
            let idx = index::sync_index(&need(&a.src, "--src")?, &repo_ring(&a)?, &dest, now)?;
            c.rep.step(format!("Índice de '{repo}' verificado: canal {}, arch {}, {} paquete(s), vigente hasta {}",
                idx.channel, idx.arch, idx.packages.len(), idx.expires_at));
            Ok(())
        }
        // sps -S: qué se instalaría (eventos `plan`). Lee los índices guardados por -Sy y los vuelve a verificar.
        "plan" => repoops::plan(&c, &a.repos, &repo_ring(&a)?, &a.rest, a.upgrade, now),
        // sps -Ss/-Si/-Sq: consulta el catálogo de los índices guardados (nada de red ni de escritura).
        "catalog" => repoops::catalog(&c, &a.repos, &repo_ring(&a)?, &a.rest, a.info, now),
        // sps -S: instala "nombre=versión" desde `--src` (la CLI dejó allí .sps y .sps.sig) tras verificarlo contra el índice.
        "install-repo" => {
            if a.repos.len() != 1 { return Err(Error("install-repo necesita exactamente un --repo".into())); }
            if a.rest.is_empty() { return Err(Error("install-repo necesita al menos 'nombre=versión'".into())); }
            let devs = sign::Keyring::load(&a.keys.clone().unwrap_or_else(|| c.default_keys()))?;
            repoops::install_repo(&c, &a.repos[0], &need(&a.src, "--src")?, &a.rest, &repo_ring(&a)?, &devs, now)
        }
        // Servidor: index.json (sin firmar) -> index.db.zst (SQLite + zstd). Después se firma ese archivo con la clave del repo.
        "make-db" => {
            let src = need(&a.src, "--src")?;
            let out = need(&a.out, "--out")?;
            let idx = indexdb::make_db(&src, &out, a.level.clamp(1, 22))?;
            c.rep.step(format!("{}: {} paquete(s) en {} bytes", out.display(), idx.packages.len(), std::fs::metadata(&out)?.len()));
            Ok(())
        }
        // Verifica una carpeta completa (índice + todos los .sps): mirror local, CI o pruebas.
        "verify-repo" => {
            let devs = sign::Keyring::load(&a.keys.clone().unwrap_or_else(|| c.default_keys()))?;
            let idx = index::verify_dir(&need(&a.src, "--src")?, &repo_ring(&a)?, &devs, now)?;
            c.rep.step(format!("TODO CORRECTO: {} paquete(s), vigente hasta {}", idx.packages.len(), idx.expires_at));
            Ok(())
        }
        o => Err(Error(format!("subcomando desconocido: {o}"))),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let json = argv.iter().any(|a| a == "--json");
    match parse(argv).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            Reporter { json }.error(e.0);
            ExitCode::from(1)
        }
    }
}
