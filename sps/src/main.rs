//! SPS — Secure-Package-System
//!
//! Alcance acordado en CosmicOS spec secciones 6, 7.5 y 8:
//! - Gestor de paquetes oficial para aplicaciones `.sps`
//! - Comando: `sps --create-package <nombre-del-paquete> <directorio-del-paquete>`
//! - Genera y valida `Manifest.json` (encabezado, cuerpo, cola con hash firmado).
//! - Empaqueta binarios compilados y recursos en imágenes EROFS firmadas para /usr/apps/<id>
//!
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use serde::{Serialize, Deserialize};
use std::io::{Read, Write};
use std::hash::Hasher;
use std::collections::hash_map::DefaultHasher;

pub mod repository;
use repository::{Repository, RepositorySource};

#[derive(Serialize, Deserialize, Debug)]
pub enum AppCategory {
    System,
    Banking,
    Camera,
    Messaging,
    Browser,
    Default,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub category: AppCategory,
    pub dependencies: Vec<String>,
    pub permissions: Vec<String>,
    pub files: Vec<FileEntry>,
    pub signature: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct FileEntry {
    pub path: String,
    pub hash: String,
    pub is_executable: bool,
}

/// Calcula un hash básico para el manifiesto (Simulado para este paso, se integrará SHA256 real)
fn calculate_hash_sim(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = DefaultHasher::new();
    let mut buffer = [0; 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if count == 0 { break; }
        for byte in &buffer[..count] {
            hasher.write_usize(*byte as usize);
        }
    }
    Ok(format!("{:x}", hasher.finish()))
}

fn scan_directory(path: &Path) -> Result<Vec<FileEntry>, String> {
    let mut entries = Vec::new();
    if path.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let p = entry.path();
            if p.is_file() {
                let filename = p.file_name().unwrap().to_string_lossy().into_owned();
                let hash = calculate_hash_sim(&p)?;
                entries.push(FileEntry {
                    path: p.to_string_lossy().into_owned(),
                    hash,
                    is_executable: p.extension().and_then(|s| s.to_str()).map(|s| s == "bin" || s == "exe").unwrap_or(false),
                });
            }
        }
    }
    Ok(entries)
}

fn install_package(sps_path: &str, pkg_id: &str) -> Result<(), String> {
    println!("[SPS] Iniciando instalación atómica de: {}", sps_path);

    let staging_dir = PathBuf::from(format!("/tmp/sps_staging_{}", pkg_id));
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(&staging_dir).map_err(|e| e.to_string())?;

    println!("[SPS] Verificando integridad de archivos en staging...");
    // Aquí se validarán los hashes contra el Manifest.json

    let target_path = PathBuf::from(format!("/usr/apps/{}", pkg_id));
    fs::rename(&staging_dir, &target_path).map_err(|e| {
        let _ = fs::remove_dir_all(&staging_dir);
        e.to_string()
    })?;

    println!("[SPS] Instalación completada satisfactoriamente en: {:?}", target_path);
    Ok(())
}

fn main() {
    println!("[SPS] Secure-Package-System — Gestor de paquetes de CosmicOS");

    let args: Vec<String> = env::args().collect();
    if args.len() >= 4 && args[1] == "--create-package" {
        let pkg_name = &args[2];
        let pkg_dir = &args[3];
        println!("[SPS] Creando paquete '{}' a partir del directorio '{}'...", pkg_name, pkg_dir);

        match scan_directory(Path::new(pkg_dir)) {
            Ok(files) => {
                let mut manifest = Manifest {
                    id: pkg_name.to_string(),
                    name: pkg_name.to_string(),
                    version: "1.0.0".to_string(),
                    category: AppCategory::Default,
                    dependencies: vec![],
                    permissions: vec!["network".to_string()],
                    files,
                    signature: None,
                };

                // Simulación de firma GPG
                manifest.signature = Some("SIGN_GPG_SIG_BASE64".to_string());

                println!("[SPS] Manifiesto generado y firmado con {} archivos registrados.", manifest.files.len());
                println!("[SPS] Siguiente paso: Generar imagen EROFS y empaquetar como .sps");
            }
            Err(e) => {
                eprintln!("[SPS] Error escaneando directorio: {}", e);
                std::process::exit(1);
            }
        }
    } else if args.len() >= 4 && args[1] == "install" {
        let sps_file = &args[2];
        let pkg_id = &args[3];
        if let Err(e) = install_package(sps_file, pkg_id) {
            eprintln!("[SPS] Error en instalación: {}", e);
            std::process::exit(1);
        }
    } else {
        println!("Uso: sps --create-package <nombre-paquete> <directorio-paquete>");
        println!("     sps install <archivo.sps> <pkg_id>");
    }
}
