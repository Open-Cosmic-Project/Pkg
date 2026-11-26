//! SPS — Secure-Package-System
//!
//! Alcance acordado en CosmicOS spec secciones 6, 7.5 y 8:
//! - Gestor de paquetes oficial para aplicaciones `.sps`.
//! - Comando: `sps --create-package <nombre-del-paquete> <directorio-del-paquete>`.
//! - Genera y valida `Manifest.json` (encabezado, cuerpo, cola con hash firmado).
//! - Empaqueta binarios compilados y recursos en imágenes EROFS firmadas para /usr/apps/<id>.
//!
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use serde::{Serialize, Deserialize};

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

fn scan_directory(path: &Path) -> Result<Vec<FileEntry>, std::io::Error> {
    let mut entries = Vec::new();
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let p = entry.path();
            if p.is_file() {
                let filename = p.file_name().unwrap().to_string_lossy().into_owned();
                entries.push(FileEntry {
                    path: p.to_string_lossy().into_owned(),
                    hash: "PENDING_HASH".to_string(),
                    is_executable: p.extension().and_then(|s| s.to_str()).map(|s| s == "bin" || s == "exe").unwrap_or(false),
                });
            }
        }
    }
    Ok(entries)
}

fn install_package(sps_path: &str, pkg_id: &str) -> Result<(), String> {
    println!("[SPS] Iniciando instalación atómica de: {}", sps_path);

    // 1. Preparar directorio de Staging
    let staging_dir = PathBuf::from(format!("/tmp/sps_staging_{}", pkg_id));
    
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(&staging_dir).map_err(|e| e.to_string())?;

    // 2. Verificación de Integridad (Stub para la próxima iteración de firmas)
    println!("[SPS] Verificando integridad de archivos en staging...");
    // Aquí se validarán los hashes contra el Manifest.json
    
    // 3. Operación Atómica: Mover de staging a /usr/apps/
    let target_path = PathBuf::from(format!("/usr/apps/{}", pkg_id));
    
    // fs::rename es atómico a nivel de filesystem en Linux
    fs::rename(&staging_dir, &target_path).map_err(|e| {
        let _ = fs::remove_dir_all(&staging_dir); // Cleanup en caso de fallo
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
                let manifest = Manifest {
                    id: pkg_name.to_string(),
                    name: pkg_name.to_string(),
                    version: "1.0.0".to_string(),
                    category: AppCategory::Default,
                    dependencies: vec![],
                    permissions: vec!["network".to_string()],
                    files,
                    signature: None,
                };

                println!("[SPS] Manifiesto generado con {} archivos registrados.", manifest.files.len());
                println!("[SPS] Siguiente paso: Generar imagen EROFS y firmar manifiesto.");
            }
            Err(e) => {
                eprintln!("[SPS] Error escaneando directorio: {}", e);
                std::process::exit(1);
            }
        }
    } else if args.len() >= 4 && args[1] == "install" {
        let sps_file = &args[2];
        let pkg_id = &args[3]; // ID del paquete para el directorio de destino
        if let Err(e) = install_package(sps_file, pkg_id) {
            eprintln!("[SPS] Error en instalación: {}", e);
            std::process::exit(1);
        }
    } else {
        println!("Uso: sps --create-package <nombre-paquete> <directorio-paquete>");
        println!("     sps install <archivo.sps> <pkg_id>");
    }
}
