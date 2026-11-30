//! Gestión de repositorios para el sistema SPS.
//! Soporta fuentes Git y servidores NGINX.
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum RepositorySource {
    /// Repositorio Git (Ej. "git@github.com:user/repo.git")
    Git(String),
    /// Repositorio NGINX (Ej. "https://repo.cosmic.os/sps")
    Nginx(String),
}

pub struct Repository {
    pub id: String,
    pub source: RepositorySource,
    pub priority: i32,
}

impl Repository {
    /// Verifica si el repositorio está disponible y obtiene la lista de paquetes.
    pub fn fetch_packages(&self) -> Result<Vec<String>, String> {
        match &self.source {
            RepositorySource::Git(url) => {
                println!("[SPS-Repo] Consultando repositorio Git: {}", url);
                // En producción: Ejecutar `git ls-remote`
                Ok(vec!["Un-Googled-Chromium".to_string()])
            }
            RepositorySource::Nginx(url) => {
                println!("[SPS-Repo] Consultando repositorio NGINX: {}", url);
                // En producción: Llamada HTTP a un endpoint de metadatos
                Ok(vec!["Un-Googled-Chromium".to_string()])
            }
        }
    }
}
