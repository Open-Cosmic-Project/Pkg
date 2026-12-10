# SPS etapa 2: motor en Rust + CLI en Go

    sps-engine/   motor (Rust): formato .sps (tar+zstd), extracción segura, firmas OpenPGP, base local
    sps-cli/      CLI (Go, solo biblioteca estándar): sintaxis estilo pacman; invoca al motor con --json
    e2e.sh        prueba de punta a punta (CLI + motor + gpg real si está instalado)

Flujo: `sps -B dir --key secret.asc` crea `id-ver-arch.sps` y `.sps.sig`; `sps -U archivo.sps` verifica la firma
contra las claves de `<root>/etc/sps.d/keys/*.asc` ANTES de extraer, y luego verifica cada archivo contra el manifiesto.

Limitaciones conocidas: no se comprueban caducidad ni revocación de claves; la base local es JSON (la spec prevé
SQLite); -S/-Sy/-Syu (red, índice firmado, mirrorlist) llegan en la etapa 3; sin probar compilación cruzada a aarch64.

`sps-engine/Cargo.toml` lleva un `[workspace]` vacío para poder probarlo suelto; al integrarlo en el workspace de
Cargo, quítalo y añade `pkg/sps-engine` a `members`.

## Instalar desde el repositorio (-S)

    sps -Sy                 # sincroniza índices firmados
    sps -S nombre[=versión] # instala (descarga, verifica tamaño/SHA-256/firma del desarrollador/manifiesto, instala)
    sps -Syu                # sincroniza y actualiza todo lo instalado

La red solo existe en la CLI (Go); el motor (Rust) relee el índice, lo vuelve a verificar y decide. Si una mirror sirve un
archivo alterado, se prueba la siguiente. Pruebas: `tests/e2e-install.sh <sps> <sps-engine>`.
