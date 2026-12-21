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

## Tipos de paquete (package_kind) y diseño de la mirror

Tres tipos, que el repositorio asigna y el manifiesto firmado confirma:

| `package_kind` | qué es | se instala en | carpeta en la mirror | clase |
|---|---|---|---|---|
| `app` (por defecto) | aplicación con sandbox de app | `/usr/apps/<id>` | `apps/` | `app_class` |
| `tool` | utilidad de terminal | `/usr/apps/tools/<id>` | `tools/` | `tool_class` |
| `library` | código que carga otro programa; **no declara permisos** | `/usr/apps/libs/<id>` | `libs/` | — |

Mirror: `pkg/<canal>/<repo>/<arch>/{index.json,index.json.sig,apps/,tools/,libs/}`. Un solo índice firmado por `<arch>`
(formato 2, cada entrada lleva `package_kind`). El tipo manda en el manifiesto firmado: si el índice, el manifiesto o la
carpeta no coinciden, el motor rechaza el paquete. Un nombre solo puede tener un tipo. `tools`, `libs`, `bin`, `lib` y
`share` son nombres reservados. Un paquete no puede cambiar de tipo en una actualización (hay que eliminarlo antes).

Pendiente (decisiones de diseño, no de este parche): exponer los ejecutables de `tools/` en el `PATH` sin enlaces
simbólicos, registro de archivos propios para detectar conflictos, `dependencies` entre paquetes y el esquema
Manifest.json de la spec (encabezado/cuerpo/cola); aquí `package_kind` y las clases viajan en `manifest.in.json`.
