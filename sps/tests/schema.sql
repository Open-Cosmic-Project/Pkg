-- Catálogo del repositorio de CosmicOS (SPS). Fuente de verdad PRIVADA: nunca se sirve directamente.
-- De aquí sale el índice firmado que sí se publica (ver export_index al final).
-- Idempotente: se puede ejecutar varias veces.

create table if not exists developers (
  id          serial primary key,
  name        text not null,
  -- huella OpenPGP del desarrollador (v4: 40 hex; v6: 64 hex), en mayúsculas
  fingerprint text not null unique check (fingerprint ~ '^([0-9A-F]{40}|[0-9A-F]{64})$'),
  -- active = puede publicar; cryo = clave comprometida ("criogenia"): sus apps no se ejecutan hasta
  -- recibir actualización con clave nueva; revoked = retirado
  status      text not null default 'active' check (status in ('active', 'cryo', 'revoked')),
  created_at  timestamptz not null default now()
);

create table if not exists packages (
  id         serial primary key,
  name       text not null unique check (name ~ '^[a-z0-9][a-z0-9._-]*$'),
  repo       text not null check (repo in ('main', 'space', 'mtl')),
  tag        text not null default 'app',      -- system | bancario | app ... (clase de app del Manifest)
  -- tipo de paquete: app (sandbox de app), tool (utilidad de terminal) o library (sin permisos propios).
  -- El nombre es único en todo el catálogo: una app y una herramienta no pueden llamarse igual.
  package_kind text not null default 'app' check (package_kind in ('app', 'tool', 'library')),
  created_at timestamptz not null default now()
);
-- Bases creadas antes de existir package_kind: se añade la columna (los paquetes que ya había quedan como 'app').
alter table packages add column if not exists package_kind text not null default 'app' check (package_kind in ('app', 'tool', 'library'));

create table if not exists package_versions (
  id              serial primary key,
  package_id      integer not null references packages(id),
  developer_id    integer not null references developers(id),
  version         text not null,
  channel         text not null check (channel in ('nebula', 'pulsar', 'quasar', 'singularity', 'eventhorizon')),
  arch            text not null check (arch in ('arm64', 'riscv64')),
  filename        text not null check (filename ~ '^[A-Za-z0-9][A-Za-z0-9._+-]*\.sps$'),
  size_bytes      bigint not null check (size_bytes > 0),
  sha256          text not null check (sha256 ~ '^[0-9a-f]{64}$'),           -- del .sps completo
  manifest_sha256 text not null check (manifest_sha256 ~ '^[0-9a-f]{64}$'),  -- del Manifest.json interno
  published       boolean not null default false,
  created_at      timestamptz not null default now(),
  unique (package_id, version, channel, arch)
);

-- Índice público de un (canal, repo, arquitectura). Devuelve el JSON que se firma.
-- Las claves no activas van en revoked_keys: el cliente debe poner en cuarentena sus paquetes.
create or replace function export_index(p_channel text, p_repo text, p_arch text, p_valid_hours integer default 168)
returns jsonb language sql stable as $$
  select jsonb_build_object(
    'format', 2,
    'channel', p_channel,
    'repo', p_repo,
    'arch', p_arch,
    'generated_at', to_char(now() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'expires_at',   to_char((now() + make_interval(hours => p_valid_hours)) at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'revoked_keys', coalesce((select jsonb_agg(fingerprint order by fingerprint) from developers where status <> 'active'), '[]'::jsonb),
    'packages', coalesce((
      select jsonb_agg(jsonb_build_object(
               'name', p.name, 'package_kind', p.package_kind, 'version', v.version, 'file', v.filename, 'size', v.size_bytes,
               'sha256', v.sha256, 'manifest_sha256', v.manifest_sha256,
               'tag', p.tag, 'developer', d.fingerprint) order by p.name, v.version)
        from package_versions v
        join packages p   on p.id = v.package_id
        join developers d on d.id = v.developer_id
       where v.channel = p_channel and p.repo = p_repo and v.arch = p_arch and v.published
    ), '[]'::jsonb)
  )
$$;
