-- Aditivo: tabla NUEVA para saber quién llama a la API (no toca audit_log ni trial_requests).
-- Aplicar ANTES de desplegar el código que escribe en ella (si no existe, el código se
-- apaga solo al primer 404 y no afecta a nada más).
create table if not exists public.request_meta (
  id          bigint generated always as identity primary key,
  created_at  timestamptz not null default now(),
  method      text,
  route       text,          -- solo el path, SIN query string
  status      int,
  ip_hash     text,          -- sha256(IP_HASH_SALT + ip)[:16]; nunca la IP en claro
  user_agent  text,
  referer     text,
  has_payment boolean not null default false
);
create index if not exists request_meta_created_at_idx on public.request_meta (created_at desc);
alter table public.request_meta enable row level security;
create policy service_role_only on public.request_meta for all to service_role using (true) with check (true);
