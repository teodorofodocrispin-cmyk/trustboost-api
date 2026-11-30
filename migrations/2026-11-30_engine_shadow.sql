-- Aditivo: tabla NUEVA para comparar la capa 1 (reglas) con el motor actual. Solo CONTEOS: ni texto ni valores.
-- NO aplicada todavia. Aplicar ANTES de poner SHADOW_L1_ENABLED=true (si no existe, el codigo se apaga solo en el primer 404).
create table if not exists public.engine_shadow (
  id          bigint generated always as identity primary key,
  created_at  timestamptz not null default now(),
  context     text,
  text_len    int,
  l1_count    int,      -- identificadores validos que encontro la capa 1
  l1_covered  int,      -- de esos, cuantos tambien detecto el motor actual
  l1_only     int,      -- los que SOLO vio la capa 1 (posible fuga del motor actual)
  llm_count   int,      -- entidades que devolvio el motor actual
  by_type     jsonb,    -- {"BR_CPF": {"found": 1, "covered": 0}, ...}
  l1_us       int       -- microsegundos que tardo la capa 1
);
create index if not exists engine_shadow_created_at_idx on public.engine_shadow (created_at desc);
alter table public.engine_shadow enable row level security;
create policy service_role_only on public.engine_shadow for all to service_role using (true) with check (true);
