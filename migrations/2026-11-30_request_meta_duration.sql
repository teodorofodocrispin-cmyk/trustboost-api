-- Aditivo: columna NUEVA y nullable en request_meta (no toca ninguna otra tabla).
-- Aplicada en Supabase el 2026-11-30 ANTES de desplegar el codigo que la escribe.
-- Sin esta columna, PostgREST rechazaria los inserts que incluyen duration_ms.
alter table public.request_meta add column if not exists duration_ms integer;
comment on column public.request_meta.duration_ms is 'Milisegundos que tardo el servidor en responder (hasta empezar la respuesta). Aditivo, nullable.';
