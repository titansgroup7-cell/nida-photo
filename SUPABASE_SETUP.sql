-- Endesha SQL hii mara moja kwenye Supabase SQL Editor yako.
-- Majedwali haya yana Row Level Security (RLS) bila sera za umma (anon),
-- na ruhusa zimetolewa kwa service_role pekee (backend).

CREATE TABLE IF NOT EXISTS public.nida_api_keys (
  id text PRIMARY KEY,
  key_hash text NOT NULL UNIQUE,
  masked_key text NOT NULL,
  client_name text NOT NULL,
  expected_system_id text NOT NULL DEFAULT '',
  strict_ip_lock boolean NOT NULL DEFAULT false,
  allowed_ips text[] NOT NULL DEFAULT '{}',
  rate_limit_per_min integer NOT NULL DEFAULT 0,
  daily_limit integer NOT NULL DEFAULT 100,
  daily_used integer NOT NULL DEFAULT 0,
  daily_date text NOT NULL DEFAULT '',
  active boolean NOT NULL DEFAULT true,
  source text NOT NULL DEFAULT 'dashboard',
  created_at bigint NOT NULL,
  bound_system_id text,
  bound_ip text,
  bound_ua_hash text,
  bound_label text,
  bound_at bigint,
  last_seen_at bigint,
  request_count integer NOT NULL DEFAULT 0,
  success_count integer NOT NULL DEFAULT 0,
  blocked_attempts integer NOT NULL DEFAULT 0
);

ALTER TABLE public.nida_api_keys ADD COLUMN IF NOT EXISTS daily_limit integer NOT NULL DEFAULT 100;
ALTER TABLE public.nida_api_keys ADD COLUMN IF NOT EXISTS daily_used integer NOT NULL DEFAULT 0;
ALTER TABLE public.nida_api_keys ADD COLUMN IF NOT EXISTS daily_date text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_nida_api_keys_created_at
  ON public.nida_api_keys (created_at DESC);

CREATE TABLE IF NOT EXISTS public.nida_api_audit (
  id text PRIMARY KEY,
  at timestamptz NOT NULL,
  event text NOT NULL,
  client_name text NOT NULL,
  masked_key text NOT NULL,
  ip text NOT NULL,
  system_id text NOT NULL,
  detail text NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_nida_api_audit_at
  ON public.nida_api_audit (at DESC);

ALTER TABLE public.nida_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.nida_api_audit ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.nida_api_keys FROM anon, authenticated;
REVOKE ALL ON TABLE public.nida_api_audit FROM anon, authenticated;
GRANT USAGE ON SCHEMA public TO service_role;
GRANT ALL ON TABLE public.nida_api_keys TO service_role;
GRANT ALL ON TABLE public.nida_api_audit TO service_role;
