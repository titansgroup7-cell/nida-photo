import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import type { ApiAuditEvent, StoredKeyRecord } from './apiKeys.ts';

export const SUPABASE_SCHEMA_SQL = `-- Endesha SQL hii mara moja kwenye Supabase SQL Editor yako.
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
GRANT ALL ON TABLE public.nida_api_audit TO service_role;`;

export type StorageMode = 'connected' | 'needs_table' | 'unconfigured' | 'error';

export interface StorageStatus {
  provider: 'supabase' | 'local';
  mode: StorageMode;
  missingEnvVars: string[];
  errorMessage?: string;
  sqlSetup?: string;
}

interface SupabaseKeyRow {
  id: string;
  key_hash: string;
  masked_key: string;
  client_name: string;
  expected_system_id?: string | null;
  strict_ip_lock?: boolean | null;
  allowed_ips?: string[] | null;
  rate_limit_per_min?: number | null;
  daily_limit: number | null;
  daily_used: number | null;
  daily_date: string | null;
  active: boolean | null;
  source: string | null;
  created_at: number | string;
  bound_system_id?: string | null;
  bound_ip?: string | null;
  bound_ua_hash?: string | null;
  bound_label?: string | null;
  bound_at?: number | string | null;
  last_seen_at: number | string | null;
  request_count: number | null;
  success_count: number | null;
  blocked_attempts: number | null;
}

interface SupabaseAuditRow {
  id: string;
  at: string;
  event: string;
  client_name: string;
  masked_key: string;
  ip: string;
  system_id: string;
  detail: string;
}

const KEYS_TABLE = 'nida_api_keys';
const AUDIT_TABLE = 'nida_api_audit';

function detectSupabaseKeyKind(key: string): 'service_role' | 'secret' | 'anon' | 'publishable' | 'unknown' {
  const trimmed = key.trim();
  if (trimmed.startsWith('sb_publishable_')) return 'publishable';
  if (trimmed.startsWith('sb_secret_')) return 'secret';
  const parts = trimmed.split('.');
  if (parts.length === 3) {
    try {
      const payloadJson = Buffer.from(parts[1], 'base64url').toString('utf-8');
      const payload = JSON.parse(payloadJson) as { role?: unknown };
      if (payload.role === 'anon') return 'anon';
      if (payload.role === 'service_role') return 'service_role';
    } catch {
      // ignore non-JWT key formats
    }
  }
  return 'unknown';
}

function isMissingSchemaError(err: { code?: string; message?: string; details?: string } | null | undefined): boolean {
  if (!err) return false;
  const code = String(err.code || '').toUpperCase();
  const msg = `${err.message || ''} ${err.details || ''}`.toLowerCase();
  return (
    code === '42P01' ||
    code === '42703' ||
    code === 'PGRST205' ||
    code === 'PGRST204' ||
    msg.includes('does not exist') ||
    msg.includes('could not find the') ||
    msg.includes('schema cache')
  );
}

function isPermissionDeniedError(err: { code?: string; message?: string; details?: string } | null | undefined): boolean {
  if (!err) return false;
  const code = String(err.code || '').toUpperCase();
  const msg = `${err.message || ''} ${err.details || ''}`.toLowerCase();
  return code === '42501' || msg.includes('permission denied');
}

function sanitizeDbError(err: { code?: string; message?: string } | unknown): string {
  if (!err || typeof err !== 'object') return 'Hitilafu ya kuwasiliana na Supabase.';
  const e = err as { code?: string; message?: string; status?: number };
  const msg = String(e.message || '');
  const lower = msg.toLowerCase();
  if (lower.includes('invalid api key') || lower.includes('jwt') || e.status === 401 || e.status === 403) {
    return 'SUPABASE_SERVICE_ROLE_KEY si sahihi au haina ruhusa.';
  }
  if (lower.includes('fetch failed') || lower.includes('enotfound') || lower.includes('econnrefused')) {
    return 'Imeshindikana kufikia SUPABASE_URL. Hakiki anwani ya mradi wako.';
  }
  return msg.slice(0, 180) || 'Hitilafu ya Supabase.';
}

function rowToRecord(row: SupabaseKeyRow): StoredKeyRecord {
  const rawDailyLimit = row.daily_limit === null || row.daily_limit === undefined ? 100 : Number(row.daily_limit);
  const rec: StoredKeyRecord = {
    id: row.id,
    keyHash: row.key_hash,
    maskedKey: row.masked_key,
    clientName: row.client_name,
    dailyLimit: Number.isFinite(rawDailyLimit) && rawDailyLimit >= 0 ? Math.floor(rawDailyLimit) : 100,
    dailyUsed: Number(row.daily_used) >= 0 ? Math.floor(Number(row.daily_used)) : 0,
    dailyDate: row.daily_date || '',
    active: row.active !== false,
    source: row.source === 'env' ? 'env' : 'dashboard',
    createdAt: Number(row.created_at) || Date.now(),
    requestCount: Number(row.request_count) || 0,
    successCount: Number(row.success_count) || 0,
    blockedAttempts: Number(row.blocked_attempts) || 0,
  };
  if (row.last_seen_at !== null && row.last_seen_at !== undefined) {
    rec.lastSeenAt = Number(row.last_seen_at);
  }
  return rec;
}

function recordToRow(rec: StoredKeyRecord): SupabaseKeyRow {
  return {
    id: rec.id,
    key_hash: rec.keyHash,
    masked_key: rec.maskedKey,
    client_name: rec.clientName,
    expected_system_id: '',
    strict_ip_lock: false,
    allowed_ips: [],
    rate_limit_per_min: 0,
    daily_limit: rec.dailyLimit,
    daily_used: rec.dailyUsed,
    daily_date: rec.dailyDate,
    active: rec.active,
    source: rec.source,
    created_at: rec.createdAt,
    bound_system_id: null,
    bound_ip: null,
    bound_ua_hash: null,
    bound_label: null,
    bound_at: null,
    last_seen_at: rec.lastSeenAt ?? null,
    request_count: rec.requestCount,
    success_count: rec.successCount,
    blocked_attempts: rec.blockedAttempts,
  };
}

export class SupabaseApiStore {
  private client: SupabaseClient | null = null;
  private cachedSignature = '';
  private lastMode: StorageMode = 'unconfigured';
  private lastErrorMessage = '';
  private lastPermissionIssue = false;

  private readEnv(): {
    url: string;
    serviceRoleKey: string;
    missingEnvVars: string[];
    configError?: string;
  } {
    const url = (process.env.SUPABASE_URL || '').trim();
    const serviceRoleKey = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
    const missingEnvVars: string[] = [];
    if (!url) missingEnvVars.push('SUPABASE_URL');
    if (!serviceRoleKey) missingEnvVars.push('SUPABASE_SERVICE_ROLE_KEY');

    if (url) {
      try {
        const parsed = new URL(url);
        const isLocalHttp =
          parsed.protocol === 'http:' &&
          (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
        if (parsed.protocol !== 'https:' && !isLocalHttp) {
          return {
            url,
            serviceRoleKey,
            missingEnvVars,
            configError: 'SUPABASE_URL lazima ianze na https:// (mfano: https://mradiwako.supabase.co).',
          };
        }
      } catch {
        return {
          url,
          serviceRoleKey,
          missingEnvVars,
          configError: 'Muundo wa SUPABASE_URL si sahihi.',
        };
      }
    }

    if (serviceRoleKey) {
      const keyKind = detectSupabaseKeyKind(serviceRoleKey);
      if (keyKind === 'anon' || keyKind === 'publishable') {
        return {
          url,
          serviceRoleKey,
          missingEnvVars,
          configError:
            "Umeweka 'anon / publishable key' kwenye SUPABASE_SERVICE_ROLE_KEY. Kwenye Supabase nenda Project Settings -> API Keys, kisha nakili 'service_role' (au Secret key inayoanza na sb_secret_...) na uiweke kwenye Secrets.",
        };
      }
    }

    return { url, serviceRoleKey, missingEnvVars };
  }

  private getClient(): { client: SupabaseClient | null; envState: ReturnType<SupabaseApiStore['readEnv']> } {
    const envState = this.readEnv();
    if (envState.missingEnvVars.length > 0 || envState.configError) {
      this.client = null;
      this.cachedSignature = '';
      return { client: null, envState };
    }
    const sig = `${envState.url}|${envState.serviceRoleKey.length}|${envState.serviceRoleKey.slice(-6)}`;
    if (!this.client || this.cachedSignature !== sig) {
      const timedFetch: typeof fetch = (input, init) => {
        const timeoutSignal = AbortSignal.timeout(5_000);
        const signal = init?.signal ? AbortSignal.any([init.signal, timeoutSignal]) : timeoutSignal;
        return fetch(input, { ...init, signal });
      };
      this.client = createClient(envState.url, envState.serviceRoleKey, {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
          detectSessionInUrl: false,
        },
        global: {
          fetch: timedFetch,
        },
      });
      this.cachedSignature = sig;
    }
    return { client: this.client, envState };
  }

  getStatus(): StorageStatus {
    const envState = this.readEnv();
    if (envState.missingEnvVars.length > 0) {
      return {
        provider: 'local',
        mode: 'unconfigured',
        missingEnvVars: envState.missingEnvVars,
      };
    }
    if (envState.configError) {
      return {
        provider: 'supabase',
        mode: 'error',
        missingEnvVars: [],
        errorMessage: envState.configError,
      };
    }
    if (this.lastMode === 'needs_table') {
      return {
        provider: 'supabase',
        mode: 'needs_table',
        missingEnvVars: [],
        sqlSetup: SUPABASE_SCHEMA_SQL,
      };
    }
    if (this.lastMode === 'error') {
      return {
        provider: 'supabase',
        mode: 'error',
        missingEnvVars: [],
        errorMessage: this.lastErrorMessage || 'Hitilafu ya Supabase.',
        ...(this.lastPermissionIssue ? { sqlSetup: SUPABASE_SCHEMA_SQL } : {}),
      };
    }
    return {
      provider: 'supabase',
      mode: this.lastMode === 'connected' ? 'connected' : 'unconfigured',
      missingEnvVars: [],
    };
  }

  isConfigured(): boolean {
    const envState = this.readEnv();
    return envState.missingEnvVars.length === 0 && !envState.configError;
  }

  async loadAll(): Promise<{
    ok: boolean;
    mode: StorageMode;
    keys: StoredKeyRecord[];
    auditEvents: ApiAuditEvent[];
    errorMessage?: string;
  }> {
    const { client, envState } = this.getClient();
    if (!client) {
      this.lastMode = envState.configError ? 'error' : 'unconfigured';
      this.lastErrorMessage = envState.configError || '';
      this.lastPermissionIssue = false;
      return {
        ok: false,
        mode: this.lastMode,
        keys: [],
        auditEvents: [],
        errorMessage: envState.configError,
      };
    }

    try {
      const [keysRes, auditRes] = await Promise.all([
        client
          .from(KEYS_TABLE)
          .select('id,key_hash,masked_key,client_name,daily_limit,daily_used,daily_date,active,source,created_at,last_seen_at,request_count,success_count,blocked_attempts')
          .order('created_at', { ascending: false }),
        client.from(AUDIT_TABLE).select('*').order('at', { ascending: false }).limit(50),
      ]);

      if (keysRes.error || auditRes.error) {
        const primaryErr = keysRes.error || auditRes.error;
        if (isMissingSchemaError(primaryErr)) {
          this.lastMode = 'needs_table';
          this.lastErrorMessage = '';
          this.lastPermissionIssue = false;
          return { ok: false, mode: 'needs_table', keys: [], auditEvents: [] };
        }
        if (isPermissionDeniedError(primaryErr)) {
          const permMsg =
            'Supabase imezuia ruhusa kwenye jedwali (permission denied). Hakikisha SUPABASE_SERVICE_ROLE_KEY ni service_role (si anon key), kisha nakili na uendeshe SQL iliyo hapa chini kwenye Supabase SQL Editor.';
          this.lastMode = 'error';
          this.lastErrorMessage = permMsg;
          this.lastPermissionIssue = true;
          return { ok: false, mode: 'error', keys: [], auditEvents: [], errorMessage: permMsg };
        }
        const safeMsg = sanitizeDbError(primaryErr);
        this.lastMode = 'error';
        this.lastErrorMessage = safeMsg;
        this.lastPermissionIssue = false;
        return { ok: false, mode: 'error', keys: [], auditEvents: [], errorMessage: safeMsg };
      }

      const keys = ((keysRes.data || []) as SupabaseKeyRow[]).map(rowToRecord);
      const auditEvents: ApiAuditEvent[] = ((auditRes.data || []) as SupabaseAuditRow[]).map((row) => ({
        id: row.id,
        at: row.at,
        event: row.event as ApiAuditEvent['event'],
        clientName: row.client_name,
        maskedKey: row.masked_key,
        ip: row.ip,
        systemId: row.system_id,
        detail: row.detail,
      }));

      this.lastMode = 'connected';
      this.lastErrorMessage = '';
      this.lastPermissionIssue = false;
      return { ok: true, mode: 'connected', keys, auditEvents };
    } catch (err) {
      const safeMsg = sanitizeDbError(err);
      this.lastMode = 'error';
      this.lastErrorMessage = safeMsg;
      this.lastPermissionIssue = false;
      return { ok: false, mode: 'error', keys: [], auditEvents: [], errorMessage: safeMsg };
    }
  }

  async upsertKey(record: StoredKeyRecord): Promise<boolean> {
    const { client } = this.getClient();
    if (!client) return false;

    try {
      const { error } = await client.from(KEYS_TABLE).upsert(recordToRow(record), { onConflict: 'id' });
      if (error) {
        if (isMissingSchemaError(error)) {
          this.lastMode = 'needs_table';
          this.lastPermissionIssue = false;
        } else if (isPermissionDeniedError(error)) {
          this.lastMode = 'error';
          this.lastErrorMessage =
            'Supabase imezuia ruhusa kwenye jedwali (permission denied). Hakikisha SUPABASE_SERVICE_ROLE_KEY ni service_role na uendeshe SQL ya ruhusa.';
          this.lastPermissionIssue = true;
        } else {
          this.lastMode = 'error';
          this.lastErrorMessage = sanitizeDbError(error);
          this.lastPermissionIssue = false;
        }
        return false;
      }
      this.lastMode = 'connected';
      this.lastErrorMessage = '';
      this.lastPermissionIssue = false;
      return true;
    } catch (err) {
      this.lastMode = 'error';
      this.lastErrorMessage = sanitizeDbError(err);
      this.lastPermissionIssue = false;
      return false;
    }
  }

  async deleteKey(id: string): Promise<boolean> {
    const { client } = this.getClient();
    if (!client) return false;

    try {
      const { error } = await client.from(KEYS_TABLE).delete().eq('id', id);
      if (error) {
        if (isMissingSchemaError(error)) {
          this.lastMode = 'needs_table';
        } else {
          this.lastMode = 'error';
          this.lastErrorMessage = sanitizeDbError(error);
        }
        return false;
      }
      this.lastMode = 'connected';
      this.lastErrorMessage = '';
      return true;
    } catch (err) {
      this.lastMode = 'error';
      this.lastErrorMessage = sanitizeDbError(err);
      return false;
    }
  }

  async insertAuditEvent(ev: ApiAuditEvent): Promise<void> {
    const { client } = this.getClient();
    if (!client || this.lastMode === 'needs_table') return;

    try {
      const { error } = await client.from(AUDIT_TABLE).insert({
        id: ev.id,
        at: ev.at,
        event: ev.event,
        client_name: ev.clientName,
        masked_key: ev.maskedKey,
        ip: ev.ip,
        system_id: ev.systemId,
        detail: ev.detail,
      });
      if (error && isMissingSchemaError(error)) {
        this.lastMode = 'needs_table';
      }
    } catch {
      // ignore non-fatal audit persistence errors
    }
  }
}
