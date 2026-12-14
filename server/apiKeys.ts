import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sanitizeText } from './security.ts';
import { SupabaseApiStore, type StorageStatus } from './supabaseStore.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DATA_DIR = path.resolve(__dirname, 'data');
const STORE_PATH = path.resolve(DATA_DIR, 'api-registry.json');

export interface ApiKeyEntry {
  key: string;
  clientName: string;
}

export interface StoredKeyRecord {
  id: string;
  keyHash: string;
  maskedKey: string;
  clientName: string;
  dailyLimit: number; // 0 = bila kikomo (unlimited), >= 1 = max requests per day
  dailyUsed: number;
  dailyDate: string; // YYYY-MM-DD in Africa/Dar_es_Salaam
  active: boolean;
  source: 'env' | 'dashboard';
  createdAt: number;
  lastSeenAt?: number;
  requestCount: number;
  successCount: number;
  blockedAttempts: number;
}

export interface PublicApiKeyView {
  id: string;
  maskedKey: string;
  clientName: string;
  dailyLimit: number;
  dailyUsed: number;
  dailyRemaining: number | null;
  dailyDate: string;
  active: boolean;
  source: 'env' | 'dashboard';
  createdAt: number;
  lastSeenAt: number | null;
  requestCount: number;
  successCount: number;
  blockedAttempts: number;
}

export interface ApiAuditEvent {
  id: string;
  at: string;
  event:
    | 'authorized'
    | 'daily_limit_reached'
    | 'blocked_revoked'
    | 'invalid_key'
    | 'lookup_succeeded'
    | 'lookup_no_photo'
    | 'key_rotated'
    | 'limit_updated';
  clientName: string;
  maskedKey: string;
  ip: string;
  systemId: string;
  detail: string;
}

interface PersistedStore {
  version: 2;
  keys: StoredKeyRecord[];
}

export function getTodayEatDate(now = new Date()): string {
  try {
    return new Intl.DateTimeFormat('en-CA', {
      timeZone: 'Africa/Dar_es_Salaam',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }).format(now);
  } catch {
    return now.toISOString().slice(0, 10);
  }
}

export function parseApiKeys(raw: string | undefined): ApiKeyEntry[] {
  if (!raw || !raw.trim()) return [];
  return raw
    .split(',')
    .map((pair) => pair.trim())
    .filter(Boolean)
    .map((pair) => {
      const idx = pair.indexOf(':');
      if (idx === -1) return { key: pair, clientName: 'unnamed-system' };
      return {
        key: pair.slice(0, idx).trim(),
        clientName: pair.slice(idx + 1).trim() || 'unnamed-system',
      };
    })
    .filter((entry) => entry.key.length > 0);
}

function hashKey(rawKey: string): string {
  return crypto.createHash('sha256').update(rawKey).digest('hex');
}

function maskKey(rawKey: string): string {
  if (rawKey.length <= 10) return `${rawKey.slice(0, 3)}••••`;
  return `${rawKey.slice(0, 12)}••••${rawKey.slice(-4)}`;
}

export function normalizeIp(rawIp: string | undefined): string {
  const cleaned = (rawIp || '').split(',')[0].trim().toLowerCase();
  if (!cleaned) return 'unknown';
  if (cleaned.startsWith('::ffff:')) return cleaned.slice(7);
  return cleaned;
}

function safeEqualHex(aHex: string, bHex: string): boolean {
  if (aHex.length !== bHex.length) return false;
  return crypto.timingSafeEqual(Buffer.from(aHex, 'hex'), Buffer.from(bHex, 'hex'));
}

function sanitizeDailyLimit(value: unknown, fallback = 100): number {
  if (value === null || value === undefined || value === '') return fallback;
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return fallback;
  return Math.min(1_000_000, Math.floor(num));
}

export interface CallerMetadata {
  systemLabel: string;
  ip: string;
}

export type KeyCheckResult =
  | { status: 'unknown_key' }
  | { status: 'revoked'; keyId: string; clientName: string; maskedKey: string }
  | {
      status: 'daily_limit_reached';
      keyId: string;
      clientName: string;
      maskedKey: string;
      dailyLimit: number;
      dailyUsed: number;
      dailyDate: string;
    }
  | {
      status: 'ok';
      keyId: string;
      clientName: string;
      maskedKey: string;
      systemLabel: string;
      dailyLimit: number;
      dailyUsed: number;
      dailyRemaining: number | null;
      dailyDate: string;
    };

export class ApiKeyRegistry {
  private readonly records = new Map<string, StoredKeyRecord>();
  private readonly auditEvents: ApiAuditEvent[] = [];
  private readonly dirtyRemoteIds = new Set<string>();
  private readonly envEntries: ApiKeyEntry[];
  private readonly supabase: SupabaseApiStore;
  private persistScheduled = false;
  private remoteSyncScheduled = false;
  private loadedRemoteAt = 0;
  private loadPromise: Promise<void> | null = null;

  constructor(envEntries: ApiKeyEntry[], supabaseStore?: SupabaseApiStore) {
    this.envEntries = envEntries;
    this.supabase = supabaseStore ?? new SupabaseApiStore();
    this.loadFromDisk();
    this.syncEnvEntries(envEntries);
  }

  private normalizeDailyWindow(rec: StoredKeyRecord, today = getTodayEatDate()): boolean {
    if (rec.dailyDate === today) return false;
    rec.dailyDate = today;
    rec.dailyUsed = 0;
    return true;
  }

  private loadFromDisk(): void {
    try {
      if (!fs.existsSync(STORE_PATH)) return;
      const raw = fs.readFileSync(STORE_PATH, 'utf-8');
      const parsed = JSON.parse(raw) as { keys?: Array<Partial<StoredKeyRecord>> };
      const today = getTodayEatDate();
      if (parsed && Array.isArray(parsed.keys)) {
        for (const rec of parsed.keys) {
          if (rec && typeof rec.id === 'string' && typeof rec.keyHash === 'string') {
            const loaded: StoredKeyRecord = {
              id: rec.id,
              keyHash: rec.keyHash,
              maskedKey: rec.maskedKey || 'nida_live_••••',
              clientName: rec.clientName || 'external-system',
              dailyLimit: sanitizeDailyLimit(rec.dailyLimit, 100),
              dailyUsed: Number(rec.dailyUsed) >= 0 ? Math.floor(Number(rec.dailyUsed)) : 0,
              dailyDate: typeof rec.dailyDate === 'string' && rec.dailyDate ? rec.dailyDate : today,
              active: rec.active !== false,
              source: rec.source === 'env' ? 'env' : 'dashboard',
              createdAt: Number(rec.createdAt) || Date.now(),
              requestCount: Number(rec.requestCount) || 0,
              successCount: Number(rec.successCount) || 0,
              blockedAttempts: Number(rec.blockedAttempts) || 0,
              ...(rec.lastSeenAt ? { lastSeenAt: Number(rec.lastSeenAt) } : {}),
            };
            this.normalizeDailyWindow(loaded, today);
            this.records.set(rec.id, loaded);
          }
        }
      }
    } catch {
      // ignore corrupted local cache
    }
  }

  private persistNowLocal(): void {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
      }
      const payload: PersistedStore = {
        version: 2,
        keys: Array.from(this.records.values()),
      };
      const tmpPath = `${STORE_PATH}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2), { mode: 0o600 });
      fs.renameSync(tmpPath, STORE_PATH);
    } catch {
      // ignore disk write issues in read-only environments
    }
  }

  private schedulePersist(keyId?: string): void {
    if (keyId) {
      this.dirtyRemoteIds.add(keyId);
      if (!this.remoteSyncScheduled) {
        this.remoteSyncScheduled = true;
        setTimeout(() => {
          this.remoteSyncScheduled = false;
          const ids = Array.from(this.dirtyRemoteIds);
          this.dirtyRemoteIds.clear();
          for (const id of ids) {
            const rec = this.records.get(id);
            if (rec) void this.supabase.upsertKey(rec);
          }
        }, 500).unref();
      }
    }

    if (this.persistScheduled) return;
    this.persistScheduled = true;
    setTimeout(() => {
      this.persistScheduled = false;
      this.persistNowLocal();
    }, 300).unref();
  }

  async flushKey(keyId: string): Promise<void> {
    this.dirtyRemoteIds.delete(keyId);
    this.persistNowLocal();
    const rec = this.records.get(keyId);
    if (rec) {
      await this.supabase.upsertKey(rec);
    }
  }

  async ensureLoaded(forceRefresh = false): Promise<void> {
    if (!this.supabase.isConfigured()) {
      return;
    }

    const freshEnough = !forceRefresh && this.loadedRemoteAt > 0 && Date.now() - this.loadedRemoteAt < 5_000;
    if (freshEnough) return;

    if (this.loadPromise) {
      await this.loadPromise;
      if (!forceRefresh) return;
    }

    this.loadPromise = (async () => {
      try {
        const res = await this.supabase.loadAll();
        if (!res.ok) return;

        const today = getTodayEatDate();
        const prevLocalIds = new Set(this.records.keys());
        const remoteIds = new Set(res.keys.map((k) => k.id));

        if (forceRefresh || res.keys.length > 0) {
          this.records.clear();
          for (const rec of res.keys) {
            this.normalizeDailyWindow(rec, today);
            this.records.set(rec.id, rec);
          }
        }

        const toSync: StoredKeyRecord[] = [];
        for (const rec of this.records.values()) {
          if (rec.dailyDate !== today) {
            this.normalizeDailyWindow(rec, today);
            toSync.push(rec);
          }
        }

        for (const entry of this.envEntries) {
          const kh = hashKey(entry.key);
          const existing = Array.from(this.records.values()).find((r) => safeEqualHex(r.keyHash, kh));
          if (existing) {
            const changed = existing.clientName !== entry.clientName || existing.source !== 'env';
            existing.clientName = entry.clientName;
            existing.source = 'env';
            if ((changed || !remoteIds.has(existing.id)) && !toSync.some((x) => x.id === existing.id)) {
              toSync.push(existing);
            }
          } else {
            const id = `env_${kh.slice(0, 12)}`;
            const rec: StoredKeyRecord = {
              id,
              keyHash: kh,
              maskedKey: maskKey(entry.key),
              clientName: sanitizeText(entry.clientName, 80) || 'external-system',
              dailyLimit: 0, // env keys default unlimited unless edited by admin
              dailyUsed: 0,
              dailyDate: today,
              active: true,
              source: 'env',
              createdAt: Date.now(),
              requestCount: 0,
              successCount: 0,
              blockedAttempts: 0,
            };
            this.records.set(id, rec);
            toSync.push(rec);
          }
        }

        if (!forceRefresh && res.keys.length === 0 && prevLocalIds.size > 0) {
          for (const rec of this.records.values()) {
            if (!toSync.some((m) => m.id === rec.id)) {
              toSync.push(rec);
            }
          }
        }

        for (const rec of toSync) {
          await this.supabase.upsertKey(rec);
        }

        if (res.auditEvents.length > 0) {
          this.auditEvents.length = 0;
          this.auditEvents.push(...res.auditEvents.slice(0, 50));
        }

        this.persistNowLocal();
        this.loadedRemoteAt = Date.now();
      } finally {
        this.loadPromise = null;
      }
    })();

    await this.loadPromise;
  }

  getStorageStatus(): StorageStatus {
    return this.supabase.getStatus();
  }

  private syncEnvEntries(envEntries: ApiKeyEntry[]): void {
    const today = getTodayEatDate();
    for (const entry of envEntries) {
      const kh = hashKey(entry.key);
      const existing = Array.from(this.records.values()).find((r) => safeEqualHex(r.keyHash, kh));
      if (existing) {
        existing.clientName = entry.clientName;
        existing.source = 'env';
        this.normalizeDailyWindow(existing, today);
      } else {
        const id = `env_${kh.slice(0, 12)}`;
        this.records.set(id, {
          id,
          keyHash: kh,
          maskedKey: maskKey(entry.key),
          clientName: sanitizeText(entry.clientName, 80) || 'external-system',
          dailyLimit: 0,
          dailyUsed: 0,
          dailyDate: today,
          active: true,
          source: 'env',
          createdAt: Date.now(),
          requestCount: 0,
          successCount: 0,
          blockedAttempts: 0,
        });
      }
    }
    this.persistNowLocal();
  }

  get configuredCount(): number {
    let count = 0;
    for (const rec of this.records.values()) {
      if (rec.active) count += 1;
    }
    return count;
  }

  get totalCount(): number {
    return this.records.size;
  }

  static extractMetadata(req: { headers: Record<string, unknown>; ip?: string }): CallerMetadata {
    const rawSys = req.headers['x-system-id'];
    const systemLabel =
      typeof rawSys === 'string' && rawSys.trim()
        ? sanitizeText(rawSys.trim(), 80).replace(/[^a-zA-Z0-9._:-]/g, '')
        : 'multi-system';
    const ip = normalizeIp(req.ip);
    return { systemLabel: systemLabel || 'multi-system', ip };
  }

  recordAudit(event: Omit<ApiAuditEvent, 'id' | 'at'>): void {
    const entry: ApiAuditEvent = {
      id: crypto.randomUUID(),
      at: new Date().toISOString(),
      ...event,
    };
    this.auditEvents.unshift(entry);
    if (this.auditEvents.length > 50) {
      this.auditEvents.length = 50;
    }
    void this.supabase.insertAuditEvent(entry);
  }

  getRecentAuditEvents(): ApiAuditEvent[] {
    return [...this.auditEvents];
  }

  private findRecordByKey(providedKey: string): StoredKeyRecord | undefined {
    const candidateHash = hashKey(providedKey);
    for (const rec of this.records.values()) {
      if (safeEqualHex(rec.keyHash, candidateHash)) {
        return rec;
      }
    }
    return undefined;
  }

  check(
    providedKey: string,
    meta: CallerMetadata,
    options: { consumeDaily?: boolean } = {}
  ): KeyCheckResult {
    const rec = this.findRecordByKey(providedKey);
    if (!rec) {
      this.recordAudit({
        event: 'invalid_key',
        clientName: 'Haijulikani',
        maskedKey: maskKey(providedKey),
        ip: meta.ip,
        systemId: meta.systemLabel,
        detail: 'Funguo isiyo sahihi ilijaribiwa.',
      });
      return { status: 'unknown_key' };
    }

    if (!rec.active) {
      rec.blockedAttempts += 1;
      this.schedulePersist(rec.id);
      this.recordAudit({
        event: 'blocked_revoked',
        clientName: rec.clientName,
        maskedKey: rec.maskedKey,
        ip: meta.ip,
        systemId: meta.systemLabel,
        detail: 'Funguo iliyositishwa ilijaribiwa kutumika.',
      });
      return { status: 'revoked', keyId: rec.id, clientName: rec.clientName, maskedKey: rec.maskedKey };
    }

    const rolledOver = this.normalizeDailyWindow(rec);
    const consumeDaily = options.consumeDaily !== false;

    if (consumeDaily && rec.dailyLimit > 0 && rec.dailyUsed >= rec.dailyLimit) {
      rec.blockedAttempts += 1;
      this.schedulePersist(rec.id);
      this.recordAudit({
        event: 'daily_limit_reached',
        clientName: rec.clientName,
        maskedKey: rec.maskedKey,
        ip: meta.ip,
        systemId: meta.systemLabel,
        detail: `Kikomo cha leo (${rec.dailyUsed}/${rec.dailyLimit}) kimefikiwa.`,
      });
      return {
        status: 'daily_limit_reached',
        keyId: rec.id,
        clientName: rec.clientName,
        maskedKey: rec.maskedKey,
        dailyLimit: rec.dailyLimit,
        dailyUsed: rec.dailyUsed,
        dailyDate: rec.dailyDate,
      };
    }

    if (consumeDaily) {
      rec.dailyUsed += 1;
      rec.requestCount += 1;
      rec.lastSeenAt = Date.now();
      this.schedulePersist(rec.id);
    } else if (rolledOver) {
      this.schedulePersist(rec.id);
    }

    const dailyRemaining =
      rec.dailyLimit === 0 ? null : Math.max(0, rec.dailyLimit - rec.dailyUsed);

    return {
      status: 'ok',
      keyId: rec.id,
      clientName: rec.clientName,
      maskedKey: rec.maskedKey,
      systemLabel: meta.systemLabel,
      dailyLimit: rec.dailyLimit,
      dailyUsed: rec.dailyUsed,
      dailyRemaining,
      dailyDate: rec.dailyDate,
    };
  }

  markLookupSuccess(keyId: string): void {
    const rec = this.records.get(keyId);
    if (!rec) return;
    rec.successCount += 1;
    this.schedulePersist(rec.id);
  }

  async createDashboardKey(input: {
    clientName: string;
    dailyLimit?: number;
  }): Promise<{ rawKey: string; item: PublicApiKeyView }> {
    await this.ensureLoaded();
    const clientName = sanitizeText(input.clientName, 80);
    if (!clientName) {
      throw new Error('Weka jina la mteja au mfumo.');
    }

    const dailyLimit = sanitizeDailyLimit(input.dailyLimit, 100);
    const rawSecret = crypto.randomBytes(24).toString('hex');
    const rawKey = `nida_live_${rawSecret}`;
    const id = crypto.randomUUID();
    const today = getTodayEatDate();

    const record: StoredKeyRecord = {
      id,
      keyHash: hashKey(rawKey),
      maskedKey: maskKey(rawKey),
      clientName,
      dailyLimit,
      dailyUsed: 0,
      dailyDate: today,
      active: true,
      source: 'dashboard',
      createdAt: Date.now(),
      requestCount: 0,
      successCount: 0,
      blockedAttempts: 0,
    };

    this.records.set(id, record);
    await this.flushKey(id);
    return { rawKey, item: this.toPublicView(record) };
  }

  listPublicKeys(): PublicApiKeyView[] {
    const today = getTodayEatDate();
    return Array.from(this.records.values())
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((r) => {
        if (this.normalizeDailyWindow(r, today)) {
          this.schedulePersist(r.id);
        }
        return this.toPublicView(r);
      });
  }

  async updateKey(
    id: string,
    opts: { clientName?: string; dailyLimit?: number; active?: boolean }
  ): Promise<PublicApiKeyView | null> {
    await this.ensureLoaded();
    const rec = this.records.get(id);
    if (!rec) return null;
    this.normalizeDailyWindow(rec);

    if (typeof opts.clientName === 'string' && rec.source === 'dashboard') {
      const cleanName = sanitizeText(opts.clientName, 80);
      if (cleanName) rec.clientName = cleanName;
    }

    if (opts.dailyLimit !== undefined) {
      const nextLimit = sanitizeDailyLimit(opts.dailyLimit, rec.dailyLimit);
      rec.dailyLimit = nextLimit;
      this.recordAudit({
        event: 'limit_updated',
        clientName: rec.clientName,
        maskedKey: rec.maskedKey,
        ip: 'admin',
        systemId: 'dashboard',
        detail:
          nextLimit === 0
            ? 'Kikomo cha siku kimewekwa kuwa bila kikomo.'
            : `Kikomo cha siku kimebadilishwa kuwa maombi ${nextLimit}/siku.`,
      });
    }

    if (typeof opts.active === 'boolean') {
      rec.active = opts.active;
    }

    await this.flushKey(id);
    return this.toPublicView(rec);
  }

  async resetDailyUsage(id: string): Promise<PublicApiKeyView | null> {
    await this.ensureLoaded();
    const rec = this.records.get(id);
    if (!rec) return null;
    rec.dailyDate = getTodayEatDate();
    rec.dailyUsed = 0;
    await this.flushKey(id);
    return this.toPublicView(rec);
  }

  async rotateKey(id: string): Promise<{ rawKey: string; item: PublicApiKeyView } | null> {
    await this.ensureLoaded();
    const rec = this.records.get(id);
    if (!rec || rec.source !== 'dashboard') return null;

    const rawKey = `nida_live_${crypto.randomBytes(24).toString('hex')}`;
    rec.keyHash = hashKey(rawKey);
    rec.maskedKey = maskKey(rawKey);
    await this.flushKey(id);

    this.recordAudit({
      event: 'key_rotated',
      clientName: rec.clientName,
      maskedKey: rec.maskedKey,
      ip: 'admin',
      systemId: 'dashboard',
      detail: 'Funguo mpya (secret) imetolewa kwa mteja huyu.',
    });

    return { rawKey, item: this.toPublicView(rec) };
  }

  async toggleActive(id: string): Promise<PublicApiKeyView | null> {
    await this.ensureLoaded();
    const rec = this.records.get(id);
    if (!rec) return null;
    rec.active = !rec.active;
    await this.flushKey(id);
    return this.toPublicView(rec);
  }

  async deleteKey(id: string): Promise<{ deleted: boolean; reason?: string }> {
    await this.ensureLoaded();
    const rec = this.records.get(id);
    if (!rec) return { deleted: false, reason: 'Funguo haikupatikana.' };
    if (rec.source === 'env') {
      return {
        deleted: false,
        reason: 'Funguo za environment variables haziwezi kufutwa hapa — zima (Sitisha) badala yake.',
      };
    }
    this.records.delete(id);
    this.dirtyRemoteIds.delete(id);
    this.persistNowLocal();
    await this.supabase.deleteKey(id);
    return { deleted: true };
  }

  private toPublicView(rec: StoredKeyRecord): PublicApiKeyView {
    const dailyRemaining =
      rec.dailyLimit === 0 ? null : Math.max(0, rec.dailyLimit - rec.dailyUsed);
    return {
      id: rec.id,
      maskedKey: rec.maskedKey,
      clientName: rec.clientName,
      dailyLimit: rec.dailyLimit,
      dailyUsed: rec.dailyUsed,
      dailyRemaining,
      dailyDate: rec.dailyDate || getTodayEatDate(),
      active: rec.active,
      source: rec.source,
      createdAt: rec.createdAt,
      lastSeenAt: rec.lastSeenAt || null,
      requestCount: rec.requestCount,
      successCount: rec.successCount,
      blockedAttempts: rec.blockedAttempts,
    };
  }
}
