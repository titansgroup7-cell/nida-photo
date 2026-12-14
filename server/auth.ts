import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DATA_DIR = path.resolve(__dirname, 'data');
const AUTH_STORE_PATH = path.resolve(DATA_DIR, 'auth-store.json');

interface ScryptHashRecord {
  salt: Buffer;
  hash: Buffer;
}

interface AppSession {
  tokenHash: Buffer;
  createdAt: number;
  lastSeenAt: number;
}

interface PersistedAuthStore {
  version: 1;
  claimedPassword: { salt: string; hash: string } | null;
  sessions: Array<{
    id: string;
    tokenHash: string;
    createdAt: number;
    lastSeenAt: number;
  }>;
}

const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days sliding TTL
const MAX_ACTIVE_SESSIONS = 100;
const TOUCH_PERSIST_INTERVAL_MS = 60 * 1000;

const activeSessions = new Map<string, AppSession>();
let claimedPasswordRecord: ScryptHashRecord | null = null;
let lastPersistedAt = 0;

function persistAuthStoreSync(): void {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const now = Date.now();
    const validEntries = Array.from(activeSessions.entries())
      .filter(([, sess]) => now - sess.lastSeenAt <= SESSION_TTL_MS)
      .sort((a, b) => b[1].lastSeenAt - a[1].lastSeenAt)
      .slice(0, MAX_ACTIVE_SESSIONS);

    const payload: PersistedAuthStore = {
      version: 1,
      claimedPassword: claimedPasswordRecord
        ? {
            salt: claimedPasswordRecord.salt.toString('base64'),
            hash: claimedPasswordRecord.hash.toString('base64'),
          }
        : null,
      sessions: validEntries.map(([id, sess]) => ({
        id,
        tokenHash: sess.tokenHash.toString('base64'),
        createdAt: sess.createdAt,
        lastSeenAt: sess.lastSeenAt,
      })),
    };

    const tmpPath = `${AUTH_STORE_PATH}.${process.pid}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(payload), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, AUTH_STORE_PATH);
    lastPersistedAt = now;
  } catch {
    // ignore disk persistence failures in read-only environments
  }
}

function loadAuthStoreSync(): void {
  try {
    if (!fs.existsSync(AUTH_STORE_PATH)) return;
    const raw = fs.readFileSync(AUTH_STORE_PATH, 'utf8');
    if (!raw.trim()) return;
    const parsed = JSON.parse(raw) as Partial<PersistedAuthStore>;

    if (
      parsed.claimedPassword &&
      typeof parsed.claimedPassword.salt === 'string' &&
      typeof parsed.claimedPassword.hash === 'string'
    ) {
      const salt = Buffer.from(parsed.claimedPassword.salt, 'base64');
      const hash = Buffer.from(parsed.claimedPassword.hash, 'base64');
      if (salt.length >= 8 && hash.length >= 32) {
        claimedPasswordRecord = { salt, hash };
      }
    }

    if (Array.isArray(parsed.sessions)) {
      const now = Date.now();
      for (const item of parsed.sessions) {
        if (
          item &&
          typeof item.id === 'string' &&
          typeof item.tokenHash === 'string' &&
          typeof item.createdAt === 'number' &&
          typeof item.lastSeenAt === 'number' &&
          now - item.lastSeenAt <= SESSION_TTL_MS
        ) {
          const tokenHash = Buffer.from(item.tokenHash, 'base64');
          if (tokenHash.length === 32) {
            activeSessions.set(item.id, {
              tokenHash,
              createdAt: item.createdAt,
              lastSeenAt: item.lastSeenAt,
            });
          }
        }
      }
    }
  } catch {
    // ignore corrupt auth store and start cleanly
  }
}

loadAuthStoreSync();

// Clean up expired sessions periodically
setInterval(() => {
  const now = Date.now();
  let removed = false;
  for (const [id, sess] of activeSessions.entries()) {
    if (now - sess.lastSeenAt > SESSION_TTL_MS) {
      activeSessions.delete(id);
      removed = true;
    }
  }
  if (removed) {
    persistAuthStoreSync();
  }
}, 10 * 60 * 1000).unref();

function hashPasswordScrypt(password: string, salt?: Buffer): ScryptHashRecord {
  const actualSalt = salt ?? crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, actualSalt, 64);
  return { salt: actualSalt, hash };
}

function safeCompareText(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

export type AuthMode = 'env' | 'claimed' | 'needs_setup';

export function getAuthMode(): AuthMode {
  if (process.env.APP_LOGIN_PASSWORD?.trim()) {
    return 'env';
  }
  if (claimedPasswordRecord) {
    return 'claimed';
  }
  return 'needs_setup';
}

export function claimInitialPassword(password: string): { ok: boolean; error?: string } {
  if (getAuthMode() !== 'needs_setup') {
    return { ok: false, error: 'Nenosiri tayari limeshawekwa.' };
  }
  const trimmed = password.trim();
  if (trimmed.length < 4 || trimmed.length > 128) {
    return { ok: false, error: 'Nenosiri lazima liwe na herufi kati ya 4 na 128.' };
  }
  claimedPasswordRecord = hashPasswordScrypt(trimmed);
  persistAuthStoreSync();
  return { ok: true };
}

export function verifyLoginPassword(password: string): boolean {
  if (typeof password !== 'string' || !password) return false;

  const envPassword = process.env.APP_LOGIN_PASSWORD?.trim();
  if (envPassword) {
    return safeCompareText(password, envPassword);
  }

  if (claimedPasswordRecord) {
    const candidate = hashPasswordScrypt(password, claimedPasswordRecord.salt);
    return (
      candidate.hash.length === claimedPasswordRecord.hash.length &&
      crypto.timingSafeEqual(candidate.hash, claimedPasswordRecord.hash)
    );
  }

  return false;
}

export function createAppSession(): string {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest();
  const id = tokenHash.toString('hex');
  const now = Date.now();
  activeSessions.set(id, { tokenHash, createdAt: now, lastSeenAt: now });
  if (activeSessions.size > MAX_ACTIVE_SESSIONS) {
    const oldest = Array.from(activeSessions.entries()).sort((a, b) => a[1].lastSeenAt - b[1].lastSeenAt)[0];
    if (oldest) activeSessions.delete(oldest[0]);
  }
  persistAuthStoreSync();
  return rawToken;
}

export function verifyAppSessionToken(token: string | undefined): boolean {
  if (!token || typeof token !== 'string') return false;
  const candidateHash = crypto.createHash('sha256').update(token.trim()).digest();
  const id = candidateHash.toString('hex');
  const session = activeSessions.get(id);
  if (!session) return false;
  const now = Date.now();
  if (now - session.lastSeenAt > SESSION_TTL_MS) {
    activeSessions.delete(id);
    persistAuthStoreSync();
    return false;
  }
  if (!crypto.timingSafeEqual(candidateHash, session.tokenHash)) {
    return false;
  }
  session.lastSeenAt = now;
  if (now - lastPersistedAt > TOUCH_PERSIST_INTERVAL_MS) {
    persistAuthStoreSync();
  }
  return true;
}

export function revokeAppSessionToken(token: string | undefined): void {
  if (!token || typeof token !== 'string') return;
  const id = crypto.createHash('sha256').update(token.trim()).digest('hex');
  if (activeSessions.delete(id)) {
    persistAuthStoreSync();
  }
}
