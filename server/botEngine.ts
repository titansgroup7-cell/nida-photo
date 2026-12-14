import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium, type Browser, type BrowserContext, type Locator, type Page } from 'playwright';

const __botFilename = fileURLToPath(import.meta.url);
const __botDirname = path.dirname(__botFilename);
const PORTAL_DATA_DIR = path.resolve(__botDirname, 'data');
const PORTAL_AUTH_PATH = path.resolve(PORTAL_DATA_DIR, 'portal-auth.json');
const ASSET_CACHE_DIR = path.resolve(PORTAL_DATA_DIR, 'asset-cache');
import {
  attachNetworkPhotoInterceptor,
  extractCleanPngPhotos,
  extractPhotoFromDirectPayload,
  snapshotPreSubmitMedia,
  type ExtractedPhoto,
  type LearnedNidaApiTrigger,
  type NetworkPhotoInterceptor,
} from './photoExtractor.ts';
import {
  hashSessionToken,
  sanitizeText,
  validateExternalUrl,
  verifySessionToken,
} from './security.ts';
import { drivePageWithAiBackupRobot, isAiBackupRobotEnabled } from './aiFallbackBot.ts';

export type { ExtractedPhoto };

export interface SelectorOverrides {
  username?: string;
  password?: string;
  signInButton?: string;
  updateProfileButton?: string;
  nidaInput?: string;
  submitNidaButton?: string;
}

export interface StepLog {
  id: string;
  timestamp: string;
  step: string;
  status: 'info' | 'success' | 'warning' | 'error';
  detail: string;
}

export interface BotRunResult {
  sessionId: string;
  sessionToken?: string;
  stage:
    | 'awaiting_nida'
    | 'login_failed'
    | 'update_profile_not_found'
    | 'nida_input_not_found'
    | 'completed'
    | 'error';
  message: string;
  currentUrl: string;
  pageTitle: string;
  nidaFieldFound: boolean;
  nidaFieldLabel: string;
  detectedInputs: string[];
  screenshotBase64: string;
  durationMs?: number;
  steps: StepLog[];
  outcomeDetails?: {
    outcomeStatus?: 'success' | 'warning' | 'error';
    httpStatus: number | null;
    responseSummary: string;
    pageAlerts: string[];
    pageHeadings?: string[];
    pageTextExcerpt: string;
    sanitizedHtml?: string;
    extractedPhotos?: ExtractedPhoto[];
  };
}

interface BotSession {
  id: string;
  tokenHash: Buffer;
  context: BrowserContext;
  page: Page;
  createdAt: number;
  lastActivityAt: number;
  selectors: SelectorOverrides;
  detectedNidaSelector: string | null;
  steps: StepLog[];
}

interface CachedAsset {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
  cachedAt: number;
}

const sessions = new Map<string, BotSession>();
const staticAssetCache = new Map<string, CachedAsset>();
const globalValidatedHostCache = new Map<string, { allowed: boolean; checkedAt: number }>();

const MAX_SESSIONS = 5;
const SESSION_TTL_MS = 10 * 60 * 1000; // 10 minutes
const ASSET_CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours for normal static assets
const IMMUTABLE_ASSET_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days for content-hashed JS/CSS bundles
const HOST_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const MAX_CACHED_ASSETS = 200;
const MAX_DISK_CACHED_ASSETS = 60;
const MAX_CACHED_ASSET_BYTES = 25 * 1024 * 1024; // 25MB max safety guard

const BLOCKED_TRACKER_HOST_RE =
  /(?:^|\.)(?:google-analytics\.com|googletagmanager\.com|doubleclick\.net|googlesyndication\.com|facebook\.net|connect\.facebook\.net|hotjar\.com|mixpanel\.com|segment\.io|sentry\.io|clarity\.ms|fonts\.googleapis\.com|fonts\.gstatic\.com)$/i;

let sharedBrowser: Browser | null = null;
let browserLaunchPromise: Promise<Browser> | null = null;

function resolveChromiumExecutable(): string | undefined {
  try {
    const defaultPath = chromium.executablePath();
    if (defaultPath && fs.existsSync(defaultPath)) {
      return defaultPath;
    }
  } catch {
    // ignore and check fallback paths
  }

  const fallbacks = [
    '/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell',
    '/ms-playwright/chromium-1247/chrome-linux64/chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
  ];
  for (const candidate of fallbacks) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

async function getSharedBrowser(): Promise<Browser> {
  if (sharedBrowser && sharedBrowser.isConnected()) {
    return sharedBrowser;
  }
  if (!browserLaunchPromise) {
    const executablePath = resolveChromiumExecutable();
    browserLaunchPromise = chromium
      .launch({
        headless: true,
        timeout: 25_000,
        ...(executablePath ? { executablePath } : {}),
        args: [
          '--no-sandbox',
          '--disable-setuid-sandbox',
          '--disable-dev-shm-usage',
          '--disable-extensions',
          '--disable-background-networking',
          '--disable-background-timer-throttling',
          '--disable-renderer-backgrounding',
          '--disable-backgrounding-occluded-windows',
          '--disable-ipc-flooding-protection',
          '--disable-sync',
          '--metrics-recording-only',
          '--mute-audio',
          '--no-first-run',
          '--disable-default-apps',
          '--disable-gpu',
        ],
      })
      .then((b) => {
        sharedBrowser = b;
        b.on('disconnected', () => {
          if (sharedBrowser === b) {
            sharedBrowser = null;
          }
          // Immediately clear orphaned warm contexts and respawn parked 24/7 session
          while (warmPool.length > 0) {
            const dead = warmPool.pop();
            if (dead) void safeCloseContext(dead.context, 1_000);
          }
          warmResetInFlightPromise = null;
          if (lastWarmParams && !shuttingDown) {
            consecutiveWarmFailures = 0;
            setImmediate(() => {
              if (lastWarmParams && !shuttingDown) {
                prewarmNidaBot(lastWarmParams);
              }
            });
          }
        });
        browserLaunchPromise = null;
        return b;
      })
      .catch((err) => {
        browserLaunchPromise = null;
        throw err;
      });
  }
  return browserLaunchPromise;
}

async function safeCloseContext(context: BrowserContext | null | undefined, timeoutMs = 4_000): Promise<void> {
  if (!context) return;
  try {
    await Promise.race([
      context.close().catch(() => {}),
      new Promise<void>((resolve) => {
        const t = setTimeout(resolve, timeoutMs);
        t.unref?.();
      }),
    ]);
  } catch {
    // ignore cleanup error
  }
}

function withSoftTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  return Promise.race([
    promise,
    new Promise<T>((resolve) => {
      const t = setTimeout(() => resolve(fallback), ms);
      t.unref?.();
    }),
  ]);
}

// Reap idle browser sessions, stale caches, and keep parked NIDA pages alive 24/7 every 45 seconds
setInterval(() => {
  const now = Date.now();
  for (const [id, session] of sessions.entries()) {
    if (now - session.lastActivityAt > SESSION_TTL_MS) {
      void closeSessionById(id);
    }
  }
  for (const [key, entry] of staticAssetCache.entries()) {
    if (now - entry.cachedAt > ASSET_CACHE_TTL_MS) {
      staticAssetCache.delete(key);
    }
  }
  for (const [host, entry] of globalValidatedHostCache.entries()) {
    if (now - entry.checkedAt > HOST_CACHE_TTL_MS) {
      globalValidatedHostCache.delete(host);
    }
  }
  void maintainWarmParkedKeepalive(now);
}, 45_000).unref();

function makeLog(step: string, status: StepLog['status'], detail: string): StepLog {
  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    step,
    status,
    detail: sanitizeText(detail, 400),
  };
}

async function closeSessionById(id: string): Promise<void> {
  const session = sessions.get(id);
  if (!session) return;
  sessions.delete(id);
  await safeCloseContext(session.context);
}

export async function cancelSession(sessionId: string, providedToken: string | undefined): Promise<boolean> {
  const session = sessions.get(sessionId);
  if (!session) return false;
  if (!verifySessionToken(providedToken, session.tokenHash)) {
    throw new Error('Unauthorized session token.');
  }
  await closeSessionById(sessionId);
  return true;
}

async function captureScreenshot(page: Page, fullPage = false): Promise<string> {
  try {
    const buffer = await page.screenshot({ type: 'jpeg', quality: fullPage ? 84 : 78, fullPage });
    return `data:image/jpeg;base64,${buffer.toString('base64')}`;
  } catch {
    return '';
  }
}

function isImmutableHashedAsset(reqUrl: string): boolean {
  try {
    const pathname = new URL(reqUrl).pathname;
    return /\.[a-f0-9]{10,}\.(?:js|mjs|css|woff2?|png|jpg|jpeg|svg|webp)$/i.test(pathname);
  } catch {
    return false;
  }
}

function getAssetTtlMs(reqUrl: string): number {
  return isImmutableHashedAsset(reqUrl) ? IMMUTABLE_ASSET_TTL_MS : ASSET_CACHE_TTL_MS;
}

function getCachedStaticAsset(reqUrl: string): CachedAsset | null {
  const now = Date.now();
  const ttl = getAssetTtlMs(reqUrl);
  const mem = staticAssetCache.get(reqUrl);
  if (mem) {
    if (now - mem.cachedAt < ttl) return mem;
    staticAssetCache.delete(reqUrl);
  }

  try {
    const hash = crypto.createHash('sha256').update(reqUrl).digest('hex');
    const metaPath = path.join(ASSET_CACHE_DIR, `${hash}.meta.json`);
    const binPath = path.join(ASSET_CACHE_DIR, `${hash}.bin`);
    if (!fs.existsSync(metaPath) || !fs.existsSync(binPath)) return null;
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as {
      url?: string;
      status?: number;
      headers?: Record<string, string>;
      cachedAt?: number;
    };
    if (
      meta.url !== reqUrl ||
      typeof meta.status !== 'number' ||
      typeof meta.cachedAt !== 'number' ||
      now - meta.cachedAt >= ttl
    ) {
      return null;
    }
    const body = fs.readFileSync(binPath);
    if (!body || body.byteLength === 0 || body.byteLength > MAX_CACHED_ASSET_BYTES) return null;
    const entry: CachedAsset = {
      status: meta.status,
      headers: meta.headers || {},
      body,
      cachedAt: meta.cachedAt,
    };
    if (staticAssetCache.size >= MAX_CACHED_ASSETS) {
      const firstKey = staticAssetCache.keys().next().value;
      if (firstKey) staticAssetCache.delete(firstKey);
    }
    staticAssetCache.set(reqUrl, entry);
    return entry;
  } catch {
    return null;
  }
}

function saveCachedStaticAsset(reqUrl: string, entry: CachedAsset): void {
  if (staticAssetCache.size >= MAX_CACHED_ASSETS) {
    const firstKey = staticAssetCache.keys().next().value;
    if (firstKey) staticAssetCache.delete(firstKey);
  }
  staticAssetCache.set(reqUrl, entry);

  try {
    fs.mkdirSync(ASSET_CACHE_DIR, { recursive: true });
    const hash = crypto.createHash('sha256').update(reqUrl).digest('hex');
    const metaPath = path.join(ASSET_CACHE_DIR, `${hash}.meta.json`);
    const binPath = path.join(ASSET_CACHE_DIR, `${hash}.bin`);
    const tmpBin = `${binPath}.${process.pid}.tmp`;
    const tmpMeta = `${metaPath}.${process.pid}.tmp`;
    fs.writeFileSync(tmpBin, entry.body);
    fs.renameSync(tmpBin, binPath);
    fs.writeFileSync(
      tmpMeta,
      JSON.stringify({
        url: reqUrl,
        status: entry.status,
        headers: entry.headers,
        cachedAt: entry.cachedAt,
      }),
      'utf8'
    );
    fs.renameSync(tmpMeta, metaPath);

    // Opportunistically bound disk cache count
    const metaFiles = fs.readdirSync(ASSET_CACHE_DIR).filter((f) => f.endsWith('.meta.json'));
    if (metaFiles.length > MAX_DISK_CACHED_ASSETS) {
      const sorted = metaFiles
        .map((f) => ({
          name: f,
          mtime: fs.statSync(path.join(ASSET_CACHE_DIR, f)).mtimeMs,
        }))
        .sort((a, b) => a.mtime - b.mtime);
      for (let i = 0; i < sorted.length - MAX_DISK_CACHED_ASSETS; i++) {
        const base = sorted[i].name.replace(/\.meta\.json$/, '');
        fs.rmSync(path.join(ASSET_CACHE_DIR, `${base}.meta.json`), { force: true });
        fs.rmSync(path.join(ASSET_CACHE_DIR, `${base}.bin`), { force: true });
      }
    }
  } catch {
    // ignore disk cache write errors
  }
}

function isCacheableStaticAssetUrl(urlObj: URL, resourceType: string): boolean {
  const lowerPath = urlObj.pathname.toLowerCase();
  const lowerSearch = urlObj.search.toLowerCase();
  if (lowerSearch && /(?:nida|nin|token|auth|session|sig|signature|expires|id=|user)/i.test(lowerSearch)) {
    return false;
  }
  if (resourceType === 'script' || resourceType === 'stylesheet') {
    return /\.(?:js|mjs|css)$/i.test(lowerPath);
  }
  if (resourceType === 'image') {
    if (/\/dms\/|photo|avatar|portrait|focal|nida|person|user|member|captcha|passport|biometric/.test(lowerPath)) {
      return false;
    }
    return /\.(?:png|jpg|jpeg|svg|webp|ico)$/i.test(lowerPath);
  }
  return false;
}

async function attachSsrfRouteGuardAndSpeedCache(context: BrowserContext, initialOriginHost: string): Promise<void> {
  const initialHostLower = initialOriginHost.toLowerCase();
  globalValidatedHostCache.set(initialHostLower, { allowed: true, checkedAt: Date.now() });

  await context.route('**/*', async (route) => {
    try {
      const req = route.request();
      const reqUrl = req.url();
      if (reqUrl.startsWith('data:') || reqUrl.startsWith('blob:')) {
        await route.continue().catch(() => {});
        return;
      }

      const resourceType = req.resourceType();
      if (resourceType === 'font' || resourceType === 'media') {
        await route.abort('blockedbyclient').catch(() => {});
        return;
      }

      let parsed: URL;
      try {
        parsed = new URL(reqUrl);
      } catch {
        await route.abort('blockedbyclient').catch(() => {});
        return;
      }

      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        await route.abort('blockedbyclient').catch(() => {});
        return;
      }

      const hostKey = parsed.hostname.toLowerCase();
      if (BLOCKED_TRACKER_HOST_RE.test(hostKey)) {
        await route.abort('blockedbyclient').catch(() => {});
        return;
      }

      const now = Date.now();
      const cachedHost = globalValidatedHostCache.get(hostKey);
      let allowed =
        cachedHost && now - cachedHost.checkedAt < HOST_CACHE_TTL_MS ? cachedHost.allowed : undefined;

      if (allowed === undefined) {
        try {
          await validateExternalUrl(`${parsed.protocol}//${parsed.host}/`, {
            enforceHostAllowlist: false,
          });
          allowed = true;
        } catch {
          allowed = false;
        }
        if (globalValidatedHostCache.size >= 250) {
          const firstKey = globalValidatedHostCache.keys().next().value;
          if (firstKey) globalValidatedHostCache.delete(firstKey);
        }
        globalValidatedHostCache.set(hostKey, { allowed, checkedAt: now });
      }

      if (!allowed) {
        await route.abort('blockedbyclient').catch(() => {});
        return;
      }

      if (req.method() === 'GET' && isCacheableStaticAssetUrl(parsed, resourceType)) {
        const cached = getCachedStaticAsset(reqUrl);
        if (cached) {
          await route
            .fulfill({
              status: cached.status,
              headers: cached.headers,
              body: cached.body,
            })
            .catch(() => {});
          return;
        }
      }

      await route.continue().catch(() => {});
    } catch {
      await route.abort().catch(() => {});
    }
  });

  // Passive non-blocking static asset cache: lets Chromium stream natively on cold boot
  // (never stalls/times out on route.fetch) and caches JS/CSS/icons in RAM & on disk.
  context.on('response', async (res) => {
    try {
      const req = res.request();
      if (req.method() !== 'GET' || res.status() !== 200) return;
      const reqUrl = req.url();
      if (reqUrl.startsWith('data:') || reqUrl.startsWith('blob:')) return;

      const rt = req.resourceType();
      let parsed: URL;
      try {
        parsed = new URL(reqUrl);
      } catch {
        return;
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
      if (!isCacheableStaticAssetUrl(parsed, rt)) return;

      const hostKey = parsed.hostname.toLowerCase();
      if (BLOCKED_TRACKER_HOST_RE.test(hostKey)) return;
      const cachedHost = globalValidatedHostCache.get(hostKey);
      if (!cachedHost?.allowed) return;

      const existing = getCachedStaticAsset(reqUrl);
      if (existing) return;

      const rawHeaders = res.headers();
      if (rawHeaders['set-cookie']) return;

      const body = await res.body().catch(() => null);
      if (!body || body.byteLength === 0 || body.byteLength > MAX_CACHED_ASSET_BYTES) return;

      const cleanHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(rawHeaders)) {
        const lower = k.toLowerCase();
        if (
          lower !== 'content-encoding' &&
          lower !== 'content-length' &&
          lower !== 'transfer-encoding'
        ) {
          cleanHeaders[k] = v;
        }
      }
      saveCachedStaticAsset(reqUrl, {
        status: res.status(),
        headers: cleanHeaders,
        body,
        cachedAt: Date.now(),
      });
    } catch {
      // ignore passive cache error
    }
  });
}

async function findVisibleLocator(page: Page, candidates: string[]): Promise<Locator | null> {
  for (const selector of candidates) {
    if (!selector) continue;
    try {
      const loc = page.locator(selector).first();
      if ((await loc.count()) > 0 && (await loc.isVisible())) {
        return loc;
      }
    } catch {
      // try next candidate
    }
  }
  return null;
}

function buildNidaFormatVariants(raw: string, preferCompactFirst = false): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const digits = trimmed.replace(/\D/g, '');
  const variants: string[] = [];

  if (digits.length === 20) {
    const dashed = `${digits.slice(0, 8)}-${digits.slice(8, 13)}-${digits.slice(13, 18)}-${digits.slice(18, 20)}`;
    if (preferCompactFirst) {
      variants.push(digits, dashed);
    } else {
      variants.push(trimmed);
      if (!variants.includes(dashed)) variants.push(dashed);
      if (!variants.includes(digits)) variants.push(digits);
    }
  } else {
    variants.push(trimmed);
  }
  return Array.from(new Set(variants)).slice(0, 2);
}

function sanitizePortalOutcomeMessage(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  // Never surface raw JSON objects/arrays or HTML fragments as error copy
  if (trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.startsWith('<')) return '';
  // Ignore generic non-error section headings from portal forms
  if (
    /^(?:update\s*profile|general\s*information|personal\s*information|employer\s*portal|profile\s*update|member\s*details|home|dashboard|profile|account)$/i.test(
      trimmed
    )
  ) {
    return '';
  }
  return sanitizeText(trimmed, 360);
}

/** Extremely reliable NIDA / form field filler – never fails silently */
async function fillNidaInputSmartly(
  locator: Locator,
  value: string,
  opts: { pressEnterAfter?: boolean } = {}
): Promise<{ ok: boolean; finalValue: string }> {
  const maxLength = await locator
    .evaluate((el) => Number((el as HTMLInputElement).maxLength || 0))
    .catch(() => 0);

  let target = value.trim();
  const digitsOnly = target.replace(/\D/g, '');
  // If portal enforces maxlength=20 on a 20-digit dashed NIDA, compact automatically so nothing gets truncated
  if (maxLength === 20 && target.length > 20 && digitsOnly.length === 20) {
    target = digitsOnly;
  }

  const matchesTarget = (actual: string): boolean => {
    const cleanActual = actual.replace(/\s/g, '');
    const cleanTarget = target.replace(/\s/g, '');
    if (cleanActual === cleanTarget) return true;
    const actualDigits = cleanActual.replace(/\D/g, '');
    if (digitsOnly.length >= 10 && actualDigits === digitsOnly) return true;
    return false;
  };

  // Strategy 1: Ultra-fast 2-CDP fill + verify + reactive events
  try {
    await locator.fill(target, { timeout: 2_000 });
    const verified = await locator
      .evaluate((el, v) => {
        const input = el as HTMLInputElement;
        if (input.value !== v) {
          const nativeSetter = Object.getOwnPropertyDescriptor(
            window.HTMLInputElement.prototype,
            'value'
          )?.set;
          if (nativeSetter) nativeSetter.call(input, v);
          else input.value = v;
        }
        input.dispatchEvent(new Event('input', { bubbles: true }));
        input.dispatchEvent(new Event('change', { bubbles: true }));
        input.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true }));
        return input.value || '';
      }, target)
      .catch(() => '');
    if (matchesTarget(verified)) {
      if (opts.pressEnterAfter) await locator.press('Enter').catch(() => {});
      return { ok: true, finalValue: verified };
    }
  } catch {
    // continue to Strategy 2
  }

  let current = (await locator.inputValue().catch(() => '')) || '';
  if (matchesTarget(current)) {
    if (opts.pressEnterAfter) await locator.press('Enter').catch(() => {});
    return { ok: true, finalValue: current };
  }

  // Strategy 2: character-by-character typing for masked Angular/React inputs
  try {
    await locator.click({ clickCount: 3, timeout: 1_800 }).catch(() => {});
    await locator.press('Control+a').catch(() => {});
    await locator.press('Backspace').catch(() => {});
    await locator.type(target, { delay: 4 });
    await locator.evaluate((el, v) => {
      const input = el as HTMLInputElement;
      if (!input.value) input.value = v;
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }, target);
    await locator.blur().catch(() => {});
  } catch {
    // continue to Strategy 3
  }

  current = (await locator.inputValue().catch(() => '')) || '';
  if (matchesTarget(current)) {
    if (opts.pressEnterAfter) await locator.press('Enter').catch(() => {});
    return { ok: true, finalValue: current };
  }

  // Strategy 3: native property descriptor setter (last resort)
  try {
    await locator.evaluate((el, v) => {
      const input = el as HTMLInputElement;
      const nativeSetter = Object.getOwnPropertyDescriptor(
        window.HTMLInputElement.prototype,
        'value'
      )?.set;
      if (nativeSetter) {
        nativeSetter.call(input, v);
      } else {
        input.value = v;
      }
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
      input.dispatchEvent(new Event('blur', { bubbles: true }));
    }, target);
  } catch {
    // ignore
  }

  current = (await locator.inputValue().catch(() => '')) || '';
  const ok = matchesTarget(current);
  if (ok && opts.pressEnterAfter) await locator.press('Enter').catch(() => {});
  return { ok, finalValue: current };
}

async function findSmartUsernameInput(page: Page, customSelector?: string): Promise<Locator | null> {
  if (customSelector?.trim()) {
    const custom = await findVisibleLocator(page, [customSelector.trim()]);
    if (custom) return custom;
  }

  const prioritized = await findVisibleLocator(page, [
    'input[autocomplete="username"]',
    'input[name*="user" i]',
    'input[id*="user" i]',
    'input[name*="login" i]',
    'input[id*="login" i]',
    'input[type="email"]',
    'input[name*="email" i]',
    'input[placeholder*="user" i]',
    'input[placeholder*="email" i]',
    'input[placeholder*="jina" i]',
  ]);
  if (prioritized) return prioritized;

  const fallbackIndex = await page.evaluate(() => {
    const inputs = Array.from(document.querySelectorAll('input'));
    const visibleTextInputs = inputs.filter((el) => {
      const style = window.getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      const type = (el.getAttribute('type') || 'text').toLowerCase();
      return (
        style.display !== 'none' &&
        style.visibility !== 'hidden' &&
        rect.width > 0 &&
        rect.height > 0 &&
        ['text', 'email', 'tel', ''].includes(type)
      );
    });
    if (visibleTextInputs.length === 0) return -1;
    return inputs.indexOf(visibleTextInputs[0]);
  });

  if (fallbackIndex >= 0) {
    return page.locator('input').nth(fallbackIndex);
  }
  return null;
}

async function findSmartPasswordInput(page: Page, customSelector?: string): Promise<Locator | null> {
  if (customSelector?.trim()) {
    const custom = await findVisibleLocator(page, [customSelector.trim()]);
    if (custom) return custom;
  }
  return findVisibleLocator(page, [
    'input[type="password"]',
    'input[name*="pass" i]',
    'input[id*="pass" i]',
    'input[autocomplete="current-password"]',
  ]);
}

async function findSmartSignInButton(page: Page, customSelector?: string): Promise<Locator | null> {
  if (customSelector?.trim()) {
    const custom = await findVisibleLocator(page, [customSelector.trim()]);
    if (custom) return custom;
  }

  return findVisibleLocator(page, [
    'button:has-text("Sign In")',
    'button:has-text("Sign in")',
    'button:has-text("Log In")',
    'button:has-text("Login")',
    'button:has-text("Ingia")',
    'input[type="submit"][value*="sign" i]',
    'input[type="submit"][value*="log" i]',
    'input[type="submit"][value*="ingia" i]',
    'button[type="submit"]',
    'input[type="submit"]',
    'a:has-text("Sign In")',
    'a:has-text("Login")',
  ]);
}

async function findAndClickUpdateProfile(
  page: Page,
  customSelector?: string
): Promise<{ clicked: boolean; label: string }> {
  if (customSelector?.trim()) {
    const custom = await findVisibleLocator(page, [customSelector.trim()]);
    if (custom) {
      const label = sanitizeText((await custom.innerText().catch(() => '')) || customSelector, 80);
      await custom.click();
      return { clicked: true, label };
    }
  }

  const directCandidates = [
    'a:has-text("Update Profile")',
    'button:has-text("Update Profile")',
    '[role="button"]:has-text("Update Profile")',
    '[role="menuitem"]:has-text("Update Profile")',
    '.mat-menu-item:has-text("Update Profile")',
    '.mat-mdc-menu-item:has-text("Update Profile")',
    '.mat-list-item:has-text("Update Profile")',
    'a:has-text("Edit Profile")',
    'button:has-text("Edit Profile")',
    'a:has-text("Sasisha Wasifu")',
    'button:has-text("Sasisha Wasifu")',
    'a:has-text("Update NIDA")',
    'button:has-text("Update NIDA")',
    'input[type="button"][value*="Update Profile" i]',
  ];

  const direct = await findVisibleLocator(page, directCandidates);
  if (direct) {
    const label = sanitizeText(await direct.innerText().catch(() => 'Update Profile'), 80);
    await direct.click();
    return { clicked: true, label: label || 'Update Profile' };
  }

  const menuTriggers = await findVisibleLocator(page, [
    'button:has-text("Profile")',
    'a:has-text("Profile")',
    'button:has-text("Account")',
    'a:has-text("Account")',
    'button:has-text("Wasifu")',
    '[aria-haspopup="menu"]',
    '.mat-menu-trigger',
    '[aria-label*="profile" i]',
    '[aria-label*="account" i]',
    '.dropdown-toggle',
  ]);

  if (menuTriggers) {
    await menuTriggers.click().catch(() => {});
    // Poll briefly for dropdown/menu item instead of fixed blind sleep
    await page
      .waitForSelector(directCandidates.join(', '), { timeout: 1_200 })
      .catch(() => {});

    const nested = await findVisibleLocator(page, directCandidates);
    if (nested) {
      const label = sanitizeText(await nested.innerText().catch(() => 'Update Profile'), 80);
      await nested.click();
      return { clicked: true, label: label || 'Update Profile' };
    }
  }

  const dynamicMatch = await page.evaluate(() => {
    const els = Array.from(
      document.querySelectorAll(
        'a, button, [role="button"], [role="menuitem"], mat-list-item, .mat-list-item, input[type="button"], input[type="submit"]'
      )
    );
    for (let i = 0; i < els.length; i++) {
      const el = els[i] as HTMLElement;
      const rect = el.getBoundingClientRect();
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || rect.width === 0 || rect.height === 0) {
        continue;
      }
      const txt = (el.innerText || (el as HTMLInputElement).value || el.getAttribute('aria-label') || '').trim();
      if (/update\s*profile|edit\s*profile|sasisha\s*wasifu|profile\s*update/i.test(txt)) {
        el.setAttribute('data-bot-update-profile', '1');
        return txt;
      }
    }
    return null;
  });

  if (dynamicMatch) {
    await page.locator('[data-bot-update-profile="1"]').first().click();
    return { clicked: true, label: sanitizeText(dynamicMatch, 80) };
  }

  return { clicked: false, label: '' };
}

async function detectNidaInput(
  page: Page,
  customSelector?: string
): Promise<{ found: boolean; selector: string | null; label: string; allVisibleInputs: string[] }> {
  if (customSelector?.trim()) {
    const custom = await findVisibleLocator(page, [customSelector.trim()]);
    if (custom) {
      return {
        found: true,
        selector: customSelector.trim(),
        label: `Custom selector (${customSelector.trim()})`,
        allVisibleInputs: [customSelector.trim()],
      };
    }
  }

  const inspection = await page.evaluate(() => {
    if (/\/login\b/i.test(window.location.pathname)) {
      return { found: false, selector: null, label: '', allVisibleInputs: [] as string[] };
    }
    const inputs = Array.from(document.querySelectorAll('input, textarea'));
    const hasVisiblePassword = inputs.some((el) => {
      const style = window.getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      return (
        (el.getAttribute('type') || '').toLowerCase() === 'password' &&
        style.display !== 'none' &&
        style.visibility !== 'hidden' &&
        rect.width > 0 &&
        rect.height > 0
      );
    });
    if (hasVisiblePassword) {
      return { found: false, selector: null, label: '', allVisibleInputs: [] as string[] };
    }

    const visible: Array<{
      index: number;
      score: number;
      label: string;
      tagDesc: string;
      isEmpty: boolean;
    }> = [];

    for (let i = 0; i < inputs.length; i++) {
      const el = inputs[i] as HTMLInputElement;
      const style = window.getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      const type = (el.getAttribute('type') || 'text').toLowerCase();
      if (
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        rect.width === 0 ||
        rect.height === 0 ||
        ['hidden', 'submit', 'button', 'checkbox', 'radio', 'file', 'password'].includes(type)
      ) {
        continue;
      }

      const id = el.id || '';
      const name = el.getAttribute('name') || '';
      const placeholder = el.getAttribute('placeholder') || '';
      const aria = el.getAttribute('aria-label') || '';
      let labelText = '';
      if (id) {
        const lbl = document.querySelector(`label[for="${CSS.escape(id)}"]`);
        if (lbl) labelText = lbl.textContent?.trim() || '';
      }
      if (!labelText) {
        const matField = el.closest('mat-form-field, .mat-form-field, .mat-mdc-form-field, .form-group');
        if (matField) {
          const mLbl = matField.querySelector('mat-label, label');
          if (mLbl) labelText = mLbl.textContent?.trim() || '';
        }
      }
      if (!labelText) {
        const parentLabel = el.closest('label');
        if (parentLabel) labelText = parentLabel.textContent?.trim() || '';
      }
      if (!labelText && el.parentElement) {
        const siblingLabel = el.parentElement.querySelector('label, mat-label');
        if (siblingLabel) labelText = siblingLabel.textContent?.trim() || '';
      }

      const combined = `${id} ${name} ${placeholder} ${aria} ${labelText}`.toLowerCase();
      let score = 0;
      if (/nida/.test(combined)) score += 100;
      if (/\bnin\b|national.?id|kitambulisho|namba.?ya.?nida|id.?number/.test(combined)) score += 70;
      if (!el.readOnly && !el.disabled) score += 10;
      if (!el.value) score += 5;

      const displayLabel = labelText || placeholder || aria || name || id || `Input #${i + 1}`;
      visible.push({
        index: i,
        score,
        label: displayLabel.slice(0, 80),
        tagDesc: `${displayLabel} (${name || id || type})`.slice(0, 100),
        isEmpty: !el.value,
      });
    }

    visible.sort((a, b) => b.score - a.score);
    const best = visible[0];
    if (best && (best.score >= 70 || visible.length === 1)) {
      const targetEl = inputs[best.index];
      targetEl.setAttribute('data-bot-nida-input', '1');
      return {
        found: true,
        selector: '[data-bot-nida-input="1"]',
        label: best.label,
        allVisibleInputs: visible.map((v) => v.tagDesc),
      };
    }

    return {
      found: false,
      selector: null,
      label: '',
      allVisibleInputs: visible.map((v) => v.tagDesc),
    };
  });

  return inspection;
}

/**
 * Finds the best submit/lookup button including icon-only suffix buttons next to the NIDA input.
 * Avoids named inner functions inside page.evaluate due to tsx keepNames (__name).
 */
async function findBestSubmitButton(
  page: Page,
  nidaLocator: Locator,
  customSelector?: string
): Promise<Locator | null> {
  if (customSelector?.trim()) {
    const custom = await findVisibleLocator(page, [customSelector.trim()]);
    if (custom) return custom;
  }

  // Single-shot fast DOM matcher (~3ms vs 19 sequential CDP calls)
  const fastTagged = await page
    .evaluate(() => {
      document.querySelectorAll('[data-bot-fast-submit]').forEach((el) => el.removeAttribute('data-bot-fast-submit'));
      const btns = Array.from(document.querySelectorAll('button, input[type="submit"], [role="button"]')) as HTMLElement[];
      const matchRe =
        /^(?:submit|verify|search|lookup|fetch|check|retrieve|get|save|update|next|continue|validate|tuma|hifadhi|hakiki|tafuta)\b/i;
      let fallbackSubmit: HTMLElement | null = null;
      for (let i = 0; i < btns.length; i++) {
        const b = btns[i];
        const st = window.getComputedStyle(b);
        const rc = b.getBoundingClientRect();
        if (
          st.display === 'none' ||
          st.visibility === 'hidden' ||
          rc.width === 0 ||
          rc.height === 0 ||
          (b as HTMLButtonElement).disabled ||
          b.getAttribute('aria-disabled') === 'true' ||
          b.closest('header, nav, .navbar, .topbar')
        ) {
          continue;
        }
        const txt = (b.innerText || (b as HTMLInputElement).value || '').replace(/\s+/g, ' ').trim();
        if (matchRe.test(txt) || /submit|verify|search|lookup|fetch|tuma|hakiki|tafuta/i.test(txt)) {
          b.setAttribute('data-bot-fast-submit', '1');
          return true;
        }
        if (!fallbackSubmit && b.getAttribute('type') === 'submit') {
          fallbackSubmit = b;
        }
      }
      if (fallbackSubmit) {
        fallbackSubmit.setAttribute('data-bot-fast-submit', '1');
        return true;
      }
      return false;
    })
    .catch(() => false);

  if (fastTagged) {
    const fastLoc = page.locator('[data-bot-fast-submit="1"]').first();
    if ((await fastLoc.count().catch(() => 0)) > 0) return fastLoc;
  }

  const textCandidates = [
    'button:has-text("Submit"):not([disabled])',
    'button:has-text("Verify"):not([disabled])',
    'button:has-text("Search"):not([disabled])',
    'button:has-text("Lookup"):not([disabled])',
    'button:has-text("Fetch"):not([disabled])',
    'button:has-text("Check"):not([disabled])',
    'button:has-text("Tuma"):not([disabled])',
    'button:has-text("Hakiki"):not([disabled])',
    'button:has-text("Tafuta"):not([disabled])',
    'button[type="submit"]:not([disabled])',
  ];

  // Give Angular/React reactive validators up to 500ms if button was temporarily disabled
  await page.waitForSelector(textCandidates.join(', '), { timeout: 500 }).catch(() => {});
  const afterWait = await findVisibleLocator(page, textCandidates);
  if (afterWait) return afterWait;

  // Search for adjacent icon-only / suffix / container buttons near the NIDA input
  const markedNearby = await nidaLocator
    .evaluate((el) => {
      document.querySelectorAll('[data-bot-submit-btn]').forEach((b) => {
        b.removeAttribute('data-bot-submit-btn');
      });

      const inputRect = el.getBoundingClientRect();
      const scope =
        el.closest('mat-form-field, .mat-form-field, .mat-mdc-form-field, .input-group, form, .card, mat-card, section, main') ||
        el.parentElement?.parentElement ||
        document.body;

      const btns = Array.from(
        scope.querySelectorAll('button, [role="button"], input[type="button"], input[type="submit"]')
      ) as HTMLElement[];

      let bestBtn: HTMLElement | null = null;
      let bestScore = -1;

      for (let i = 0; i < btns.length; i++) {
        const b = btns[i];
        const style = window.getComputedStyle(b);
        const rect = b.getBoundingClientRect();
        if (
          style.display === 'none' ||
          style.visibility === 'hidden' ||
          rect.width === 0 ||
          rect.height === 0 ||
          (b as HTMLButtonElement).disabled ||
          b.getAttribute('aria-disabled') === 'true'
        ) {
          continue;
        }
        if (b.closest('header, nav, .navbar, .topbar')) continue;

        const txt = (b.innerText || (b as HTMLInputElement).value || '').replace(/\s+/g, ' ').trim();
        const aria = (b.getAttribute('aria-label') || b.getAttribute('title') || '').trim();
        const cls = (typeof b.className === 'string' ? b.className : '').toLowerCase();
        const iconText = (b.querySelector('mat-icon, i, .material-icons')?.textContent || '').trim();
        const combined = `${txt} ${aria} ${cls} ${iconText}`.toLowerCase();

        // Exclude clear/reset/cancel/visibility toggle buttons
        if (/clear|close|cancel|reset|delete|remove|back|ghairi|futa|visibility|eye/.test(combined)) {
          continue;
        }

        let score = 0;
        if (b.closest('[matSuffix], [mat-suffix], .input-group-append, .input-group-text')) score += 60;
        if (/search|check|send|verify|submit|lookup|fetch|find|arrow_forward|done|refresh|tuma|hakiki|tafuta/.test(combined)) {
          score += 55;
        }
        if (b.querySelector('mat-icon, i, svg')) score += 25;
        if (b.getAttribute('type') === 'submit') score += 40;

        // Proximity to NIDA input vertically and horizontally
        const dy = Math.abs(rect.top + rect.height / 2 - (inputRect.top + inputRect.height / 2));
        if (dy < 45) score += 35;
        else if (dy < 160) score += 15;

        if (score > bestScore && score >= 30) {
          bestScore = score;
          bestBtn = b;
        }
      }

      if (bestBtn) {
        bestBtn.setAttribute('data-bot-submit-btn', '1');
        return true;
      }
      return false;
    })
    .catch(() => false);

  if (markedNearby) {
    return findVisibleLocator(page, ['[data-bot-submit-btn="1"]']);
  }

  return null;
}

async function clickModalConfirmationIfPresent(page: Page): Promise<boolean> {
  const modalConfirm = await findVisibleLocator(page, [
    '.swal2-confirm:not([disabled])',
    'mat-dialog-container button:has-text("Confirm"):not([disabled])',
    'mat-dialog-container button:has-text("Yes"):not([disabled])',
    'mat-dialog-container button:has-text("Continue"):not([disabled])',
    'mat-dialog-container button:has-text("Proceed"):not([disabled])',
    'mat-dialog-container button:has-text("Ndio"):not([disabled])',
    'mat-dialog-container button:has-text("Thibitisha"):not([disabled])',
    '.modal.show button:has-text("Confirm"):not([disabled])',
    '.modal.show button:has-text("Yes"):not([disabled])',
  ]);
  if (!modalConfirm) return false;

  // Ensure it's an interactive confirmation (not just an error popup with no text clues)
  const isErrorDialog = await page
    .evaluate(() => {
      const errIcon = document.querySelector('.swal2-icon-error, .swal2-error');
      const txt = (
        document.querySelector('.swal2-popup, mat-dialog-container, .modal.show')?.textContent || ''
      ).toLowerCase();
      return Boolean(errIcon) || /error|failed|invalid|not\s*found|haipatikani|haikupatikana|hitilafu/.test(txt);
    })
    .catch(() => false);

  if (isErrorDialog) return false;
  await modalConfirm.click({ timeout: 2_500 }).catch(() => {});
  return true;
}

async function extractPageAlertsAndText(
  page: Page,
  includeFullPage = false
): Promise<{ alerts: string[]; headings: string[]; excerpt: string; sanitizedHtml?: string }> {
  return page.evaluate((withFull) => {
    const alertSelectors = [
      '[role="alert"]',
      '.alert',
      '.toast',
      '.Toastify__toast',
      '.mat-snack-bar-container',
      '.mat-mdc-snack-bar-container',
      '.mat-simple-snackbar',
      '.mdc-snackbar__label',
      'mat-error',
      '.mat-error',
      '.swal2-popup',
      '.swal2-html-container',
      '.swal2-title',
      '.notification',
      '.flash-message',
      '.message',
      '.error',
      '.success',
      '.text-danger',
      '.text-success',
      '.invalid-feedback',
      '.MuiAlert-message',
      '.MuiSnackbarContent-message',
      '[class*="alert"]',
      '[class*="toast"]',
      '[class*="snackbar"]',
      '[class*="notification"]',
      '[class*="message"]',
      '[class*="error-msg"]',
      '[class*="status"]',
      'p.text-danger',
      'p.text-warning',
      'div.text-danger',
      'span.text-danger',
    ];
    const seen = new Set<string>();
    const alerts: string[] = [];

    for (const sel of alertSelectors) {
      const nodes = document.querySelectorAll(sel);
      nodes.forEach((node) => {
        const el = node as HTMLElement;
        const style = window.getComputedStyle(el);
        const rect = el.getBoundingClientRect();
        if (style.display === 'none' || style.visibility === 'hidden' || rect.width === 0 || rect.height === 0) {
          return;
        }
        const txt = (el.innerText || '').replace(/\s+/g, ' ').trim();
        if (txt && !seen.has(txt) && txt.length >= 3 && txt.length < 600) {
          seen.add(txt);
          alerts.push(txt);
        }
      });
    }

    const phraseRe =
      /(picha\s+haik?upatikana|haipatikani|not\s+found|no\s+record|hakuna\s+taarifa|invalid\s+nida|namba\s+si\s+sahihi|record\s+not\s+found|no\s+photo|taarifa\s+haipatikani|imefanikiwa|successfully|profile\s+updated|picha\s+imepatikana)/i;
    document
      .querySelectorAll('p, span, div, label, h1, h2, h3, h4, td, li, mat-card, .card, [class*="result"], [class*="info"]')
      .forEach((node) => {
        const el = node as HTMLElement;
        if (el.children.length > 3) return;
        const style = window.getComputedStyle(el);
        const rect = el.getBoundingClientRect();
        if (style.display === 'none' || style.visibility === 'hidden' || rect.width === 0 || rect.height === 0) return;
        const txt = (el.innerText || '').replace(/\s+/g, ' ').trim();
        if (txt && txt.length >= 5 && txt.length < 280 && phraseRe.test(txt) && !seen.has(txt)) {
          seen.add(txt);
          alerts.unshift(txt);
        }
      });

    const headings: string[] = [];
    document.querySelectorAll('h1, h2, h3').forEach((h) => {
      const el = h as HTMLElement;
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        const txt = (el.innerText || '').replace(/\s+/g, ' ').trim();
        if (txt && !headings.includes(txt) && headings.length < 12) {
          headings.push(txt.slice(0, 160));
        }
      }
    });

    const rawBodyText = (document.body?.innerText || '')
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .join('\n');
    const excerpt = rawBodyText.slice(0, withFull ? 6000 : 1200);

    let sanitizedHtml: string | undefined;
    if (withFull) {
      const clone = document.documentElement.cloneNode(true) as HTMLElement;
      clone.querySelectorAll('script, iframe, object, embed, link[rel="preload"]').forEach((el) => el.remove());
      clone.querySelectorAll('*').forEach((el) => {
        for (const attr of Array.from(el.attributes)) {
          const name = attr.name.toLowerCase();
          if (name.startsWith('on')) {
            el.removeAttribute(attr.name);
          } else if ((name === 'href' || name === 'src') && /^\s*javascript:/i.test(attr.value)) {
            el.removeAttribute(attr.name);
          }
        }
      });
      const head = clone.querySelector('head');
      if (head && !head.querySelector('base')) {
        const base = document.createElement('base');
        base.setAttribute('href', window.location.origin + '/');
        head.prepend(base);
      }
      sanitizedHtml = '<!doctype html>' + clone.outerHTML.slice(0, 220_000);
    }

    return { alerts, headings, excerpt, sanitizedHtml };
  }, includeFullPage);
}

function classifyOutcomeStatus(
  httpStatus: number | null,
  alerts: string[],
  primaryMessage: string
): 'success' | 'warning' | 'error' {
  const combined = `${primaryMessage} ${alerts.join(' ')}`.toLowerCase();
  if (
    /unavailable|error|failed|invalid|denied|unauthorized|forbidden|timeout|hitilafu|imeshindikana|haipatikani/.test(
      combined
    )
  ) {
    return httpStatus && httpStatus >= 500 ? 'error' : 'warning';
  }
  if (httpStatus && httpStatus >= 400) {
    return 'error';
  }
  return 'success';
}

/**
 * Waits until NIDA submission traffic, DOM photo rendering, or portal alert settles.
 * Avoids race conditions where a quick HTTP JSON or DOM change settles before the photo loads.
 */
async function waitForLookupSettlement(
  page: Page,
  interceptor: NetworkPhotoInterceptor,
  urlBeforeSubmit: string,
  maxWaitMs = 30_000
): Promise<void> {
  const startedAt = Date.now();
  const deadline = startedAt + maxWaitMs;
  let apiSeenAt = 0;

  while (Date.now() < deadline) {
    if (page.isClosed()) break;

    if (/\/login\b/i.test(page.url()) || interceptor.getLastNonGetStatus() === 401) {
      break;
    }

    // Immediate exit if the photo payload was already captured & parsed from API JSON/binary
    if (interceptor.hasReadyPhotoCandidate() && !interceptor.hasPendingReads()) {
      break;
    }

    const domState = await withSoftTimeout(
      page
        .evaluate(() => {
          let hasProgressLoading = false;
          const loaders = Array.from(
            document.querySelectorAll(
              'app-loader, mat-progress-bar[mode="query"], mat-progress-bar[mode="indeterminate"], mat-spinner, nz-spin, .ant-spin-spinning, .ant-btn-loading, img[alt*="loading" i], [role="progressbar"]'
            )
          );
          for (let i = 0; i < loaders.length; i++) {
            const el = loaders[i] as HTMLElement;
            const style = window.getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            if (
              style.display !== 'none' &&
              style.visibility !== 'hidden' &&
              style.opacity !== '0' &&
              rect.width > 0 &&
              rect.height > 0
            ) {
              hasProgressLoading = true;
              break;
            }
          }

          let hasReadyChangedImg = false;
          let hasLoadingChangedImg = false;
          const imgs = Array.from(document.querySelectorAll('img'));
          for (let i = 0; i < imgs.length; i++) {
            const img = imgs[i] as HTMLImageElement;
            const style = window.getComputedStyle(img);
            const rect = img.getBoundingClientRect();
            if (style.display === 'none' || style.visibility === 'hidden' || rect.width < 40 || rect.height < 40) {
              continue;
            }
            if (
              img.closest(
                'header, nav, footer, mat-toolbar, nz-avatar, .ant-avatar, .navbar, .topbar, .app-header, .site-header, .main-header, .user-profile, .dropdown-menu'
              )
            ) {
              continue;
            }
            const src = img.currentSrc || img.src || '';
            if (!src) continue;
            const meta = `${img.alt || ''} ${img.className || ''} ${src.startsWith('data:') ? '' : src}`.toLowerCase();
            if (
              /placeholder|loading\s*photo|no[-_.]?photo|no[-_.]?image|silhouette|avatar\.svg|\.svg(?:\?|$)|data:image\/svg/.test(
                meta
              )
            ) {
              continue;
            }
            const preSrc = img.getAttribute('data-bot-pre-src');
            if (preSrc !== null && preSrc === src) continue;
            if (img.complete && img.naturalWidth >= 40 && img.naturalHeight >= 40) {
              hasReadyChangedImg = true;
            } else {
              hasLoadingChangedImg = true;
            }
          }

          let hasChangedCanvas = false;
          const canvases = Array.from(document.querySelectorAll('canvas'));
          for (let i = 0; i < canvases.length; i++) {
            const c = canvases[i] as HTMLCanvasElement;
            const rect = c.getBoundingClientRect();
            if (rect.width < 40 || rect.height < 40 || c.width < 40 || c.height < 40) continue;
            try {
              const len = String(c.toDataURL('image/png').length);
              const preLen = c.getAttribute('data-bot-pre-len');
              if (!preLen || preLen !== len) {
                hasChangedCanvas = true;
                break;
              }
            } catch {
              // ignore tainted canvas
            }
          }

          let hasNewAlert = false;
          const alertNodes = Array.from(
            document.querySelectorAll('[role="alert"], .alert, .toast, .mat-snack-bar-container, .mat-mdc-snack-bar-container, .swal2-popup')
          );
          for (let i = 0; i < alertNodes.length; i++) {
            const el = alertNodes[i] as HTMLElement;
            const rect = el.getBoundingClientRect();
            if (rect.width === 0 || rect.height === 0) continue;
            const txt = (el.textContent || '').trim().slice(0, 200);
            const preTxt = el.getAttribute('data-bot-pre-alert');
            if (txt && (preTxt === null || preTxt !== txt)) {
              hasNewAlert = true;
              break;
            }
          }

          return { hasProgressLoading, hasReadyChangedImg, hasLoadingChangedImg, hasChangedCanvas, hasNewAlert };
        })
        .catch(() => ({
          hasProgressLoading: false,
          hasReadyChangedImg: false,
          hasLoadingChangedImg: false,
          hasChangedCanvas: false,
          hasNewAlert: false,
        })),
      2_500,
      {
        hasProgressLoading: false,
        hasReadyChangedImg: false,
        hasLoadingChangedImg: false,
        hasChangedCanvas: false,
        hasNewAlert: false,
      }
    );

    if (interceptor.hasSeenApiTraffic() && apiSeenAt === 0) {
      apiSeenAt = Date.now();
    }

    const inFlight =
      interceptor.hasInFlightApiRequests() ||
      interceptor.hasInFlightRequests() ||
      domState.hasLoadingChangedImg ||
      domState.hasProgressLoading;
    const elapsed = Date.now() - startedAt;

    if (interceptor.hasReadyPhotoCandidate() && !interceptor.hasPendingReads()) {
      break;
    }

    if ((domState.hasReadyChangedImg || domState.hasChangedCanvas) && !interceptor.hasInFlightApiRequests()) {
      break;
    }

    if (
      !inFlight &&
      (domState.hasNewAlert ||
        interceptor.getLastApiError() ||
        (interceptor.hasFailedApiTraffic() && elapsed >= 320) ||
        (interceptor.hasSeenApiTraffic() && elapsed >= 320) ||
        (interceptor.hasSeenNonGetResponse() && elapsed >= 420))
    ) {
      if ((apiSeenAt > 0 && Date.now() - apiSeenAt >= 150) || (apiSeenAt === 0 && elapsed >= 300)) {
        break;
      }
    }

    // If click/Enter triggered zero network or loading DOM activity after 4.5s, stop waiting instead of stalling
    if (
      !inFlight &&
      elapsed >= 4_500 &&
      !interceptor.hasSeenApiTraffic() &&
      !interceptor.hasSeenNonGetResponse() &&
      page.url() === urlBeforeSubmit &&
      !domState.hasNewAlert &&
      !domState.hasReadyChangedImg &&
      !domState.hasChangedCanvas
    ) {
      break;
    }

    if (page.url() !== urlBeforeSubmit && !inFlight && elapsed >= 350) {
      break;
    }

    await new Promise<void>((r) => setTimeout(r, 60));
  }

  // Drain any pending response body reads in the interceptor
  if (interceptor.hasPendingReads() || interceptor.hasInFlightApiRequests()) {
    await interceptor.waitForSubmitTraffic(2_000);
  }

  // Skip DOM animation-frame wait when network candidate is already captured
  if (!interceptor.hasReadyPhotoCandidate()) {
    await withSoftTimeout(
      page
        .evaluate(
          () =>
            new Promise<void>((r) => requestAnimationFrame(() => requestAnimationFrame(() => r())))
        )
        .catch(() => {}),
      600,
      undefined
    );
  }
}

export async function startBotLoginAndOpenProfile(params: {
  targetUrl: string;
  username: string;
  password: string;
  selectors?: SelectorOverrides;
}): Promise<BotRunResult> {
  const startedAt = Date.now();
  if (sessions.size >= MAX_SESSIONS) {
    const oldest = Array.from(sessions.values()).sort((a, b) => a.lastActivityAt - b.lastActivityAt)[0];
    if (oldest) {
      await closeSessionById(oldest.id);
    }
  }

  const validatedUrl = await validateExternalUrl(params.targetUrl);
  const steps: StepLog[] = [];
  steps.push(makeLog('URL Check', 'success', `Validated target portal URL: ${validatedUrl.origin}${validatedUrl.pathname}`));

  const browser = await getSharedBrowser();
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    ignoreHTTPSErrors: true,
  });

  await attachSsrfRouteGuardAndSpeedCache(context, validatedUrl.hostname);
  const page = await context.newPage();
  page.setDefaultTimeout(16_000);

  const sessionId = crypto.randomUUID();
  const sessionToken = crypto.randomBytes(32).toString('hex');

  try {
    const response = await page.goto(validatedUrl.toString(), {
      waitUntil: 'domcontentloaded',
      timeout: 65_000,
    });
    await page.waitForSelector('input, button', { timeout: 15_000 }).catch(() => {});
    steps.push(
      makeLog(
        'Open Portal',
        'success',
        `Loaded ${page.url()} (HTTP ${response?.status() ?? 'OK'}) in ${((Date.now() - startedAt) / 1000).toFixed(1)}s`
      )
    );

    const userField = await findSmartUsernameInput(page, params.selectors?.username);
    const passField = await findSmartPasswordInput(page, params.selectors?.password);

    if (!userField || !passField) {
      const screenshotBase64 = await captureScreenshot(page);
      steps.push(
        makeLog(
          'Locate Login Form',
          'error',
          `Missing ${!userField ? 'username' : ''}${!userField && !passField ? ' and ' : ''}${!passField ? 'password' : ''} input on the page.`
        )
      );
      await context.close();
      return {
        sessionId,
        stage: 'error',
        message: 'Could not find username or password input fields on the portal page.',
        currentUrl: page.url(),
        pageTitle: await page.title().catch(() => ''),
        nidaFieldFound: false,
        nidaFieldLabel: '',
        detectedInputs: [],
        screenshotBase64,
        durationMs: Date.now() - startedAt,
        steps,
      };
    }

    await userField.fill(params.username);
    await passField.fill(params.password);
    await passField.blur().catch(() => {});
    steps.push(makeLog('Fill Credentials', 'success', `Entered username "${params.username}" and masked password.`));

    const urlBeforeLogin = page.url();
    const signInBtn = await findSmartSignInButton(page, params.selectors?.signInButton);
    if (!signInBtn) {
      steps.push(makeLog('Sign In', 'info', 'No explicit Sign In button found; submitting form via Enter key.'));
      await passField.press('Enter');
    } else {
      const btnText = sanitizeText(await signInBtn.innerText().catch(() => 'Sign In'), 60) || 'Sign In';
      steps.push(makeLog('Click Sign In', 'info', `Clicked "${btnText}" button.`));
      await signInBtn.click();
    }

    await Promise.race([
      page.waitForURL((u) => u.toString() !== urlBeforeLogin, { timeout: 18_000 }).catch(() => {}),
      page
        .waitForSelector(
          'a:has-text("Update Profile"), button:has-text("Update Profile"), [role="alert"], .mat-snack-bar-container, .mat-mdc-snack-bar-container, .swal2-popup',
          { timeout: 18_000 }
        )
        .catch(() => {}),
    ]);
    await page
      .waitForFunction(
        () => !/logging\s*in\.\.\./i.test(document.body?.innerText || ''),
        undefined,
        { timeout: 8_000 }
      )
      .catch(() => {});
    await page.waitForSelector('a, button, input', { timeout: 2_500 }).catch(() => {});

    const passwordStillVisible = await findSmartPasswordInput(page, params.selectors?.password);
    const postLoginInfo = await extractPageAlertsAndText(page);
    if (passwordStillVisible && postLoginInfo.alerts.length > 0) {
      const screenshotBase64 = await captureScreenshot(page);
      steps.push(makeLog('Sign In Check', 'error', `Login rejected: ${postLoginInfo.alerts.join(' | ')}`));
      await context.close();
      return {
        sessionId,
        stage: 'login_failed',
        message: postLoginInfo.alerts[0] || 'Sign in failed; portal remained on login screen.',
        currentUrl: page.url(),
        pageTitle: await page.title().catch(() => ''),
        nidaFieldFound: false,
        nidaFieldLabel: '',
        detectedInputs: [],
        screenshotBase64,
        durationMs: Date.now() - startedAt,
        steps,
        outcomeDetails: {
          outcomeStatus: 'error',
          httpStatus: null,
          responseSummary: postLoginInfo.alerts.join(' · '),
          pageAlerts: postLoginInfo.alerts,
          pageTextExcerpt: postLoginInfo.excerpt,
        },
      };
    }

    if (passwordStillVisible && page.url() === urlBeforeLogin) {
      const screenshotBase64 = await captureScreenshot(page);
      steps.push(
        makeLog(
          'Sign In Check',
          'error',
          'Still on the login screen after clicking Sign In. Check username/password or portal response.'
        )
      );
      await context.close();
      return {
        sessionId,
        stage: 'login_failed',
        message: postLoginInfo.alerts[0] || 'Sign in did not leave the login page. Please verify credentials or view screenshot.',
        currentUrl: page.url(),
        pageTitle: await page.title().catch(() => ''),
        nidaFieldFound: false,
        nidaFieldLabel: '',
        detectedInputs: [],
        screenshotBase64,
        durationMs: Date.now() - startedAt,
        steps,
        outcomeDetails: {
          outcomeStatus: 'error',
          httpStatus: null,
          responseSummary: postLoginInfo.alerts.join(' · '),
          pageAlerts: postLoginInfo.alerts,
          pageTextExcerpt: postLoginInfo.excerpt,
        },
      };
    }

    steps.push(makeLog('Signed In', 'success', `Arrived at ${page.url()}`));

    const profileClick = await findAndClickUpdateProfile(page, params.selectors?.updateProfileButton);
    if (!profileClick.clicked) {
      const directNidaCheck = await detectNidaInput(page, params.selectors?.nidaInput);
      if (!directNidaCheck.found) {
        const screenshotBase64 = await captureScreenshot(page);
        steps.push(
          makeLog(
            'Update Profile',
            'error',
            'Could not locate an "Update Profile" button or link after signing in.'
          )
        );
        await context.close();
        return {
          sessionId,
          stage: 'update_profile_not_found',
          message:
            'Signed in, but could not find the "Update Profile" button. Use Custom Selectors if the portal uses a different label.',
          currentUrl: page.url(),
          pageTitle: await page.title().catch(() => ''),
          nidaFieldFound: false,
          nidaFieldLabel: '',
          detectedInputs: [],
          screenshotBase64,
          durationMs: Date.now() - startedAt,
          steps,
          outcomeDetails: {
            outcomeStatus: 'warning',
            httpStatus: null,
            responseSummary: '',
            pageAlerts: postLoginInfo.alerts,
            pageTextExcerpt: postLoginInfo.excerpt,
          },
        };
      }
      steps.push(makeLog('Update Profile', 'info', 'NIDA form was already visible directly after sign in.'));
    } else {
      await page
        .waitForSelector(
          'input[name*="nin" i], input[name*="nida" i], input[placeholder*="nida" i], input[placeholder*="nin" i], mat-form-field input, input[type="text"]',
          { timeout: 6_000 }
        )
        .catch(() => {});
      steps.push(makeLog('Update Profile', 'success', `Clicked "${profileClick.label}" (${page.url()}).`));
    }

    const nidaCheck = await detectNidaInput(page, params.selectors?.nidaInput);
    const screenshotBase64 = await captureScreenshot(page);

    if (!nidaCheck.found) {
      steps.push(
        makeLog(
          'Detect NIDA Input',
          'warning',
          'Update Profile opened, but no clear NIDA input field was auto-detected. You can still inspect the page or provide a custom NIDA input selector.'
        )
      );
    } else {
      steps.push(
        makeLog(
          'Detect NIDA Input',
          'success',
          `NIDA input ready: "${nidaCheck.label}". Waiting for user to enter NIDA number.`
        )
      );
    }

    const now = Date.now();
    sessions.set(sessionId, {
      id: sessionId,
      tokenHash: hashSessionToken(sessionToken),
      context,
      page,
      createdAt: now,
      lastActivityAt: now,
      selectors: params.selectors || {},
      detectedNidaSelector: nidaCheck.selector,
      steps,
    });

    return {
      sessionId,
      sessionToken,
      stage: nidaCheck.found ? 'awaiting_nida' : 'nida_input_not_found',
      message: nidaCheck.found
        ? 'Update Profile opened. Enter your NIDA number below and click Submit.'
        : 'Update Profile opened, but the NIDA field could not be automatically matched. Check the screenshot or set a custom selector.',
      currentUrl: page.url(),
      pageTitle: await page.title().catch(() => ''),
      nidaFieldFound: nidaCheck.found,
      nidaFieldLabel: nidaCheck.label,
      detectedInputs: nidaCheck.allVisibleInputs,
      screenshotBase64,
      durationMs: Date.now() - startedAt,
      steps,
    };
  } catch (err) {
    const screenshotBase64 = await captureScreenshot(page);
    const errMsg = err instanceof Error ? err.message : 'Unexpected automation error';
    steps.push(makeLog('Automation Error', 'error', errMsg));
    await context.close().catch(() => {});
    return {
      sessionId,
      stage: 'error',
      message: sanitizeText(errMsg, 300),
      currentUrl: page.url(),
      pageTitle: await page.title().catch(() => ''),
      nidaFieldFound: false,
      nidaFieldLabel: '',
      detectedInputs: [],
      screenshotBase64,
      durationMs: Date.now() - startedAt,
      steps,
    };
  }
}

export async function submitNidaAndGetResult(params: {
  sessionId: string;
  sessionToken: string | undefined;
  nidaNumber: string;
  customNidaSelector?: string;
  customSubmitSelector?: string;
}): Promise<BotRunResult> {
  const startedAt = Date.now();
  const session = sessions.get(params.sessionId);
  if (!session) {
    throw new Error('Bot session has expired or was closed. Please start the bot again.');
  }
  if (!verifySessionToken(params.sessionToken, session.tokenHash)) {
    throw new Error('Unauthorized session token.');
  }

  const nidaValue = params.nidaNumber.trim();
  if (!nidaValue || nidaValue.length > 64) {
    throw new Error('Please enter a valid NIDA number.');
  }

  session.lastActivityAt = Date.now();
  const { page, context, steps } = session;

  const failedRequests: string[] = [];
  const requestFailedListener = (req: import('playwright').Request) => {
    const rt = req.resourceType();
    if (['document', 'xhr', 'fetch'].includes(rt)) {
      const errText = req.failure()?.errorText || 'failed';
      failedRequests.push(`${req.method()} ${req.url()} (${errText})`);
    }
  };
  page.on('requestfailed', requestFailedListener);

  const interceptor = attachNetworkPhotoInterceptor(page);

  try {
    const nidaSelector =
      params.customNidaSelector?.trim() ||
      session.selectors.nidaInput?.trim() ||
      session.detectedNidaSelector;

    let nidaLocator: Locator | null = null;
    if (nidaSelector) {
      nidaLocator = await findVisibleLocator(page, [nidaSelector]);
    }
    if (!nidaLocator) {
      const redetected = await detectNidaInput(page, params.customNidaSelector);
      if (redetected.found && redetected.selector) {
        nidaLocator = await findVisibleLocator(page, [redetected.selector]);
      }
    }

    if (!nidaLocator) {
      if (isAiBackupRobotEnabled()) {
        const activeCreds = getActiveWarmParams();
        steps.push(
          makeLog(
            'AI Backup Robot',
            'info',
            'Sehemu ya NIDA haikupatikana moja kwa moja; roboti ya ziada ya AI inaingia kukamilisha hatua...'
          )
        );
        const aiRescue = await drivePageWithAiBackupRobot({
          context,
          page,
          rootUrl: activeCreds?.targetUrl || page.url(),
          username: activeCreds?.username || '',
          password: activeCreds?.password || '',
          nidaNumber: nidaValue,
          maxSteps: 6,
          onStepBackReload: async () => {
            await stepBackAndReenterNidaInput({
              context,
              page,
              profileUrl: page.url(),
              customNidaSelector: params.customNidaSelector || session.selectors.nidaInput,
              customUpdateProfileSelector: session.selectors.updateProfileButton,
            });
          },
        });
        if (aiRescue.ok) {
          const screenshotBase64 = await captureScreenshot(page, true);
          steps.push(
            makeLog(
              'AI Backup Robot',
              'success',
              `Roboti ya ziada ya AI imefanikiwa kupata picha (${aiRescue.photo.width}x${aiRescue.photo.height}px).`
            )
          );
          await closeSessionById(session.id);
          return {
            sessionId: session.id,
            stage: 'completed',
            message: `Picha imepatikana (${aiRescue.photo.width}x${aiRescue.photo.height}).`,
            currentUrl: page.url(),
            pageTitle: await page.title().catch(() => ''),
            nidaFieldFound: true,
            nidaFieldLabel: '',
            detectedInputs: [],
            screenshotBase64,
            durationMs: Date.now() - startedAt,
            steps,
            outcomeDetails: {
              outcomeStatus: 'success',
              httpStatus: 200,
              responseSummary: 'Recovered via AI backup robot.',
              pageAlerts: [],
              pageTextExcerpt: '',
              extractedPhotos: [aiRescue.photo],
            },
          };
        }
      }

      const screenshotBase64 = await captureScreenshot(page, true);
      steps.push(makeLog('Fill NIDA', 'error', 'NIDA input field is no longer visible on the page.'));
      await closeSessionById(session.id);
      return {
        sessionId: session.id,
        stage: 'error',
        message: 'Could not locate the NIDA input field on the active page.',
        currentUrl: page.url(),
        pageTitle: await page.title().catch(() => ''),
        nidaFieldFound: false,
        nidaFieldLabel: '',
        detectedInputs: [],
        screenshotBase64,
        durationMs: Date.now() - startedAt,
        steps,
      };
    }

    await snapshotPreSubmitMedia(page);

    const fillResult = await fillNidaInputSmartly(nidaLocator, nidaValue);
    if (!fillResult.ok) {
      steps.push(makeLog('Fill NIDA', 'warning', `Value may not have stuck (got "${fillResult.finalValue}"), retrying...`));
      await nidaLocator.click({ clickCount: 3 }).catch(() => {});
      await fillNidaInputSmartly(nidaLocator, nidaValue);
    }
    steps.push(makeLog('Fill NIDA', 'success', `Entered NIDA number (${nidaValue}) into the form.`));

    const urlBeforeSubmit = page.url();
    const submitSelector = params.customSubmitSelector?.trim() || session.selectors.submitNidaButton?.trim();
    const submitBtn = await findBestSubmitButton(page, nidaLocator, submitSelector);

    if (!submitBtn) {
      steps.push(makeLog('Submit Form', 'info', 'Submitting via Enter key inside NIDA field.'));
      await nidaLocator.press('Enter');
    } else {
      const submitText =
        sanitizeText(
          (await submitBtn.innerText().catch(() => '')) ||
            (await submitBtn.getAttribute('aria-label').catch(() => '')) ||
            'Submit',
          60
        ) || 'Submit';
      steps.push(makeLog('Click Submit', 'info', `Clicked "${submitText}" button.`));
      await submitBtn.click();
    }

    // Handle optional intermediate confirmation popup if shown
    await new Promise<void>((r) => setTimeout(r, 150));
    await clickModalConfirmationIfPresent(page);

    await waitForLookupSettlement(page, interceptor, urlBeforeSubmit, 28_000);

    let extractedPhotos = await extractCleanPngPhotos({
      page,
      context,
      nidaValue,
      networkCandidates: interceptor.getCandidates(),
      onlyChangedMediaFirst: true,
    });

    if (extractedPhotos.length === 0) {
      await page.evaluate(() => window.scrollBy(0, 120)).catch(() => {});
      await new Promise<void>((r) => setTimeout(r, 300));
      extractedPhotos = await extractCleanPngPhotos({
        page,
        context,
        nidaValue,
        networkCandidates: interceptor.getCandidates(),
        onlyChangedMediaFirst: true,
      });
    }

    let extracted = await extractPageAlertsAndText(page, true);
    let capturedHttpStatus = interceptor.getLastNonGetStatus();
    let capturedApiError = sanitizePortalOutcomeMessage(interceptor.getLastApiError());
    let capturedResponseSummary =
      capturedApiError ||
      sanitizePortalOutcomeMessage(interceptor.getLastResponseSummary());

    const combinedStepError = `${extracted.alerts.join(' ')} ${capturedResponseSummary} ${failedRequests.join(' ')}`;
    const stepServiceUnavailable =
      extractedPhotos.length === 0 &&
      (/service\s*temporarily\s*unavailable|temporarily\s*unavailable|bad\s*gateway|gateway\s*timeout/i.test(
        combinedStepError
      ) ||
        capturedHttpStatus === 502 ||
        capturedHttpStatus === 503 ||
        capturedHttpStatus === 504 ||
        failedRequests.length > 0);

    if (stepServiceUnavailable) {
      steps.push(
        makeLog(
          'Recover Service Error',
          'warning',
          'Portal imerudisha Service Temporarily Unavailable; inarudi nyuma hatua moja kisha kurudi uwanja wa NIDA na kujaribu tena...'
        )
      );
      const stepBack = await stepBackAndReenterNidaInput({
        context,
        page,
        profileUrl: urlBeforeSubmit,
        customNidaSelector: params.customNidaSelector || session.selectors.nidaInput,
        customUpdateProfileSelector: session.selectors.updateProfileButton,
      });

      if (stepBack.ok && stepBack.nidaSelector) {
        session.detectedNidaSelector = stepBack.nidaSelector;
        const retryLocator = await findVisibleLocator(page, [stepBack.nidaSelector]);
        if (retryLocator) {
          failedRequests.length = 0;
          interceptor.detach();
          const retryInterceptor = attachNetworkPhotoInterceptor(page);
          try {
            await snapshotPreSubmitMedia(page);
            await fillNidaInputSmartly(retryLocator, nidaValue);
            const retryUrlBeforeSubmit = page.url();
            const retrySubmitBtn = await findBestSubmitButton(page, retryLocator, submitSelector);
            if (!retrySubmitBtn) {
              await retryLocator.press('Enter');
            } else {
              await retrySubmitBtn.click();
            }
            await new Promise<void>((r) => setTimeout(r, 150));
            await clickModalConfirmationIfPresent(page);
            await waitForLookupSettlement(page, retryInterceptor, retryUrlBeforeSubmit, 28_000);

            extractedPhotos = await extractCleanPngPhotos({
              page,
              context,
              nidaValue,
              networkCandidates: retryInterceptor.getCandidates(),
              onlyChangedMediaFirst: true,
            });
            extracted = await extractPageAlertsAndText(page, true);
            capturedHttpStatus = retryInterceptor.getLastNonGetStatus();
            capturedApiError = sanitizePortalOutcomeMessage(retryInterceptor.getLastApiError());
            capturedResponseSummary =
              capturedApiError ||
              sanitizePortalOutcomeMessage(retryInterceptor.getLastResponseSummary());
          } finally {
            retryInterceptor.detach();
          }
        }
      }
    }

    if (extractedPhotos.length === 0 && isAiBackupRobotEnabled()) {
      const activeCreds = getActiveWarmParams();
      steps.push(
        makeLog(
          'AI Backup Robot',
          'info',
          'Roboti ya kawaida haijapata picha; roboti ya ziada ya AI inaingia kutafuta na kutoa picha...'
        )
      );
      const aiRes = await drivePageWithAiBackupRobot({
        context,
        page,
        rootUrl: activeCreds?.targetUrl || urlBeforeSubmit,
        username: activeCreds?.username || '',
        password: activeCreds?.password || '',
        nidaNumber: nidaValue,
        maxSteps: 6,
        onStepBackReload: async () => {
          await stepBackAndReenterNidaInput({
            context,
            page,
            profileUrl: urlBeforeSubmit,
            customNidaSelector: params.customNidaSelector || session.selectors.nidaInput,
            customUpdateProfileSelector: session.selectors.updateProfileButton,
          });
        },
      });
      if (aiRes.ok) {
        extractedPhotos = [aiRes.photo];
        capturedHttpStatus = 200;
        capturedResponseSummary = 'Recovered via AI backup robot.';
        steps.push(
          makeLog(
            'AI Backup Robot',
            'success',
            `Roboti ya ziada ya AI imefanikiwa kupata picha (${aiRes.photo.width}x${aiRes.photo.height}px).`
          )
        );
      }
    }

    const screenshotBase64 = await captureScreenshot(page, true);

    const primaryOutcome =
      extractedPhotos.length > 0
        ? `Picha imepatikana (${extractedPhotos[0].width}x${extractedPhotos[0].height}).`
        : sanitizePortalOutcomeMessage(extracted.alerts[0] || '') ||
          capturedApiError ||
          'Picha haikupatikana kwa namba hiyo ya NIDA.';

    const outcomeStatus = classifyOutcomeStatus(capturedHttpStatus, extracted.alerts, primaryOutcome);

    if (extractedPhotos.length > 0) {
      steps.push(
        makeLog(
          'Extract PNG Photo',
          'success',
          `Captured ${extractedPhotos.length} clean PNG photo(s): ${extractedPhotos[0].filename} (${extractedPhotos[0].width}x${extractedPhotos[0].height}px).`
        )
      );
    }

    if (failedRequests.length > 0) {
      steps.push(
        makeLog(
          'Network Diagnostics',
          'warning',
          `Failed request(s): ${failedRequests.slice(0, 3).join(' | ')}`
        )
      );
    }

    steps.push(
      makeLog(
        'Resulting Page Captured',
        outcomeStatus === 'success' ? 'success' : outcomeStatus === 'warning' ? 'warning' : 'error',
        `${sanitizeText(primaryOutcome, 220)} (${((Date.now() - startedAt) / 1000).toFixed(1)}s)`
      )
    );

    const result: BotRunResult = {
      sessionId: session.id,
      stage: 'completed',
      message: primaryOutcome,
      currentUrl: page.url(),
      pageTitle: await page.title().catch(() => ''),
      nidaFieldFound: true,
      nidaFieldLabel: '',
      detectedInputs: [],
      screenshotBase64,
      durationMs: Date.now() - startedAt,
      steps,
      outcomeDetails: {
        outcomeStatus,
        httpStatus: capturedHttpStatus,
        responseSummary: capturedResponseSummary || (failedRequests.length > 0 ? failedRequests.join(' | ') : ''),
        pageAlerts: extracted.alerts,
        pageHeadings: extracted.headings,
        pageTextExcerpt: extracted.excerpt,
        sanitizedHtml: extracted.sanitizedHtml,
        extractedPhotos,
      },
    };

    await closeSessionById(session.id);
    return result;
  } catch (err) {
    const screenshotBase64 = await captureScreenshot(page, true);
    const errMsg = err instanceof Error ? err.message : 'Failed during NIDA submission';
    steps.push(makeLog('Submission Error', 'error', errMsg));
    await closeSessionById(session.id);
    return {
      sessionId: session.id,
      stage: 'error',
      message: sanitizeText(errMsg, 300),
      currentUrl: page.url(),
      pageTitle: await page.title().catch(() => ''),
      nidaFieldFound: false,
      nidaFieldLabel: '',
      detectedInputs: [],
      screenshotBase64,
      durationMs: Date.now() - startedAt,
      steps,
    };
  } finally {
    interceptor.detach();
    page.off('requestfailed', requestFailedListener);
  }
}

export type PhotoLookupStage =
  | 'starting'
  | 'opening'
  | 'login'
  | 'verifying_login'
  | 'update_profile'
  | 'submitting_nida'
  | 'extracting_photo'
  | 'completed';

export interface DirectPhotoResult {
  ok: boolean;
  photo?: ExtractedPhoto;
  error?: string;
}

interface AuthSnapshot {
  key: string;
  storageState: Awaited<ReturnType<BrowserContext['storageState']>>;
  sessionStorageData: Record<string, string>;
  savedAt: number;
}

interface PersistedPortalAuth {
  version: 1;
  keyHash: string;
  profileUrl?: string;
  snapshot: Omit<AuthSnapshot, 'key'>;
}

interface WarmParkedSession {
  key: string;
  context: BrowserContext;
  page: Page;
  nidaSelector: string;
  createdAt: number;
  lastUsedAt: number;
  lastKeepaliveAt: number;
  lastPageRefreshAt: number;
  lookupCount: number;
  lastNidaNormalized?: string;
  lastPhotoHash?: string;
  cachedCompactPref?: boolean;
  learnedNidaApi?: LearnedNidaApiTrigger;
}

const AUTH_SNAPSHOT_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days (invalidated immediately on real 401/login)
const TOTAL_SYSTEM_RAM_MB = Math.round(os.totalmem() / (1024 * 1024));
const TARGET_WARM_POOL_SIZE = TOTAL_SYSTEM_RAM_MB > 0 && TOTAL_SYSTEM_RAM_MB < 2500 ? 1 : 2; // 1 on low-RAM hosts (~1GB), 2 on larger hosts
const WARM_MAX_LOOKUPS_PER_CONTEXT = 150; // Soft recycle page memory without dropping auth snapshot
const WARM_MAX_AGE_MS = 6 * 60 * 60 * 1000; // Recycle Chromium context cleanly every 6h to prevent 24/7 memory bloat
const WARM_KEEPALIVE_INTERVAL_MS = 45 * 1000; // 45 seconds active heartbeat
const WARM_PAGE_REFRESH_INTERVAL_MS = 10 * 60 * 1000; // Staggered refresh every 10 minutes so portal SPA/JWT stays renewed 24/7
const SNAPSHOT_REFRESH_INTERVAL_MS = 3 * 60 * 1000; // Refresh saved cookies/tokens every 3 minutes
const WARM_FAILURE_COOLDOWN_MS = 3 * 60 * 1000;

let cachedAuthSnapshot: AuthSnapshot | null = null;
const cachedProfileUrls = new Map<string, string>();
const warmPool: WarmParkedSession[] = [];
let warmInFlightPromise: Promise<WarmParkedSession | null> | null = null;
let warmInFlightKey: string | null = null;
let warmResetInFlightPromise: Promise<WarmParkedSession | null> | null = null;
let activeWarmLookupPromise: Promise<void> | null = null;
let warmRetryTimer: ReturnType<typeof setTimeout> | null = null;
let keepaliveInProgress = false;
let shuttingDown = false;
let lastWarmParams: { targetUrl: string; username: string; password: string } | null = null;
let lastKeepalivePingAt = 0;
let lastAuthPersistAt = 0;
let consecutiveWarmFailures = 0;
let lastWarmFailureAt = 0;
let portalAuthLoadedFromDisk = false;

function makeSessionKey(targetUrl: string, username: string): string {
  return `${targetUrl}::${username}`;
}

function hashSessionKey(key: string): string {
  return crypto.createHash('sha256').update(key).digest('hex');
}

function makePhotoHash(photo: ExtractedPhoto): string {
  return `${photo.base64Png.slice(0, 220)}:${photo.base64Png.length}`;
}

function getActiveWarmParams(): { targetUrl: string; username: string; password: string } | null {
  if (lastWarmParams?.targetUrl && lastWarmParams?.username && lastWarmParams?.password) {
    return lastWarmParams;
  }
  const targetUrl = process.env.TARGET_PORTAL_URL?.trim() || '';
  const username = process.env.BOT_USERNAME?.trim() || '';
  const password = process.env.BOT_PASSWORD || '';
  if (targetUrl && username && password) {
    lastWarmParams = { targetUrl, username, password };
    return lastWarmParams;
  }
  return null;
}

function loadPortalAuthFromDiskIfNeeded(expectedKey: string): void {
  if (portalAuthLoadedFromDisk) return;
  portalAuthLoadedFromDisk = true;
  try {
    if (!fs.existsSync(PORTAL_AUTH_PATH)) return;
    const raw = fs.readFileSync(PORTAL_AUTH_PATH, 'utf8');
    if (!raw.trim()) return;
    const parsed = JSON.parse(raw) as Partial<PersistedPortalAuth>;
    if (
      parsed.keyHash === hashSessionKey(expectedKey) &&
      parsed.snapshot &&
      typeof parsed.snapshot.savedAt === 'number' &&
      Date.now() - parsed.snapshot.savedAt < AUTH_SNAPSHOT_TTL_MS &&
      parsed.snapshot.storageState
    ) {
      cachedAuthSnapshot = {
        key: expectedKey,
        storageState: parsed.snapshot.storageState,
        sessionStorageData: parsed.snapshot.sessionStorageData || {},
        savedAt: parsed.snapshot.savedAt,
      };
      if (typeof parsed.profileUrl === 'string' && parsed.profileUrl.trim()) {
        cachedProfileUrls.set(expectedKey, parsed.profileUrl.trim());
      }
    }
  } catch {
    // ignore corrupt disk auth cache
  }
}

function persistPortalAuthToDisk(key: string): void {
  if (!cachedAuthSnapshot || cachedAuthSnapshot.key !== key) return;
  try {
    fs.mkdirSync(PORTAL_DATA_DIR, { recursive: true });
    const payload: PersistedPortalAuth = {
      version: 1,
      keyHash: hashSessionKey(key),
      profileUrl: cachedProfileUrls.get(key),
      snapshot: {
        storageState: cachedAuthSnapshot.storageState,
        sessionStorageData: cachedAuthSnapshot.sessionStorageData,
        savedAt: cachedAuthSnapshot.savedAt,
      },
    };
    const tmpPath = `${PORTAL_AUTH_PATH}.${process.pid}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(payload), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, PORTAL_AUTH_PATH);
    lastAuthPersistAt = Date.now();
  } catch {
    // ignore disk errors
  }
}

const PORTAL_STORAGE_AES_KEY = Buffer.from('*n%^+-$#@$^@1ERF', 'utf8');
const JWT_SHAPE_RE = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/;

function decryptPortalStorageValue(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (JWT_SHAPE_RE.test(trimmed)) return trimmed;
  try {
    const normalized = trimmed.replace(/erms/g, '/');
    const decipher = crypto.createDecipheriv('aes-128-cbc', PORTAL_STORAGE_AES_KEY, PORTAL_STORAGE_AES_KEY);
    const decrypted = Buffer.concat([decipher.update(Buffer.from(normalized, 'base64')), decipher.final()]).toString('utf8');
    return decrypted || trimmed;
  } catch {
    return trimmed;
  }
}

function tryDecodeJwtExpMs(token: string): number | null {
  if (!JWT_SHAPE_RE.test(token)) return null;
  try {
    const parts = token.split('.');
    const payloadJson = Buffer.from(parts[1], 'base64url').toString('utf8');
    const parsed = JSON.parse(payloadJson) as { exp?: unknown };
    if (typeof parsed.exp === 'number' && Number.isFinite(parsed.exp) && parsed.exp > 1_000_000) {
      return parsed.exp * 1000;
    }
    return null;
  } catch {
    return null;
  }
}

function inspectStorageEntriesForTokenHealth(
  entries: Array<{ name: string; value: string }>,
  opts: { minRemainingMs?: number; snapshotSavedAt?: number } = {}
): { expired: boolean; bearerToken?: string; expMs?: number | null } {
  const minRemainingMs = opts.minRemainingMs ?? 60_000;
  let bearerToken: string | undefined;
  let bestExpMs: number | null = null;
  let explicitExpireInSec: number | null = null;

  for (const entry of entries) {
    if (!entry.value) continue;
    const decKey = decryptPortalStorageValue(entry.name);
    const decVal = decryptPortalStorageValue(entry.value);

    if (/^(?:expiretime|expires_in)$/i.test(decKey)) {
      const secs = Number(decVal);
      if (Number.isFinite(secs) && secs > 60 && secs < 365 * 86_400) {
        explicitExpireInSec = secs;
      }
      continue;
    }

    const isTokenKey = /^(?:currentclient|access_token|token|auth_token|jwt)$/i.test(decKey);
    if (JWT_SHAPE_RE.test(decVal)) {
      const expMs = tryDecodeJwtExpMs(decVal);
      if (isTokenKey || !bearerToken) {
        bearerToken = decVal;
        bestExpMs = expMs;
      }
    }
  }

  const now = Date.now();
  if (bestExpMs !== null) {
    return {
      expired: now + minRemainingMs >= bestExpMs,
      bearerToken,
      expMs: bestExpMs,
    };
  }

  if (explicitExpireInSec !== null && typeof opts.snapshotSavedAt === 'number') {
    const fallbackExpMs = opts.snapshotSavedAt + explicitExpireInSec * 1000;
    return {
      expired: now + minRemainingMs >= fallbackExpMs,
      bearerToken,
      expMs: fallbackExpMs,
    };
  }

  return { expired: false, bearerToken, expMs: null };
}

function isSnapshotTokenExpired(snapshot: AuthSnapshot, minRemainingMs = 90_000): boolean {
  const entries: Array<{ name: string; value: string }> = [];
  for (const origin of snapshot.storageState?.origins || []) {
    for (const item of origin.localStorage || []) {
      entries.push({ name: item.name, value: item.value });
    }
  }
  for (const [k, v] of Object.entries(snapshot.sessionStorageData || {})) {
    entries.push({ name: k, value: v });
  }
  if (entries.length === 0) return false;
  return inspectStorageEntriesForTokenHealth(entries, {
    minRemainingMs,
    snapshotSavedAt: snapshot.savedAt,
  }).expired;
}

async function checkPageTokenHealth(
  page: Page,
  minRemainingMs = 60_000
): Promise<{ expired: boolean; bearerToken?: string }> {
  try {
    const entries = await page
      .evaluate(() => {
        const out: Array<{ name: string; value: string }> = [];
        try {
          for (let i = 0; i < window.localStorage.length; i++) {
            const k = window.localStorage.key(i);
            if (k) out.push({ name: k, value: window.localStorage.getItem(k) || '' });
          }
        } catch {
          // ignore localStorage read errors
        }
        try {
          for (let i = 0; i < window.sessionStorage.length; i++) {
            const k = window.sessionStorage.key(i);
            if (k) out.push({ name: k, value: window.sessionStorage.getItem(k) || '' });
          }
        } catch {
          // ignore sessionStorage read errors
        }
        return out;
      })
      .catch(() => [] as Array<{ name: string; value: string }>);

    if (entries.length === 0) return { expired: false };
    const info = inspectStorageEntriesForTokenHealth(entries, { minRemainingMs });
    return { expired: info.expired, bearerToken: info.bearerToken };
  } catch {
    return { expired: false };
  }
}

function hasValidAuthSnapshot(key: string): boolean {
  loadPortalAuthFromDiskIfNeeded(key);
  if (
    !cachedAuthSnapshot ||
    cachedAuthSnapshot.key !== key ||
    Date.now() - cachedAuthSnapshot.savedAt >= AUTH_SNAPSHOT_TTL_MS
  ) {
    return false;
  }
  if (isSnapshotTokenExpired(cachedAuthSnapshot, 90_000)) {
    invalidateAuthState(key, cachedAuthSnapshot.savedAt);
    return false;
  }
  return true;
}

function invalidateAuthState(key: string, maxCreatedAt = Number.MAX_SAFE_INTEGER): void {
  if (cachedAuthSnapshot && cachedAuthSnapshot.key === key && cachedAuthSnapshot.savedAt <= maxCreatedAt) {
    cachedAuthSnapshot = null;
  }
  cachedProfileUrls.delete(key);
  try {
    if (fs.existsSync(PORTAL_AUTH_PATH)) {
      const raw = fs.readFileSync(PORTAL_AUTH_PATH, 'utf8');
      const parsed = JSON.parse(raw) as Partial<PersistedPortalAuth>;
      if (parsed.keyHash === hashSessionKey(key)) {
        fs.unlinkSync(PORTAL_AUTH_PATH);
      }
    }
  } catch {
    // ignore disk cleanup error
  }

  for (let i = warmPool.length - 1; i >= 0; i--) {
    const entry = warmPool[i];
    if (entry.key === key && entry.createdAt <= maxCreatedAt) {
      warmPool.splice(i, 1);
      void safeCloseContext(entry.context);
    }
  }
}

function popWarmSession(key: string): WarmParkedSession | null {
  for (let i = warmPool.length - 1; i >= 0; i--) {
    const candidate = warmPool[i];
    if (candidate.key === key) {
      warmPool.splice(i, 1);
      if (!candidate.page.isClosed() && candidate.lookupCount < WARM_MAX_LOOKUPS_PER_CONTEXT) {
        return candidate;
      }
      void safeCloseContext(candidate.context);
    }
  }
  return null;
}

function parkWarmSession(session: WarmParkedSession): boolean {
  if (session.page.isClosed() || /\/login\b/i.test(session.page.url())) {
    void safeCloseContext(session.context);
    return false;
  }
  if (warmPool.includes(session)) {
    return true;
  }
  if (warmPool.length >= TARGET_WARM_POOL_SIZE) {
    void safeCloseContext(session.context);
    return false;
  }
  warmPool.push(session);
  return true;
}

async function dismissBlockingOverlays(page: Page, includeKeepalivePrompts = false): Promise<void> {
  try {
    // Fast single-shot DOM check (~2ms) so normal pages never waste sequential CDP locator calls
    const hasModalOrBackdrop = await page
      .evaluate((checkKeepalive) => {
        let clickedPrompt = false;
        const modalRoots = document.querySelectorAll(
          '.swal2-container, mat-dialog-container, .modal.show, .cdk-overlay-container, .mat-snack-bar-container, .mat-mdc-snack-bar-container'
        );
        for (let i = 0; i < modalRoots.length; i++) {
          const root = modalRoots[i] as HTMLElement;
          const style = window.getComputedStyle(root);
          const rect = root.getBoundingClientRect();
          if (style.display === 'none' || style.visibility === 'hidden' || rect.width === 0 || rect.height === 0) {
            continue;
          }
          const btns = Array.from(root.querySelectorAll('button')) as HTMLButtonElement[];
          for (let j = 0; j < btns.length; j++) {
            const b = btns[j];
            if (b.disabled) continue;
            const txt = (b.innerText || '').trim().toLowerCase();
            const isClose =
              b.classList.contains('swal2-close') ||
              b.classList.contains('btn-close') ||
              /^(close|dismiss|ok|cancel|sawa)$/.test(txt);
            const isKeepalive = checkKeepalive && /stay logged in|keep working|extend|continue session/.test(txt);
            if (isClose || isKeepalive) {
              b.click();
              clickedPrompt = true;
              break;
            }
          }
        }
        document
          .querySelectorAll('.swal2-container, .cdk-overlay-backdrop, .modal-backdrop')
          .forEach((node) => {
            const el = node as HTMLElement;
            if (!el.querySelector('input, form')) {
              el.style.pointerEvents = 'none';
              el.style.display = 'none';
            }
          });
        return clickedPrompt;
      }, includeKeepalivePrompts)
      .catch(() => false);

    if (hasModalOrBackdrop) {
      await new Promise<void>((r) => setTimeout(r, 40));
    }
  } catch {
    // ignore overlay dismissal error
  }
}

async function clearNidaInputFast(locator: Locator): Promise<void> {
  await locator
    .evaluate((el) => {
      const input = el as HTMLInputElement;
      const nativeSetter = Object.getOwnPropertyDescriptor(
        window.HTMLInputElement.prototype,
        'value'
      )?.set;
      if (nativeSetter) {
        nativeSetter.call(input, '');
      } else {
        input.value = '';
      }
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
    })
    .catch(() => {});
}

async function maintainWarmParkedKeepalive(now: number): Promise<void> {
  if (keepaliveInProgress) return;
  const params = getActiveWarmParams();
  if (!params) return;
  if (now - lastKeepalivePingAt < WARM_KEEPALIVE_INTERVAL_MS) return;

  const backoffMs =
    consecutiveWarmFailures === 0
      ? 0
      : Math.min(120_000, 10_000 * 2 ** Math.min(4, consecutiveWarmFailures - 1));
  if (backoffMs > 0 && now - lastWarmFailureAt < backoffMs) {
    return;
  }

  lastKeepalivePingAt = now;
  keepaliveInProgress = true;

  try {
    let key = '';
    try {
      const validatedUrl = await validateExternalUrl(params.targetUrl);
      key = makeSessionKey(validatedUrl.toString(), params.username);
    } catch {
      return;
    }

    const inspectCount = warmPool.length;
    let refreshedOneThisTick = false;
    for (let i = 0; i < inspectCount; i++) {
      const sess = warmPool.shift();
      if (!sess) break;

      if (sess.key !== key || sess.page.isClosed()) {
        await safeCloseContext(sess.context);
        continue;
      }

      try {
        // Verify renderer tab is responsive and not frozen
        const readyState = await withSoftTimeout(
          sess.page.evaluate(() => document.readyState).catch(() => null),
          4_000,
          null
        );
        if (!readyState) {
          await safeCloseContext(sess.context);
          continue;
        }

        const hadErrorToast = await hasVisiblePortalErrorToast(sess.page);
        await dismissBlockingOverlays(sess.page, true);

        const currentUrl = sess.page.url();
        const passVisible = await findSmartPasswordInput(sess.page);
        if (/\/login\b/i.test(currentUrl) || passVisible) {
          await safeCloseContext(sess.context);
          invalidateAuthState(sess.key, sess.createdAt);
          continue;
        }

        // Proactively renew if the portal JWT in localStorage is expired or <3m left (prevents CORS 401 "Service Temporarily Unavailable")
        const tokenHealth = await withSoftTimeout(
          checkPageTokenHealth(sess.page, 3 * 60_000),
          2_000,
          { expired: false }
        );
        if (tokenHealth.expired) {
          await safeCloseContext(sess.context);
          invalidateAuthState(sess.key, sess.createdAt);
          continue;
        }

        // Active same-origin HTTP heartbeat to keep sliding cookies / tokens alive 24/7
        const probe = await withSoftTimeout(
          sess.page
            .evaluate(async () => {
              const ctrl = new AbortController();
              const t = setTimeout(() => ctrl.abort(), 5_000);
              try {
                const res = await fetch(window.location.href, {
                  method: 'GET',
                  credentials: 'include',
                  cache: 'no-store',
                  signal: ctrl.signal,
                });
                return {
                  status: res.status,
                  redirectedToLogin: /\/login\b/i.test(res.url || ''),
                };
              } catch {
                return null;
              } finally {
                clearTimeout(t);
              }
            })
            .catch(() => null),
          6_000,
          null
        );

        if (probe && (probe.status === 401 || probe.status === 403 || probe.redirectedToLogin)) {
          await safeCloseContext(sess.context);
          invalidateAuthState(sess.key, sess.createdAt);
          continue;
        }

        sess.lastKeepaliveAt = Date.now();

        if (Date.now() - sess.createdAt >= WARM_MAX_AGE_MS || sess.lookupCount >= WARM_MAX_LOOKUPS_PER_CONTEXT) {
          await safeCloseContext(sess.context);
          continue;
        }

        // Staggered SPA refresh: renew at most 1 tab per tick (or immediately if error toast had appeared)
        const shouldRefreshPage =
          hadErrorToast ||
          (!refreshedOneThisTick && Date.now() - sess.lastPageRefreshAt > WARM_PAGE_REFRESH_INTERVAL_MS);
        if (shouldRefreshPage) {
          if (!hadErrorToast) refreshedOneThisTick = true;
          const resetPromise = resetSingleParkedSession(sess, params, false, true);
          warmResetInFlightPromise = resetPromise.finally(() => {
            if (warmResetInFlightPromise === resetPromise) {
              warmResetInFlightPromise = null;
            }
          });
          await resetPromise;
          continue;
        }

        const inputStillThere = await findVisibleLocator(sess.page, [sess.nidaSelector]);
        if (!inputStillThere) {
          const resetPromise = resetSingleParkedSession(sess, params, false, false);
          warmResetInFlightPromise = resetPromise.finally(() => {
            if (warmResetInFlightPromise === resetPromise) {
              warmResetInFlightPromise = null;
            }
          });
          await resetPromise;
          continue;
        }

        if (Date.now() - lastAuthPersistAt > SNAPSHOT_REFRESH_INTERVAL_MS) {
          await captureAuthSnapshot(sess.key, sess.context, sess.page, true);
        }

        parkWarmSession(sess);
      } catch {
        await safeCloseContext(sess.context);
      }
    }

    if (warmPool.length < TARGET_WARM_POOL_SIZE && !warmInFlightPromise && !shuttingDown) {
      prewarmNidaBot(params);
    }
  } finally {
    keepaliveInProgress = false;
  }
}

async function captureAuthSnapshot(
  key: string,
  context: BrowserContext,
  page: Page,
  forcePersist = false
): Promise<void> {
  try {
    const storageState = await context.storageState();
    const sessionStorageData = await page
      .evaluate(() => {
        const out: Record<string, string> = {};
        for (let i = 0; i < window.sessionStorage.length; i++) {
          const k = window.sessionStorage.key(i);
          if (k) out[k] = window.sessionStorage.getItem(k) || '';
        }
        return out;
      })
      .catch(() => ({}));
    cachedAuthSnapshot = {
      key,
      storageState,
      sessionStorageData,
      savedAt: Date.now(),
    };
    if (forcePersist || Date.now() - lastAuthPersistAt > 15_000) {
      persistPortalAuthToDisk(key);
    }
  } catch {
    // ignore snapshot capture error
  }
}

async function createContextWithAuth(
  validatedUrl: URL,
  key: string,
  ignoreSnapshot = false
): Promise<BrowserContext> {
  const validSnapshot = !ignoreSnapshot && hasValidAuthSnapshot(key) ? cachedAuthSnapshot : null;
  const contextOptions = {
    viewport: { width: 1280, height: 800 },
    ignoreHTTPSErrors: true,
    ...(validSnapshot ? { storageState: validSnapshot.storageState } : {}),
  };

  let browser = await getSharedBrowser();
  let context = await withSoftTimeout(
    browser.newContext(contextOptions).catch(() => null),
    10_000,
    null
  );

  // If existing Chromium process stalled on newContext, close/reset and relaunch cleanly
  if (!context) {
    const stale = sharedBrowser;
    sharedBrowser = null;
    browserLaunchPromise = null;
    await stale?.close().catch(() => {});
    browser = await getSharedBrowser();
    context = await browser.newContext(contextOptions);
  }

  if (validSnapshot && Object.keys(validSnapshot.sessionStorageData).length > 0) {
    await context.addInitScript(
      ({ targetOrigin, data }) => {
        if (window.location.origin === targetOrigin) {
          for (const [k, v] of Object.entries(data)) {
            try {
              window.sessionStorage.setItem(k, v);
            } catch {
              // ignore quota/security errors
            }
          }
        }
      },
      { targetOrigin: validatedUrl.origin, data: validSnapshot.sessionStorageData }
    );
  }

  await attachSsrfRouteGuardAndSpeedCache(context, validatedUrl.hostname);
  return context;
}

async function navigateLoginAndReachNidaInput(params: {
  context: BrowserContext;
  page: Page;
  validatedUrl: URL;
  key: string;
  username: string;
  password: string;
  navigationTimeoutMs?: number;
  emit?: (percent: number, stage: PhotoLookupStage) => void;
}): Promise<{ ok: true; nidaSelector: string } | { ok: false; error: string }> {
  const {
    context,
    page,
    validatedUrl,
    key,
    username,
    password,
    navigationTimeoutMs = 60_000,
    emit,
  } = params;

  const snapshotValid = hasValidAuthSnapshot(key);
  const knownProfileUrl = snapshotValid ? cachedProfileUrls.get(key) : undefined;
  const rootUrl = validatedUrl.toString();

  emit?.(15, 'opening');
  if (knownProfileUrl && knownProfileUrl !== rootUrl) {
    try {
      await page.goto(knownProfileUrl, {
        waitUntil: 'domcontentloaded',
        timeout: Math.min(navigationTimeoutMs, 45_000),
      });
    } catch {
      cachedProfileUrls.delete(key);
      await page.goto(rootUrl, {
        waitUntil: 'domcontentloaded',
        timeout: navigationTimeoutMs,
      });
    }
  } else {
    await page.goto(rootUrl, {
      waitUntil: 'domcontentloaded',
      timeout: navigationTimeoutMs,
    });
  }

  await page
    .waitForSelector(
      'input[type="password"], a:has-text("Update Profile"), button:has-text("Update Profile"), input[name*="nin" i], input[name*="nida" i], input[placeholder*="nida" i], input[placeholder*="nin" i]',
      { timeout: 15_000 }
    )
    .catch(() => {});

  // If cachedProfileUrl landed on an empty route or broken page (without login, Update Profile, or NIDA input), fall back to portal root
  if (knownProfileUrl && knownProfileUrl !== rootUrl) {
    const quickPass = await findSmartPasswordInput(page);
    const quickNida = await detectNidaInput(page);
    const hasUpdateProfileBtn =
      !quickPass && !quickNida.found
        ? Boolean(
            await findVisibleLocator(page, [
              'a:has-text("Update Profile")',
              'button:has-text("Update Profile")',
              'button:has-text("Sasisha Wasifu")',
            ])
          )
        : false;
    if (!quickPass && !quickNida.found && !hasUpdateProfileBtn && page.url() !== rootUrl) {
      cachedProfileUrls.delete(key);
      await page.goto(rootUrl, { waitUntil: 'domcontentloaded', timeout: navigationTimeoutMs });
      await page
        .waitForSelector(
          'input[type="password"], a:has-text("Update Profile"), button:has-text("Update Profile"), input[name*="nin" i], input[name*="nida" i]',
          { timeout: 15_000 }
        )
        .catch(() => {});
    }
  }

  let passField = await findSmartPasswordInput(page);
  if (!passField) {
    const tokenHealth = await withSoftTimeout(checkPageTokenHealth(page, 60_000), 1_500, {
      expired: false,
    });
    if (tokenHealth.expired) {
      invalidateAuthState(key);
      await page.evaluate(() => {
        try { window.localStorage.clear(); window.sessionStorage.clear(); } catch {}
      }).catch(() => {});
      await page.goto(rootUrl, { waitUntil: 'domcontentloaded', timeout: navigationTimeoutMs });
      await page.waitForSelector('input[type="password"]', { timeout: 12_000 }).catch(() => {});
      passField = await findSmartPasswordInput(page);
    }
  }
  if (passField) {
    emit?.(30, 'login');
    const userField = await findSmartUsernameInput(page);
    if (!userField) {
      return { ok: false, error: 'Sehemu za kuingia hazikupatikana kwenye tovuti.' };
    }

    await userField.fill(username);
    await passField.fill(password);
    await passField.blur().catch(() => {});

    emit?.(40, 'verifying_login');
    const urlBeforeLogin = page.url();
    const signInBtn = await findSmartSignInButton(page);
    if (!signInBtn) {
      await passField.press('Enter');
    } else {
      await signInBtn.click();
    }

    await Promise.race([
      page.waitForURL((u) => u.toString() !== urlBeforeLogin, { timeout: 16_000 }).catch(() => {}),
      page
        .waitForSelector(
          'a:has-text("Update Profile"), button:has-text("Update Profile"), [role="alert"], .mat-snack-bar-container, .mat-mdc-snack-bar-container, .swal2-popup',
          { timeout: 16_000 }
        )
        .catch(() => {}),
    ]);
    await page
      .waitForFunction(
        () => !/logging\s*in\.\.\./i.test(document.body?.innerText || ''),
        undefined,
        { timeout: 7_000 }
      )
      .catch(() => {});
    await page.waitForSelector('a, button, input', { timeout: 2_500 }).catch(() => {});

    const passwordStillVisible = await findSmartPasswordInput(page);
    if (passwordStillVisible && page.url() === urlBeforeLogin) {
      invalidateAuthState(key);
      const postLoginInfo = await extractPageAlertsAndText(page, false);
      return {
        ok: false,
        error: sanitizePortalOutcomeMessage(postLoginInfo.alerts[0] || '') || 'Kuingia kwenye portal kumeshindikana.',
      };
    }

    await captureAuthSnapshot(key, context, page, true);
  } else {
    const alreadyAtNida = await detectNidaInput(page);
    if (alreadyAtNida.found && alreadyAtNida.selector) {
      cachedProfileUrls.set(key, page.url());
      await captureAuthSnapshot(key, context, page);
      emit?.(60, 'update_profile');
      return { ok: true, nidaSelector: alreadyAtNida.selector };
    }
  }

  emit?.(60, 'update_profile');
  const profileClick = await findAndClickUpdateProfile(page);
  if (profileClick.clicked) {
    await page
      .waitForSelector(
        'input[name*="nin" i], input[name*="nida" i], input[placeholder*="nida" i], input[placeholder*="nin" i], mat-form-field input, input[type="text"]',
        { timeout: 6_000 }
      )
      .catch(() => {});
  }

  const nidaCheck = await detectNidaInput(page);
  if (!nidaCheck.found || !nidaCheck.selector) {
    return { ok: false, error: 'Sehemu ya kuweka namba ya NIDA haikupatikana.' };
  }

  cachedProfileUrls.set(key, page.url());
  await captureAuthSnapshot(key, context, page, true);
  return { ok: true, nidaSelector: nidaCheck.selector };
}

async function resetSingleParkedSession(
  parked: WarmParkedSession,
  params: { targetUrl: string; username: string; password: string },
  forceFullRelogin: boolean,
  forceReloadPage = false
): Promise<WarmParkedSession | null> {
  let needsPrewarmAfter = false;

  const doReset = async (): Promise<WarmParkedSession | null> => {
    try {
      const overLookupBudget = parked.lookupCount >= WARM_MAX_LOOKUPS_PER_CONTEXT;
      const overAgeBudget = Date.now() - parked.createdAt >= WARM_MAX_AGE_MS;
      const tokenCheck = !forceFullRelogin && !parked.page.isClosed()
        ? await withSoftTimeout(checkPageTokenHealth(parked.page, 3 * 60_000), 1_500, { expired: false })
        : { expired: false };
      if (
        forceFullRelogin ||
        overLookupBudget ||
        overAgeBudget ||
        tokenCheck.expired ||
        parked.page.isClosed() ||
        /\/login\b/i.test(parked.page.url())
      ) {
        await safeCloseContext(parked.context);
        if (forceFullRelogin || tokenCheck.expired || /\/login\b/i.test(parked.page.url())) {
          invalidateAuthState(parked.key, parked.createdAt);
        }
        needsPrewarmAfter = true;
        return null;
      }

      const sawErrorToast = !forceReloadPage && (await hasVisiblePortalErrorToast(parked.page));
      if (!forceReloadPage && !sawErrorToast) {
        await dismissBlockingOverlays(parked.page, false);
        // Fast path (~10ms): if the NIDA input is still right there cleanly, clear it
        const existingInput = await findVisibleLocator(parked.page, [parked.nidaSelector]);
        if (existingInput) {
          await clearNidaInputFast(existingInput);
          await snapshotPreSubmitMedia(parked.page);
          parked.lastUsedAt = Date.now();
          if (Date.now() - lastAuthPersistAt > SNAPSHOT_REFRESH_INTERVAL_MS) {
            await captureAuthSnapshot(parked.key, parked.context, parked.page, true);
          }
          if (!parkWarmSession(parked)) {
            return null;
          }
          return parked;
        }
      }

      // Reload profile-update URL directly to re-anchor NIDA input or renew SPA session,
      // while listening for background 401/403 API auth failures masked by CORS
      let reloadSawAuthFailure = false;
      const onReloadResponse = (res: import('playwright').Response) => {
        if (res.status() === 401 || res.status() === 403) {
          const rt = res.request().resourceType();
          if (rt === 'xhr' || rt === 'fetch') {
            reloadSawAuthFailure = true;
          }
        }
      };
      const onReloadRequestFailed = (req: import('playwright').Request) => {
        const rt = req.resourceType();
        if ((rt === 'xhr' || rt === 'fetch') && /\/api\//i.test(req.url())) {
          reloadSawAuthFailure = true;
        }
      };
      parked.page.on('response', onReloadResponse);
      parked.page.on('requestfailed', onReloadRequestFailed);

      try {
        const targetProfileUrl = cachedProfileUrls.get(parked.key) || parked.page.url();
        await parked.page
          .goto(targetProfileUrl, { waitUntil: 'domcontentloaded', timeout: 45_000 })
          .catch(async () => {
            await parked.page.reload({ waitUntil: 'domcontentloaded', timeout: 45_000 });
          });
        parked.lastPageRefreshAt = Date.now();

        await parked.page
          .waitForSelector(
            'input[type="password"], input[name*="nin" i], input[name*="nida" i], input[placeholder*="nida" i], input[placeholder*="nin" i], mat-form-field input, a:has-text("Update Profile"), button:has-text("Update Profile")',
            { timeout: 8_000 }
          )
          .catch(() => {});
      } finally {
        parked.page.off('response', onReloadResponse);
        parked.page.off('requestfailed', onReloadRequestFailed);
      }

      if (reloadSawAuthFailure) {
        await safeCloseContext(parked.context);
        invalidateAuthState(parked.key, parked.createdAt);
        needsPrewarmAfter = true;
        return null;
      }

      const passField = await findSmartPasswordInput(parked.page);
      if (passField) {
        invalidateAuthState(parked.key, parked.createdAt);
        const validatedUrl = await validateExternalUrl(params.targetUrl);
        const ready = await navigateLoginAndReachNidaInput({
          context: parked.context,
          page: parked.page,
          validatedUrl,
          key: parked.key,
          username: params.username,
          password: params.password,
        });
        if (!ready.ok) {
          await safeCloseContext(parked.context);
          needsPrewarmAfter = true;
          return null;
        }
        parked.nidaSelector = ready.nidaSelector;
        parked.createdAt = Date.now();
        parked.lastUsedAt = Date.now();
        parked.lastKeepaliveAt = Date.now();
        if (!parkWarmSession(parked)) {
          return null;
        }
        return parked;
      }

      let nidaCheck = await detectNidaInput(parked.page);
      if (!nidaCheck.found) {
        const profileClick = await findAndClickUpdateProfile(parked.page);
        if (profileClick.clicked) {
          await parked.page
            .waitForSelector(
              'input[name*="nin" i], input[name*="nida" i], input[placeholder*="nida" i], input[placeholder*="nin" i], mat-form-field input, input[type="text"]',
              { timeout: 5_000 }
            )
            .catch(() => {});
          nidaCheck = await detectNidaInput(parked.page);
        }
      }

      if (!nidaCheck.found || !nidaCheck.selector) {
        await safeCloseContext(parked.context);
        cachedProfileUrls.delete(parked.key);
        needsPrewarmAfter = true;
        return null;
      }

      parked.nidaSelector = nidaCheck.selector;
      parked.lastUsedAt = Date.now();
      parked.lastKeepaliveAt = Date.now();
      await captureAuthSnapshot(parked.key, parked.context, parked.page, forceReloadPage);
      if (!parkWarmSession(parked)) {
        return null;
      }
      return parked;
    } catch {
      await safeCloseContext(parked.context);
      needsPrewarmAfter = true;
      return null;
    }
  };

  const result = await withSoftTimeout(doReset(), 35_000, null);
  if (result === null && !warmPool.includes(parked)) {
    await safeCloseContext(parked.context);
  }
  if ((needsPrewarmAfter || warmPool.length < TARGET_WARM_POOL_SIZE) && !warmInFlightPromise) {
    setImmediate(() => prewarmNidaBot(params));
  }
  return result;
}

async function prepareWarmSession(params: {
  targetUrl: string;
  username: string;
  password: string;
}): Promise<WarmParkedSession | null> {
  lastWarmParams = { ...params };
  const validatedUrl = await validateExternalUrl(params.targetUrl);
  const key = makeSessionKey(validatedUrl.toString(), params.username);

  // Prune any dead or wrong-key sessions from pool
  for (let i = warmPool.length - 1; i >= 0; i--) {
    const s = warmPool[i];
    if (s.key !== key || s.page.isClosed()) {
      warmPool.splice(i, 1);
      void safeCloseContext(s.context);
    }
  }

  if (warmPool.length >= TARGET_WARM_POOL_SIZE) {
    return warmPool[warmPool.length - 1];
  }

  if (warmInFlightPromise && warmInFlightKey === key) {
    return warmInFlightPromise;
  }

  warmInFlightKey = key;
  warmInFlightPromise = (async () => {
    let context: BrowserContext | null = null;
    const runWarm = async (): Promise<WarmParkedSession | null> => {
      context = await createContextWithAuth(validatedUrl, key);
      const page = await context.newPage();
      page.setDefaultTimeout(20_000);
      const ready = await navigateLoginAndReachNidaInput({
        context,
        page,
        validatedUrl,
        key,
        username: params.username,
        password: params.password,
        navigationTimeoutMs: 90_000,
      });
      if (!ready.ok) {
        await safeCloseContext(context);
        context = null;
        return null;
      }
      const now = Date.now();
      const parked: WarmParkedSession = {
        key,
        context,
        page,
        nidaSelector: ready.nidaSelector,
        createdAt: now,
        lastUsedAt: now,
        lastKeepaliveAt: now,
        lastPageRefreshAt: now,
        lookupCount: 0,
      };
      if (!parkWarmSession(parked)) {
        context = null;
        return warmPool[warmPool.length - 1] ?? null;
      }
      return parked;
    };

    try {
      const parked = await withSoftTimeout(runWarm(), 120_000, null);
      if (!parked) {
        consecutiveWarmFailures += 1;
        lastWarmFailureAt = Date.now();
        if (context && !warmPool.some((s) => s.context === context)) {
          await safeCloseContext(context);
        }
      } else {
        consecutiveWarmFailures = 0;
        if (warmRetryTimer) {
          clearTimeout(warmRetryTimer);
          warmRetryTimer = null;
        }
      }
      return parked;
    } catch {
      consecutiveWarmFailures += 1;
      lastWarmFailureAt = Date.now();
      await safeCloseContext(context);
      return null;
    } finally {
      if (warmInFlightKey === key) {
        warmInFlightPromise = null;
        warmInFlightKey = null;
      }
      if (warmPool.length < TARGET_WARM_POOL_SIZE) {
        if (consecutiveWarmFailures === 0) {
          setTimeout(() => prewarmNidaBot(params), 300).unref?.();
        } else {
          const retryDelayMs = Math.min(120_000, 5_000 * 2 ** Math.min(4, consecutiveWarmFailures - 1));
          if (warmRetryTimer) clearTimeout(warmRetryTimer);
          warmRetryTimer = setTimeout(() => {
            warmRetryTimer = null;
            prewarmNidaBot(params);
          }, retryDelayMs);
          warmRetryTimer.unref?.();
        }
      }
    }
  })();

  return warmInFlightPromise;
}

async function hasVisiblePortalErrorToast(page: Page): Promise<boolean> {
  return withSoftTimeout(
    page
      .evaluate(() => {
        const nodes = document.querySelectorAll(
          '.mat-snack-bar-container, .mat-mdc-snack-bar-container, [role="alert"], .swal2-popup'
        );
        for (let i = 0; i < nodes.length; i++) {
          const el = nodes[i] as HTMLElement;
          const rect = el.getBoundingClientRect();
          if (rect.width === 0 || rect.height === 0) continue;
          const txt = (el.textContent || '').trim();
          if (/unavailable|error|denied|unauthorized|expired|failed|hitilafu/i.test(txt)) {
            return true;
          }
        }
        return false;
      })
      .catch(() => false),
    800,
    false
  );
}

async function tryFastReparkWarmSession(session: WarmParkedSession): Promise<boolean> {
  try {
    if (session.page.isClosed() || /\/login\b/i.test(session.page.url())) {
      return false;
    }
    const hasPortalErrorToast = await hasVisiblePortalErrorToast(session.page);
    if (hasPortalErrorToast) {
      return false;
    }
    await withSoftTimeout(dismissBlockingOverlays(session.page, false), 1_200, undefined);
    const existingInput = await withSoftTimeout(
      findVisibleLocator(session.page, [session.nidaSelector]),
      1_200,
      null
    );
    if (!existingInput) return false;
    await withSoftTimeout(clearNidaInputFast(existingInput), 800, undefined);
    await withSoftTimeout(snapshotPreSubmitMedia(session.page), 1_000, undefined);
    session.lastUsedAt = Date.now();
    return parkWarmSession(session);
  } catch {
    return false;
  }
}

async function stepBackAndReenterNidaInput(params: {
  context: BrowserContext;
  page: Page;
  rootUrl?: string;
  profileUrl?: string;
  key?: string;
  username?: string;
  password?: string;
  customNidaSelector?: string;
  customUpdateProfileSelector?: string;
}): Promise<{ ok: boolean; nidaSelector: string | null; sessionExpired?: boolean }> {
  const {
    context,
    page,
    rootUrl,
    profileUrl,
    key,
    username,
    password,
    customNidaSelector,
    customUpdateProfileSelector,
  } = params;

  try {
    if (page.isClosed()) {
      return { ok: false, nidaSelector: null, sessionExpired: true };
    }

    await withSoftTimeout(dismissBlockingOverlays(page, false), 1_000, undefined);

    const currentUrl = page.url();
    const targetProfileUrl = profileUrl || (key ? cachedProfileUrls.get(key) : undefined) || currentUrl;
    const canGoBack = await page.evaluate(() => window.history.length > 1).catch(() => false);
    let leftCurrentView = false;

    if (canGoBack) {
      await page.goBack({ waitUntil: 'domcontentloaded', timeout: 8_000 }).catch(() => null);
      await new Promise<void>((r) => setTimeout(r, 200));
      const afterBack = page.url();
      if (afterBack && afterBack !== 'about:blank' && afterBack !== currentUrl && !/\/login\b/i.test(afterBack)) {
        leftCurrentView = true;
      }
    }

    // If browser history had no earlier portal page (or stayed on same SPA URL), reload the profile-update entry step
    // (resets Angular activeMenu=0 right before the NIDA input) or step back to rootUrl
    if (!leftCurrentView) {
      const reloadTarget =
        targetProfileUrl && !/about:blank|\/login\b/i.test(targetProfileUrl)
          ? targetProfileUrl
          : rootUrl || currentUrl;
      await page
        .goto(reloadTarget, { waitUntil: 'domcontentloaded', timeout: 20_000 })
        .catch(async () => {
          await page.reload({ waitUntil: 'domcontentloaded', timeout: 20_000 });
        });
    }

    await page
      .waitForSelector(
        'input[type="password"], a:has-text("Update Profile"), button:has-text("Update Profile"), button:has-text("Sasisha Wasifu"), input[name*="nin" i], input[name*="nida" i], mat-form-field input',
        { timeout: 8_000 }
      )
      .catch(() => {});

    const passField = await findSmartPasswordInput(page);
    if (passField) {
      if (key && username && password && rootUrl) {
        invalidateAuthState(key);
        const ready = await navigateLoginAndReachNidaInput({
          context,
          page,
          validatedUrl: new URL(rootUrl),
          key,
          username,
          password,
          navigationTimeoutMs: 45_000,
        });
        if (ready.ok) {
          return { ok: true, nidaSelector: ready.nidaSelector };
        }
      }
      return { ok: false, nidaSelector: null, sessionExpired: true };
    }

    // Click back forward through "Update Profile" to arrive at a clean NIDA input
    let nidaCheck = await detectNidaInput(page, customNidaSelector);
    if (!nidaCheck.found) {
      const profileClick = await findAndClickUpdateProfile(page, customUpdateProfileSelector);
      if (profileClick.clicked) {
        await page
          .waitForSelector(
            'input[name*="nin" i], input[name*="nida" i], input[placeholder*="nida" i], input[placeholder*="nin" i], mat-form-field input, input[type="text"]',
            { timeout: 6_000 }
          )
          .catch(() => {});
        nidaCheck = await detectNidaInput(page, customNidaSelector);
      }
    }

    // If goBack landed on an unrelated intermediate page without NIDA input, jump cleanly to targetProfileUrl and re-enter
    if (!nidaCheck.found && targetProfileUrl && page.url() !== targetProfileUrl) {
      await page.goto(targetProfileUrl, { waitUntil: 'domcontentloaded', timeout: 20_000 }).catch(() => {});
      await page
        .waitForSelector(
          'a:has-text("Update Profile"), button:has-text("Update Profile"), input[name*="nin" i], input[name*="nida" i], mat-form-field input',
          { timeout: 7_000 }
        )
        .catch(() => {});
      await findAndClickUpdateProfile(page, customUpdateProfileSelector);
      await page
        .waitForSelector(
          'input[name*="nin" i], input[name*="nida" i], input[placeholder*="nida" i], input[placeholder*="nin" i], mat-form-field input, input[type="text"]',
          { timeout: 6_000 }
        )
        .catch(() => {});
      nidaCheck = await detectNidaInput(page, customNidaSelector);
    }

    if (nidaCheck.found && nidaCheck.selector) {
      if (key) {
        cachedProfileUrls.set(key, page.url());
      }
      return { ok: true, nidaSelector: nidaCheck.selector };
    }
    return { ok: false, nidaSelector: null };
  } catch {
    return { ok: false, nidaSelector: null };
  }
}

export function prewarmNidaBot(params: {
  targetUrl: string;
  username: string;
  password: string;
}): void {
  if (shuttingDown || !params.targetUrl.trim() || !params.username.trim() || !params.password) return;
  lastWarmParams = { ...params };
  void prepareWarmSession(params).catch(() => {});
}

export function getWarmBotReadiness(): {
  warmReadyCount: number;
  warmingInProgress: boolean;
  activeLookupSessions: number;
} {
  const readyCount = warmPool.filter((s) => !s.page.isClosed()).length;
  return {
    warmReadyCount: readyCount,
    warmingInProgress: Boolean(warmInFlightPromise || warmResetInFlightPromise),
    activeLookupSessions: sessions.size,
  };
}

export async function shutdownBotEngine(): Promise<void> {
  shuttingDown = true;
  if (warmRetryTimer) {
    clearTimeout(warmRetryTimer);
    warmRetryTimer = null;
  }
  while (warmPool.length > 0) {
    const s = warmPool.pop();
    if (s) await safeCloseContext(s.context, 2_000);
  }
  for (const id of Array.from(sessions.keys())) {
    await closeSessionById(id);
  }
  const b = sharedBrowser;
  sharedBrowser = null;
  if (b) {
    await b.close().catch(() => {});
  }
}

async function probeApiRequestBypassingCors(params: {
  context: BrowserContext;
  page: Page;
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
  nidaValue: string;
  blockedPhotoHashes?: Set<string>;
}): Promise<{
  status: number | null;
  photo?: ExtractedPhoto;
  sessionExpired?: boolean;
  transientFailure?: boolean;
}> {
  const { context, page, url, method, headers, body, nidaValue, blockedPhotoHashes } = params;
  try {
    await validateExternalUrl(url, { enforceHostAllowlist: false });
    const reqHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      const lk = k.toLowerCase();
      if (lk === 'authorization' || lk === 'content-type' || lk === 'accept' || lk.startsWith('x-')) {
        reqHeaders[lk] = v;
      }
    }
    if (!reqHeaders.accept) {
      reqHeaders.accept = 'application/json, text/plain, */*';
    }

    const res = await withSoftTimeout(
      context.request.fetch(url, {
        method: method || 'GET',
        headers: reqHeaders,
        ...(body !== null && method !== 'GET' && method !== 'HEAD' ? { data: body } : {}),
        timeout: 26_000,
      }),
      27_500,
      null
    );
    if (!res) {
      return { status: null, transientFailure: true };
    }

    const status = res.status();
    if (status === 401 || status === 403) {
      return { status, sessionExpired: true };
    }
    if (status >= 500) {
      return { status, transientFailure: true };
    }
    if (!res.ok()) {
      return { status };
    }

    const ct = (res.headers()['content-type'] || '').toLowerCase();
    const rawBuf = await res.body().catch(() => null);
    if (!rawBuf || rawBuf.byteLength === 0) {
      return { status };
    }

    const isBinary = ct.startsWith('image/') || ct.includes('octet-stream');
    const photo = await extractPhotoFromDirectPayload({
      page,
      context,
      nidaValue,
      contentType: ct,
      ...(isBinary ? { bodyBase64: rawBuf.toString('base64') } : { bodyText: rawBuf.toString('utf8') }),
      blockedPhotoHashes,
    });
    if (photo) {
      return { status, photo };
    }
    return { status };
  } catch {
    return { status: null, transientFailure: true };
  }
}

async function tryDirectInPageApiReplay(params: {
  session: WarmParkedSession;
  nidaValue: string;
  normalizedNida: string;
  blockedPhotoHashes?: Set<string>;
  emit: (percent: number, stage: PhotoLookupStage) => void;
}): Promise<
  | { ok: true; photo: ExtractedPhoto }
  | { ok: false; sessionExpired?: boolean; transientFailure?: boolean }
> {
  const { session, nidaValue, normalizedNida, blockedPhotoHashes, emit } = params;
  const trigger = session.learnedNidaApi;
  if (!trigger || session.page.isClosed()) return { ok: false };

  // Ensure token in storage is still alive and refresh Authorization header dynamically
  const tokenHealth = await withSoftTimeout(checkPageTokenHealth(session.page, 20_000), 1_500, {
    expired: false,
  });
  if (tokenHealth.expired) {
    return { ok: false, sessionExpired: true };
  }

  const replayHeaders: Record<string, string> = { ...trigger.headers };
  if (tokenHealth.bearerToken && replayHeaders.authorization) {
    replayHeaders.authorization = `Bearer ${tokenHealth.bearerToken}`;
  }

  // Format token to match the exact compact/dashed format expected by the learned API
  let replacementToken = nidaValue.trim();
  if (/^\d{8}-\d{5}-\d{5}-\d{2}$/.test(trigger.matchedToken) && /^\d{20}$/.test(normalizedNida)) {
    replacementToken = `${normalizedNida.slice(0, 8)}-${normalizedNida.slice(8, 13)}-${normalizedNida.slice(13, 18)}-${normalizedNida.slice(18, 20)}`;
  } else if (/^\d{20}$/.test(trigger.matchedToken) && /^\d{20}$/.test(normalizedNida)) {
    replacementToken = normalizedNida;
  }

  const reqUrl = trigger.url.split(trigger.matchedToken).join(replacementToken);
  const reqBody = trigger.postData !== null ? trigger.postData.split(trigger.matchedToken).join(replacementToken) : null;

  emit(82, 'extracting_photo');
  const reply = await withSoftTimeout(
    session.page
      .evaluate(
        async ({ url, method, headers, body }) => {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), 25_000);
          try {
            const init: RequestInit = {
              method,
              headers,
              credentials: 'include',
              signal: ctrl.signal,
            };
            if (body !== null && method !== 'GET' && method !== 'HEAD') {
              init.body = body;
            }
            const res = await window.fetch(url, init);
            const ct = (res.headers.get('content-type') || '').toLowerCase();
            if (!res.ok) {
              return { status: res.status, ct, bodyBase64: undefined, bodyText: undefined, failedFetch: false };
            }
            if (ct.startsWith('image/') || ct.includes('octet-stream')) {
              const ab = await res.arrayBuffer();
              const bytes = new Uint8Array(ab);
              let binary = '';
              const chunk = 0x8000;
              for (let i = 0; i < bytes.length; i += chunk) {
                binary += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + chunk)));
              }
              return { status: res.status, ct, bodyBase64: btoa(binary), bodyText: undefined, failedFetch: false };
            }
            const text = await res.text();
            return { status: res.status, ct, bodyBase64: undefined, bodyText: text, failedFetch: false };
          } catch {
            return { status: 0, ct: '', bodyBase64: undefined, bodyText: undefined, failedFetch: true };
          } finally {
            clearTimeout(timer);
          }
        },
        { url: reqUrl, method: trigger.method, headers: replayHeaders, body: reqBody }
      )
      .catch(() => null),
    26_500,
    null
  );

  // If browser fetch failed (e.g. CORS-masked 401 from omrs.nhif.or.tz) or timed out, probe via APIRequestContext to inspect true HTTP status & recover
  if (!reply || reply.failedFetch) {
    const probed = await probeApiRequestBypassingCors({
      context: session.context,
      page: session.page,
      url: reqUrl,
      method: trigger.method,
      headers: replayHeaders,
      body: reqBody,
      nidaValue: replacementToken,
      blockedPhotoHashes,
    });
    if (probed.photo) {
      emit(100, 'completed');
      return { ok: true, photo: probed.photo };
    }
    if (probed.sessionExpired) {
      return { ok: false, sessionExpired: true };
    }
    if (probed.transientFailure) {
      return { ok: false, transientFailure: true };
    }
    return { ok: false };
  }

  if (reply.status === 401 || reply.status === 403) {
    return { ok: false, sessionExpired: true };
  }
  if (reply.status >= 500) {
    return { ok: false, transientFailure: true };
  }
  if (reply.status < 200 || reply.status >= 300) {
    return { ok: false };
  }

  emit(94, 'extracting_photo');
  const photo = await extractPhotoFromDirectPayload({
    page: session.page,
    context: session.context,
    nidaValue: replacementToken,
    contentType: reply.ct,
    bodyBase64: reply.bodyBase64,
    bodyText: reply.bodyText,
    blockedPhotoHashes,
  });

  if (!photo) return { ok: false };
  emit(100, 'completed');
  return { ok: true, photo };
}

async function submitSingleAttempt(params: {
  context: BrowserContext;
  page: Page;
  nidaSelector: string;
  nidaAttemptValue: string;
  isReusedSession?: boolean;
  isRetryAttempt?: boolean;
  blockedPhotoHashes?: Set<string>;
  emit: (percent: number, stage: PhotoLookupStage) => void;
}): Promise<
  | { ok: true; photo: ExtractedPhoto; learnedApi?: LearnedNidaApiTrigger | null }
  | {
      ok: false;
      error: string;
      sessionExpired?: boolean;
      transientFailure?: boolean;
      seenApiTraffic?: boolean;
      noExplicitNoPhotoError: boolean;
    }
> {
  const { context, page, nidaSelector, nidaAttemptValue, isReusedSession, isRetryAttempt, blockedPhotoHashes, emit } = params;
  const interceptor = attachNetworkPhotoInterceptor(page);

  try {
    await withSoftTimeout(dismissBlockingOverlays(page, false), 1_500, undefined);
    let nidaLocator = await findVisibleLocator(page, [nidaSelector]);
    if (!nidaLocator) {
      const redetect = await withSoftTimeout(detectNidaInput(page), 3_000, {
        found: false,
        selector: null,
        label: '',
        allVisibleInputs: [] as string[],
      });
      if (redetect.found && redetect.selector) {
        nidaLocator = await findVisibleLocator(page, [redetect.selector]);
      }
    }
    if (!nidaLocator) {
      return {
        ok: false,
        error: 'Sehemu ya NIDA haikuonekana kwenye ukurasa.',
        sessionExpired: true,
        noExplicitNoPhotoError: false,
      };
    }

    await withSoftTimeout(snapshotPreSubmitMedia(page), 1_500, undefined);

    const fillResult = await fillNidaInputSmartly(nidaLocator, nidaAttemptValue);
    if (!fillResult.ok) {
      await nidaLocator.click({ clickCount: 3 }).catch(() => {});
      await fillNidaInputSmartly(nidaLocator, nidaAttemptValue);
    }

    const urlBeforeSubmit = page.url();
    const submitBtn = await withSoftTimeout(findBestSubmitButton(page, nidaLocator), 2_500, null);

    if (!submitBtn || !(await submitBtn.isEnabled().catch(() => false))) {
      await nidaLocator.press('Enter', { timeout: 3_500 });
    } else {
      await submitBtn.click({ timeout: 4_000 });
    }

    // Only wait/click modal confirmation if a confirmation dialog actually rendered
    await withSoftTimeout(clickModalConfirmationIfPresent(page), 1_200, false);

    await waitForLookupSettlement(page, interceptor, urlBeforeSubmit, 30_000);

    const lastStatus = interceptor.getLastNonGetStatus();
    if (/\/login\b/i.test(page.url()) || lastStatus === 401 || lastStatus === 403) {
      return {
        ok: false,
        error: 'Kikao kimeisha muda.',
        sessionExpired: true,
        seenApiTraffic: interceptor.hasSeenApiTraffic(),
        noExplicitNoPhotoError: false,
      };
    }

    emit(isRetryAttempt ? 93 : 88, 'extracting_photo');

    const runExtract = (onlyChangedMediaFirst: boolean, timeoutMs: number) =>
      Promise.race([
        extractCleanPngPhotos({
          page,
          context,
          nidaValue: nidaAttemptValue,
          networkCandidates: interceptor.getCandidates(),
          onlyChangedMediaFirst,
          strictChangedOnly: Boolean(isReusedSession && blockedPhotoHashes && blockedPhotoHashes.size > 0),
          blockedPhotoHashes,
        }),
        new Promise<ExtractedPhoto[]>((resolve) => setTimeout(() => resolve([]), timeoutMs)),
      ]);

    emit(isRetryAttempt ? 95 : 91, 'extracting_photo');
    let extractedPhotos = await runExtract(true, 4_500);

    if (extractedPhotos.length > 0) {
      emit(100, 'completed');
      return {
        ok: true,
        photo: extractedPhotos[0],
        learnedApi: interceptor.getLearnedApiTrigger(nidaAttemptValue),
      };
    }

    let postSubmitInfo = await withSoftTimeout(
      extractPageAlertsAndText(page, false).catch(() => ({ alerts: [], headings: [], excerpt: '' })),
      2_500,
      { alerts: [], headings: [], excerpt: '' }
    );
    let cleanedAlert = sanitizePortalOutcomeMessage(postSubmitInfo.alerts[0] || '');
    let allAlertsText = postSubmitInfo.alerts
      .map((a) => sanitizePortalOutcomeMessage(a))
      .filter(Boolean)
      .join(' | ');
    let cleanedApiErr = sanitizePortalOutcomeMessage(interceptor.getLastApiError());
    let cleanedSummary = sanitizePortalOutcomeMessage(interceptor.getLastResponseSummary());
    let portalMessage = (cleanedAlert || cleanedApiErr || cleanedSummary).trim();
    let combinedDiagnostic = `${allAlertsText} ${cleanedApiErr} ${cleanedSummary}`.trim();

    const sessionExpiredMsgRe =
      /\b(?:session\s*expired|token\s*expired|unauthenticated|unauthorized|access\s*denied|please\s*log\s*in|login\s*required|kikao\s*kimeisha|tafadhali\s*ingia)\b/i;
    const noPhotoMsgRe =
      /not\s*found|no\s*record|no\s*photo|invalid\s*nida|haik?upatikana|haipatikani|hakuna\s*taarifa|si\s*sahihi/i;
    const serviceUnavailableMsgRe =
      /service\s*temporarily\s*unavailable|temporarily\s*unavailable|bad\s*gateway|gateway\s*timeout/i;

    let explicitNoPhotoOrInvalid = noPhotoMsgRe.test(combinedDiagnostic);
    let portalAuthExpired = sessionExpiredMsgRe.test(combinedDiagnostic);
    let failedApis = interceptor.getFailedApiRequests();
    let isServiceUnavailable =
      failedApis.length > 0 ||
      serviceUnavailableMsgRe.test(combinedDiagnostic) ||
      lastStatus === 502 ||
      lastStatus === 503 ||
      lastStatus === 504;

    if (!explicitNoPhotoOrInvalid && !portalAuthExpired && !isServiceUnavailable) {
      emit(isRetryAttempt ? 96 : 93, 'extracting_photo');
      await withSoftTimeout(page.evaluate(() => window.scrollBy(0, 120)).catch(() => {}), 800, undefined);
      await new Promise<void>((r) => setTimeout(r, 140));
      extractedPhotos = await runExtract(true, 4_000);

      if (extractedPhotos.length > 0) {
        emit(100, 'completed');
        return {
          ok: true,
          photo: extractedPhotos[0],
          learnedApi: interceptor.getLearnedApiTrigger(nidaAttemptValue),
        };
      }

      postSubmitInfo = await withSoftTimeout(
        extractPageAlertsAndText(page, false).catch(() => ({ alerts: [], headings: [], excerpt: '' })),
        2_500,
        { alerts: [], headings: [], excerpt: '' }
      );
      cleanedAlert = sanitizePortalOutcomeMessage(postSubmitInfo.alerts[0] || '');
      allAlertsText = postSubmitInfo.alerts
        .map((a) => sanitizePortalOutcomeMessage(a))
        .filter(Boolean)
        .join(' | ');
      cleanedApiErr = sanitizePortalOutcomeMessage(interceptor.getLastApiError());
      cleanedSummary = sanitizePortalOutcomeMessage(interceptor.getLastResponseSummary());
      portalMessage = (cleanedAlert || cleanedApiErr || cleanedSummary).trim();
      combinedDiagnostic = `${allAlertsText} ${cleanedApiErr} ${cleanedSummary}`.trim();
      explicitNoPhotoOrInvalid = noPhotoMsgRe.test(combinedDiagnostic);
      portalAuthExpired = sessionExpiredMsgRe.test(combinedDiagnostic);
      failedApis = interceptor.getFailedApiRequests();
      isServiceUnavailable =
        failedApis.length > 0 ||
        serviceUnavailableMsgRe.test(combinedDiagnostic) ||
        lastStatus === 502 ||
        lastStatus === 503 ||
        lastStatus === 504;
    }

    // Diagnose "Service Temporarily Unavailable" / CORS-masked net::ERR_FAILED:
    // NHIF cross-origin APIs (omrs.nhif.or.tz) omit Access-Control-Allow-Origin on 401,
    // which Angular converts to status=0 -> "Service Temporarily Unavailable Dismiss".
    if (isServiceUnavailable) {
      const tokenHealth = await withSoftTimeout(checkPageTokenHealth(page, 20_000), 1_500, {
        expired: false,
      });
      if (tokenHealth.expired) {
        return {
          ok: false,
          error: 'Kikao kimeisha muda.',
          sessionExpired: true,
          noExplicitNoPhotoError: false,
        };
      }

      if (failedApis.length > 0) {
        const lastFailed = failedApis[failedApis.length - 1];
        const probeHeaders: Record<string, string> = {};
        if (tokenHealth.bearerToken) {
          probeHeaders.authorization = `Bearer ${tokenHealth.bearerToken}`;
        }
        const probed = await probeApiRequestBypassingCors({
          context,
          page,
          url: lastFailed.url,
          method: lastFailed.method,
          headers: probeHeaders,
          body: null,
          nidaValue: nidaAttemptValue,
          blockedPhotoHashes,
        });
        if (probed.photo) {
          emit(100, 'completed');
          return {
            ok: true,
            photo: probed.photo,
            learnedApi: tokenHealth.bearerToken
              ? {
                  url: lastFailed.url,
                  method: lastFailed.method,
                  headers: probeHeaders,
                  postData: null,
                  matchedToken: nidaAttemptValue.trim(),
                }
              : null,
          };
        }
        if (probed.sessionExpired) {
          return {
            ok: false,
            error: 'Kikao kimeisha muda.',
            sessionExpired: true,
            noExplicitNoPhotoError: false,
          };
        }
      }

      return {
        ok: false,
        error: portalMessage ? portalMessage.slice(0, 400) : 'Service Temporarily Unavailable',
        transientFailure: true,
        seenApiTraffic: interceptor.hasSeenApiTraffic(),
        noExplicitNoPhotoError: true,
      };
    }

    // Fallback scan across existing DOM images ONLY on a fresh (non-reused) session when no explicit error appeared
    if (extractedPhotos.length === 0 && !explicitNoPhotoOrInvalid && !portalAuthExpired && !isReusedSession) {
      extractedPhotos = await runExtract(false, 3_500);
      if (extractedPhotos.length > 0) {
        emit(100, 'completed');
        return {
          ok: true,
          photo: extractedPhotos[0],
          learnedApi: interceptor.getLearnedApiTrigger(nidaAttemptValue),
        };
      }
    }

    if (portalAuthExpired) {
      return {
        ok: false,
        error: 'Kikao kimeisha muda.',
        sessionExpired: true,
        seenApiTraffic: interceptor.hasSeenApiTraffic(),
        noExplicitNoPhotoError: false,
      };
    }

    const stillInFlightAfterWait = interceptor.hasInFlightApiRequests();
    if (stillInFlightAfterWait && !explicitNoPhotoOrInvalid) {
      return {
        ok: false,
        error: 'Tovuti ya NIDA imechelewa kujibu. Inajaribu tena kwa njia safi...',
        transientFailure: true,
        seenApiTraffic: true,
        noExplicitNoPhotoError: true,
      };
    }

    if (portalMessage) {
      return {
        ok: false,
        error: portalMessage.slice(0, 400),
        seenApiTraffic: interceptor.hasSeenApiTraffic(),
        noExplicitNoPhotoError: !explicitNoPhotoOrInvalid,
      };
    }

    return {
      ok: false,
      error: 'Picha haikupatikana kwa namba hiyo ya NIDA.',
      seenApiTraffic: interceptor.hasSeenApiTraffic(),
      noExplicitNoPhotoError: true,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Kikao kimekatika ghafla.';
    const isTransient =
      page.isClosed() || /closed|destroyed|detached|target|navigation|reset|aborted/i.test(msg);
    return {
      ok: false,
      error: sanitizeText(msg, 300),
      sessionExpired: isTransient,
      noExplicitNoPhotoError: false,
    };
  } finally {
    interceptor.detach();
  }
}

async function detectCompactFormatPreference(
  page: Page,
  nidaSelector: string
): Promise<{ preferCompact: boolean; strictDigitsOnly20: boolean }> {
  try {
    const loc = await findVisibleLocator(page, [nidaSelector]);
    if (!loc) return { preferCompact: false, strictDigitsOnly20: false };
    return await loc.evaluate((el) => {
      const input = el as HTMLInputElement;
      const maxLen = Number(input.maxLength || 0);
      const placeholder = input.getAttribute('placeholder') || '';
      if (maxLen === 20) {
        return { preferCompact: true, strictDigitsOnly20: true };
      }
      if (!placeholder.includes('-')) {
        return { preferCompact: true, strictDigitsOnly20: false };
      }
      return { preferCompact: false, strictDigitsOnly20: false };
    });
  } catch {
    return { preferCompact: false, strictDigitsOnly20: false };
  }
}

async function submitNidaOnReadyPage(params: {
  context: BrowserContext;
  page: Page;
  nidaSelector: string;
  nidaValue: string;
  isReusedSession?: boolean;
  cachedCompactPref?: boolean;
  blockedPhotoHashes?: Set<string>;
  emit: (percent: number, stage: PhotoLookupStage) => void;
}): Promise<
  | { ok: true; photo: ExtractedPhoto; learnedApi?: LearnedNidaApiTrigger | null; compactPref: boolean }
  | { ok: false; error: string; sessionExpired?: boolean; transientFailure?: boolean }
> {
  const {
    context,
    page,
    nidaSelector,
    nidaValue,
    isReusedSession,
    cachedCompactPref,
    blockedPhotoHashes,
    emit,
  } = params;
  const formatInfo = await detectCompactFormatPreference(page, nidaSelector);
  const preferCompactFirst =
    typeof cachedCompactPref === 'boolean' ? cachedCompactPref : formatInfo.preferCompact;
  const variants = buildNidaFormatVariants(nidaValue, preferCompactFirst);
  const attempts =
    formatInfo.strictDigitsOnly20 && variants.length > 0
      ? [variants[0]]
      : variants.length > 0
        ? variants
        : [nidaValue];

  emit(75, 'submitting_nida');
  const firstOutcome = await submitSingleAttempt({
    context,
    page,
    nidaSelector,
    nidaAttemptValue: attempts[0],
    isReusedSession,
    blockedPhotoHashes,
    emit,
  });

  if (firstOutcome.ok) {
    return { ...firstOutcome, compactPref: preferCompactFirst };
  }
  if (firstOutcome.sessionExpired || firstOutcome.transientFailure) {
    return firstOutcome;
  }

  // Only try alternate format (compact <-> dashed) if portal didn't already receive an API call
  // or explicitly asked for a different NIDA format/pattern
  const isFormatComplaint = /format|pattern|length|digit|dash|tarakimu|muundo/i.test(firstOutcome.error);
  const portalExplicitNotFound = !firstOutcome.noExplicitNoPhotoError && !isFormatComplaint;
  const alreadyProcessedApi = Boolean(firstOutcome.seenApiTraffic) && !isFormatComplaint;

  if (attempts.length > 1 && !portalExplicitNotFound && !alreadyProcessedApi) {
    const canStillSeeNida = await findVisibleLocator(page, [nidaSelector]);
    if (canStillSeeNida) {
      emit(92, 'extracting_photo');
      const retryOutcome = await submitSingleAttempt({
        context,
        page,
        nidaSelector,
        nidaAttemptValue: attempts[1],
        isReusedSession,
        isRetryAttempt: true,
        blockedPhotoHashes,
        emit,
      });
      if (retryOutcome.ok) {
        return { ...retryOutcome, compactPref: preferCompactFirst };
      }
      if (retryOutcome.sessionExpired || retryOutcome.transientFailure) {
        return retryOutcome;
      }
      return {
        ok: false,
        error: retryOutcome.error || firstOutcome.error,
      };
    }
  }

  return { ok: false, error: firstOutcome.error };
}

export async function runFullNidaPhotoLookup(params: {
  targetUrl: string;
  username: string;
  password: string;
  nidaNumber: string;
  onProgress?: (progress: { percent: number; stage: PhotoLookupStage }) => void;
}): Promise<DirectPhotoResult> {
  const LOOKUP_DEADLINE_MS = 112_000;
  let activeContextToClose: BrowserContext | null = null;
  let abortedByDeadline = false;

  const executeLookup = async (): Promise<DirectPhotoResult> => {
    const emit = (percent: number, stage: PhotoLookupStage) => {
      if (abortedByDeadline) return;
      try {
        params.onProgress?.({ percent, stage });
      } catch {
        // ignore callback errors
      }
    };

    const nidaValue = params.nidaNumber.trim();
    if (!nidaValue || nidaValue.length > 64) {
      return { ok: false, error: 'Tafadhali weka namba sahihi ya NIDA.' };
    }
    const normalizedNida = nidaValue.replace(/\D/g, '') || nidaValue;

    lastWarmParams = {
      targetUrl: params.targetUrl,
      username: params.username,
      password: params.password,
    };

    emit(5, 'starting');
    const validatedUrl = await validateExternalUrl(params.targetUrl);
    const key = makeSessionKey(validatedUrl.toString(), params.username);

    let claimedWarm = popWarmSession(key);
    if (!claimedWarm && activeWarmLookupPromise) {
      await withSoftTimeout(activeWarmLookupPromise.catch(() => undefined), 12_000, undefined);
      claimedWarm = popWarmSession(key);
    }
    if (!claimedWarm && warmResetInFlightPromise) {
      await withSoftTimeout(warmResetInFlightPromise.catch(() => null), 12_000, null);
      claimedWarm = popWarmSession(key);
    }
    if (!claimedWarm && warmInFlightPromise && warmInFlightKey === key) {
      emit(30, 'verifying_login');
      await withSoftTimeout(warmInFlightPromise.catch(() => null), 45_000, null);
      claimedWarm = popWarmSession(key);
    }

    if (claimedWarm) {
      emit(70, 'submitting_nida');
      let resolveActiveCheckout: () => void = () => {};
      const checkoutGate = new Promise<void>((r) => {
        resolveActiveCheckout = r;
      });
      activeWarmLookupPromise = checkoutGate;
      let sessionExpired = false;
      let shouldDiscard = false;
      try {
        const blockedPhotoHashes =
          claimedWarm.lastPhotoHash && claimedWarm.lastNidaNormalized !== normalizedNida
            ? new Set<string>([claimedWarm.lastPhotoHash])
            : undefined;

        // 1. Sub-second direct in-page API replay when endpoint pattern was already learned
        if (claimedWarm.learnedNidaApi) {
          const directReplay = await tryDirectInPageApiReplay({
            session: claimedWarm,
            nidaValue,
            normalizedNida,
            blockedPhotoHashes,
            emit,
          });
          if (directReplay.ok) {
            claimedWarm.lookupCount += 1;
            claimedWarm.lastUsedAt = Date.now();
            claimedWarm.lastNidaNormalized = normalizedNida;
            claimedWarm.lastPhotoHash = makePhotoHash(directReplay.photo);
            consecutiveWarmFailures = 0;
            return { ok: true, photo: directReplay.photo };
          }
          if (directReplay.sessionExpired) {
            sessionExpired = true;
            invalidateAuthState(key, claimedWarm.createdAt);
          } else {
            // Clear learned trigger and fall through seamlessly to normal DOM submit
            claimedWarm.learnedNidaApi = undefined;
            if (directReplay.transientFailure) {
              await new Promise<void>((r) => setTimeout(r, 250));
            }
          }
        }

        if (!sessionExpired) {
          const fastOutcome = await submitNidaOnReadyPage({
            context: claimedWarm.context,
            page: claimedWarm.page,
            nidaSelector: claimedWarm.nidaSelector,
            nidaValue,
            isReusedSession: claimedWarm.lookupCount > 0,
            cachedCompactPref: claimedWarm.cachedCompactPref,
            blockedPhotoHashes,
            emit,
          });

          claimedWarm.lookupCount += 1;
          claimedWarm.lastUsedAt = Date.now();
          claimedWarm.lastNidaNormalized = normalizedNida;
          if (fastOutcome.ok) {
            claimedWarm.lastPhotoHash = makePhotoHash(fastOutcome.photo);
            claimedWarm.cachedCompactPref = fastOutcome.compactPref;
            if (fastOutcome.learnedApi) {
              claimedWarm.learnedNidaApi = fastOutcome.learnedApi;
            }
            consecutiveWarmFailures = 0;
            return { ok: true, photo: fastOutcome.photo };
          }

          if (fastOutcome.sessionExpired) {
            sessionExpired = true;
            invalidateAuthState(key, claimedWarm.createdAt);
          } else if (fastOutcome.transientFailure) {
            // Never stay stuck on the same NIDA input view after "Service Temporarily Unavailable":
            // step back one step and re-enter the NIDA field cleanly, then retry immediately.
            emit(68, 'update_profile');
            const stepped = await stepBackAndReenterNidaInput({
              context: claimedWarm.context,
              page: claimedWarm.page,
              rootUrl: validatedUrl.toString(),
              profileUrl: cachedProfileUrls.get(key),
              key,
              username: params.username,
              password: params.password,
            });
            if (stepped.ok && stepped.nidaSelector && !stepped.sessionExpired) {
              claimedWarm.nidaSelector = stepped.nidaSelector;
              const retryOutcome = await submitNidaOnReadyPage({
                context: claimedWarm.context,
                page: claimedWarm.page,
                nidaSelector: claimedWarm.nidaSelector,
                nidaValue,
                isReusedSession: true,
                cachedCompactPref: claimedWarm.cachedCompactPref,
                blockedPhotoHashes,
                emit,
              });
              claimedWarm.lookupCount += 1;
              claimedWarm.lastUsedAt = Date.now();
              if (retryOutcome.ok) {
                claimedWarm.lastPhotoHash = makePhotoHash(retryOutcome.photo);
                claimedWarm.cachedCompactPref = retryOutcome.compactPref;
                if (retryOutcome.learnedApi) {
                  claimedWarm.learnedNidaApi = retryOutcome.learnedApi;
                }
                consecutiveWarmFailures = 0;
                return { ok: true, photo: retryOutcome.photo };
              }
              if (retryOutcome.sessionExpired) {
                sessionExpired = true;
                invalidateAuthState(key, claimedWarm.createdAt);
              } else if (retryOutcome.transientFailure) {
                shouldDiscard = true;
                invalidateAuthState(key, claimedWarm.createdAt);
              } else {
                if (isAiBackupRobotEnabled() && !abortedByDeadline) {
                  emit(86, 'extracting_photo');
                  const aiWarmRes = await drivePageWithAiBackupRobot({
                    context: claimedWarm.context,
                    page: claimedWarm.page,
                    rootUrl: validatedUrl.toString(),
                    username: params.username,
                    password: params.password,
                    nidaNumber: nidaValue,
                    maxSteps: 4,
                    blockedPhotoHashes,
                    onStepBackReload: async () => {
                      await stepBackAndReenterNidaInput({
                        context: claimedWarm.context,
                        page: claimedWarm.page,
                        rootUrl: validatedUrl.toString(),
                        profileUrl: cachedProfileUrls.get(key),
                        key,
                        username: params.username,
                        password: params.password,
                      });
                    },
                  });
                  if (aiWarmRes.ok) {
                    claimedWarm.lastPhotoHash = makePhotoHash(aiWarmRes.photo);
                    consecutiveWarmFailures = 0;
                    emit(100, 'completed');
                    return { ok: true, photo: aiWarmRes.photo };
                  }
                }
                return { ok: false, error: retryOutcome.error };
              }
            } else {
              if (stepped.sessionExpired) {
                sessionExpired = true;
              } else {
                shouldDiscard = true;
              }
              invalidateAuthState(key, claimedWarm.createdAt);
            }
          } else {
            if (isAiBackupRobotEnabled() && !abortedByDeadline) {
              emit(86, 'extracting_photo');
              const aiWarmRes = await drivePageWithAiBackupRobot({
                context: claimedWarm.context,
                page: claimedWarm.page,
                rootUrl: validatedUrl.toString(),
                username: params.username,
                password: params.password,
                nidaNumber: nidaValue,
                maxSteps: 4,
                blockedPhotoHashes,
                onStepBackReload: async () => {
                  await stepBackAndReenterNidaInput({
                    context: claimedWarm.context,
                    page: claimedWarm.page,
                    rootUrl: validatedUrl.toString(),
                    profileUrl: cachedProfileUrls.get(key),
                    key,
                    username: params.username,
                    password: params.password,
                  });
                },
              });
              if (aiWarmRes.ok) {
                claimedWarm.lastPhotoHash = makePhotoHash(aiWarmRes.photo);
                consecutiveWarmFailures = 0;
                emit(100, 'completed');
                return { ok: true, photo: aiWarmRes.photo };
              }
            }
            return { ok: false, error: fastOutcome.error };
          }
        }
      } catch {
        shouldDiscard = true;
      } finally {
        const toReset = claimedWarm;
        try {
          if (
            sessionExpired ||
            shouldDiscard ||
            abortedByDeadline ||
            toReset.lookupCount >= WARM_MAX_LOOKUPS_PER_CONTEXT
          ) {
            await safeCloseContext(toReset.context);
            if (!abortedByDeadline && !sessionExpired && !shouldDiscard) {
              prewarmNidaBot({
                targetUrl: params.targetUrl,
                username: params.username,
                password: params.password,
              });
            }
          } else {
            const reparkedFast = await tryFastReparkWarmSession(toReset);
            if (!reparkedFast && !warmPool.includes(toReset)) {
              const resetPromise = resetSingleParkedSession(
                toReset,
                {
                  targetUrl: params.targetUrl,
                  username: params.username,
                  password: params.password,
                },
                false
              );
              warmResetInFlightPromise = resetPromise.finally(() => {
                if (warmResetInFlightPromise === resetPromise) {
                  warmResetInFlightPromise = null;
                }
              });
            }
          }
        } finally {
          if (activeWarmLookupPromise === checkoutGate) {
            activeWarmLookupPromise = null;
          }
          resolveActiveCheckout();
        }
      }
    }

    if (abortedByDeadline) {
      return { ok: false, error: 'Tovuti ya NIDA imechelewa kujibu. Tafadhali jaribu tena.' };
    }

    const runFreshLookupPass = async (
      ignoreSnapshot: boolean
    ): Promise<{ result: DirectPhotoResult; retryFreshLogin: boolean; transientFailure?: boolean }> => {
      const usedSnapshot = !ignoreSnapshot && hasValidAuthSnapshot(key);
      const context = await createContextWithAuth(validatedUrl, key, ignoreSnapshot);
      activeContextToClose = context;
      const page = await context.newPage();
      page.setDefaultTimeout(15_000);
      let keepAsWarm = false;

      try {
        const ready = await navigateLoginAndReachNidaInput({
          context,
          page,
          validatedUrl,
          key,
          username: params.username,
          password: params.password,
          navigationTimeoutMs: 55_000,
          emit,
        });

        if (!ready.ok) {
          return { result: { ok: false, error: ready.error }, retryFreshLogin: false };
        }

        if (abortedByDeadline) {
          return {
            result: { ok: false, error: 'Tovuti ya NIDA imechelewa kujibu. Tafadhali jaribu tena.' },
            retryFreshLogin: false,
          };
        }

        const outcome = await submitNidaOnReadyPage({
          context,
          page,
          nidaSelector: ready.nidaSelector,
          nidaValue,
          emit,
        });

        if (outcome.ok || (!outcome.sessionExpired && !outcome.transientFailure)) {
          consecutiveWarmFailures = 0;
          if (!abortedByDeadline && warmPool.length < TARGET_WARM_POOL_SIZE) {
            keepAsWarm = true;
            activeContextToClose = null;
            const now = Date.now();
            const promoted: WarmParkedSession = {
              key,
              context,
              page,
              nidaSelector: ready.nidaSelector,
              createdAt: now,
              lastUsedAt: now,
              lastKeepaliveAt: now,
              lastPageRefreshAt: now,
              lookupCount: 1,
              lastNidaNormalized: normalizedNida,
              ...(outcome.ok
                ? {
                    lastPhotoHash: makePhotoHash(outcome.photo),
                    cachedCompactPref: outcome.compactPref,
                    ...(outcome.learnedApi ? { learnedNidaApi: outcome.learnedApi } : {}),
                  }
                : {}),
            };
            const reparkedFast = await tryFastReparkWarmSession(promoted);
            if (!reparkedFast && !warmPool.includes(promoted)) {
              const resetPromise = resetSingleParkedSession(
                promoted,
                {
                  targetUrl: params.targetUrl,
                  username: params.username,
                  password: params.password,
                },
                false
              );
              warmResetInFlightPromise = resetPromise.finally(() => {
                if (warmResetInFlightPromise === resetPromise) {
                  warmResetInFlightPromise = null;
                }
              });
            }
          }
          if (outcome.ok) {
            return { result: { ok: true, photo: outcome.photo }, retryFreshLogin: false };
          }
          return { result: { ok: false, error: outcome.error }, retryFreshLogin: false };
        }

        invalidateAuthState(key);
        return {
          result: { ok: false, error: outcome.error },
          retryFreshLogin: !abortedByDeadline && (usedSnapshot || Boolean(outcome.sessionExpired)),
          transientFailure: Boolean(outcome.transientFailure),
        };
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : 'Hitilafu isiyotarajiwa imetokea.';
        return { result: { ok: false, error: sanitizeText(errMsg, 300) }, retryFreshLogin: false };
      } finally {
        if (!keepAsWarm) {
          activeContextToClose = null;
          await safeCloseContext(context);
          if (!abortedByDeadline && warmPool.length < TARGET_WARM_POOL_SIZE && !warmInFlightPromise) {
            setImmediate(() =>
              prewarmNidaBot({
                targetUrl: params.targetUrl,
                username: params.username,
                password: params.password,
              })
            );
          }
        }
      }
    };

    const firstCold = await runFreshLookupPass(false);
    let finalColdResult: DirectPhotoResult = firstCold.result;
    if ((firstCold.retryFreshLogin || firstCold.transientFailure) && !abortedByDeadline) {
      if (firstCold.transientFailure) {
        await new Promise<void>((r) => setTimeout(r, 350));
      }
      const secondCold = await runFreshLookupPass(true);
      finalColdResult = secondCold.result;
    }

    if (!finalColdResult.ok && !abortedByDeadline && isAiBackupRobotEnabled()) {
      emit(80, 'submitting_nida');
      let aiContext: BrowserContext | null = null;
      try {
        aiContext = await createContextWithAuth(validatedUrl, key, true);
        activeContextToClose = aiContext;
        const aiPage = await aiContext.newPage();
        aiPage.setDefaultTimeout(15_000);
        await aiPage
          .goto(validatedUrl.toString(), { waitUntil: 'domcontentloaded', timeout: 45_000 })
          .catch(() => {});

        emit(88, 'extracting_photo');
        const aiOutcome = await drivePageWithAiBackupRobot({
          context: aiContext,
          page: aiPage,
          rootUrl: validatedUrl.toString(),
          username: params.username,
          password: params.password,
          nidaNumber: nidaValue,
          maxSteps: 8,
          onStepBackReload: async () => {
            await stepBackAndReenterNidaInput({
              context: aiContext!,
              page: aiPage,
              rootUrl: validatedUrl.toString(),
              profileUrl: cachedProfileUrls.get(key),
              key,
              username: params.username,
              password: params.password,
            });
          },
        });

        if (aiOutcome.ok) {
          consecutiveWarmFailures = 0;
          await captureAuthSnapshot(key, aiContext, aiPage, true);
          emit(100, 'completed');
          return { ok: true, photo: aiOutcome.photo };
        }
        return { ok: false, error: aiOutcome.error || finalColdResult.error };
      } catch {
        // return original cold error if AI backup setup itself errored
      } finally {
        if (activeContextToClose === aiContext) {
          activeContextToClose = null;
        }
        await safeCloseContext(aiContext);
      }
    }

    return finalColdResult;
  };

  let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      executeLookup(),
      new Promise<DirectPhotoResult>((resolve) => {
        deadlineTimer = setTimeout(() => {
          abortedByDeadline = true;
          const ctx = activeContextToClose;
          activeContextToClose = null;
          void safeCloseContext(ctx);
          resolve({
            ok: false,
            error: 'Tovuti ya NIDA imechelewa kujibu. Tafadhali jaribu tena.',
          });
        }, LOOKUP_DEADLINE_MS);
        deadlineTimer.unref?.();
      }),
    ]);
  } finally {
    if (deadlineTimer) clearTimeout(deadlineTimer);
  }
}
