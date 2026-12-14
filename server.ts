import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  cancelSession,
  getWarmBotReadiness,
  prewarmNidaBot,
  runFullNidaPhotoLookup,
  shutdownBotEngine,
  startBotLoginAndOpenProfile,
  submitNidaAndGetResult,
  type SelectorOverrides,
} from './server/botEngine.ts';
import { sanitizeText } from './server/security.ts';
import { RequestQueue } from './server/requestQueue.ts';
import { ApiKeyRegistry, normalizeIp, parseApiKeys } from './server/apiKeys.ts';
import { NidaPhotoCache } from './server/photoCache.ts';
import {
  claimPaidPayment,
  getPaymentStatus,
  getPrice,
  handleWebhookPayload,
  PAYMENTS_REQUIRED,
  paymentsEnabled,
  releasePayment,
  startPayment,
  verifyWebhookSignature,
} from './server/payments.ts';
import {
  claimInitialPassword,
  createAppSession,
  getAuthMode,
  revokeAppSessionToken,
  verifyAppSessionToken,
  verifyLoginPassword,
} from './server/auth.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

// Caps how many Chromium sessions (fetch-photo / start / submit-nida) can run
// at the same moment. Extra requests wait their turn instead of piling on
// and exhausting the server's RAM. Tune with MAX_CONCURRENT_BOT_SESSIONS
const totalMemMb = Math.round(os.totalmem() / (1024 * 1024));
const defaultMaxSessions = totalMemMb > 0 && totalMemMb < 2500 ? 2 : 4;
const MAX_CONCURRENT_BOT_SESSIONS = Number(process.env.MAX_CONCURRENT_BOT_SESSIONS) || defaultMaxSessions;
const botQueue = new RequestQueue(MAX_CONCURRENT_BOT_SESSIONS);
const photoCache = new NidaPhotoCache();

function extractBearerToken(req: Request): string | undefined {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return undefined;
  return header.slice(7).trim();
}

// ---------------------------------------------------------------------------
// Public integration API (/api/v1/nida-photo)
//
// Supports one API key PER external system — set API_KEYS as a comma list
// of "key:systemName" pairs. A legacy single API_KEY/API_CLIENT_NAME is also
// accepted and merged in, for anyone upgrading from the single-key version.
//
// Each key is locked to whichever system uses it first (see
// server/apiKeys.ts). So even if a key leaks or gets copy-pasted into a
// second, different system, that second system gets rejected — a key can
// never be actively used by more than one system at a time.
// ---------------------------------------------------------------------------
const configuredApiKeys = parseApiKeys(process.env.API_KEYS);
const legacyKey = process.env.API_KEY?.trim();
if (legacyKey) {
  configuredApiKeys.push({ key: legacyKey, clientName: process.env.API_CLIENT_NAME?.trim() || 'external-system' });
}
const apiKeyRegistry = new ApiKeyRegistry(configuredApiKeys);

function logApiEvent(event: Record<string, unknown>): void {
  // Structured, single-line logs — easy to grep/ship to a log drain.
  // Deliberately never logs the photo itself, only metadata about the request.
  console.log(JSON.stringify({ at: new Date().toISOString(), ...event }));
}

async function createApp(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Dalipay webhook — lazima isomwe kama body ghafi (kuthibitisha saini), kwa hiyo
  // iko KABLA ya express.json(). Webhook URL: https://DOMAIN-YAKO/webhook/dalipay
  app.post('/webhook/dalipay', express.raw({ type: '*/*', limit: '64kb' }), (req: Request, res: Response) => {
    if (!process.env.DALIPAY_CALLBACK_SECRET?.trim()) {
      res.status(500).json({ error: 'callback secret not configured' });
      return;
    }
    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from('');
    const signature = String(req.headers['x-signature'] || '');
    if (!verifyWebhookSignature(rawBody, signature)) {
      console.error('Invalid Dalipay webhook signature');
      res.status(401).json({ error: 'invalid signature' });
      return;
    }
    let payload: Parameters<typeof handleWebhookPayload>[0];
    try {
      payload = JSON.parse(rawBody.toString('utf-8') || '{}');
    } catch {
      res.status(400).json({ error: 'invalid json' });
      return;
    }
    const known = handleWebhookPayload(payload);
    res.status(200).json({ status: known ? 'received' : 'unknown_payment' });
  });

  app.use(express.json({ limit: '64kb' }));

  // Simple in-memory rate limit for bot endpoints (per IP, per minute).
  const hits = new Map<string, { count: number; resetAt: number }>();
  const MAX_PER_MIN = Number(process.env.RATE_LIMIT_PER_MIN) || 10;
  const rateLimitByIp = (req: Request, res: Response, next: () => void) => {
    const now = Date.now();
    const key = req.ip || 'unknown';
    const entry = hits.get(key);
    if (!entry || entry.resetAt < now) {
      hits.set(key, { count: 1, resetAt: now + 60_000 });
      next();
      return;
    }
    entry.count += 1;
    if (entry.count > MAX_PER_MIN) {
      res.status(429).json({ error: 'Maombi mengi mno. Subiri dakika moja.' });
      return;
    }
    next();
  };
  const authHits = new Map<string, { count: number; resetAt: number }>();
  const authRateLimitByIp = (req: Request, res: Response, next: () => void) => {
    const now = Date.now();
    const key = req.ip || 'unknown';
    const entry = authHits.get(key);
    if (!entry || entry.resetAt < now) {
      authHits.set(key, { count: 1, resetAt: now + 60_000 });
      next();
      return;
    }
    entry.count += 1;
    if (entry.count > 15) {
      res.status(429).json({ error: 'Majaribio mengi ya kuingia. Subiri dakika moja.' });
      return;
    }
    next();
  };

  const requireAppAuth = (req: Request, res: Response, next: () => void) => {
    const token = extractBearerToken(req);
    if (!verifyAppSessionToken(token)) {
      res.status(401).json({ error: 'Tafadhali ingia kwanza kwa kuweka nenosiri.' });
      return;
    }
    next();
  };

  // Zero-auth 24/7 uptime & healthcheck endpoint (Railway Healthcheck, UptimeRobot, Cron monitors)
  const handleHealth = (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    const readiness = getWarmBotReadiness();
    res.status(200).json({
      ok: true,
      status: 'up',
      uptimeSec: Math.round(process.uptime()),
      warmReadyCount: readiness.warmReadyCount,
      warmingInProgress: readiness.warmingInProgress,
      activeLookupSessions: readiness.activeLookupSessions,
      queueActive: botQueue.activeCount,
      queueWaiting: botQueue.queuedCount,
    });
  };
  app.get('/health', handleHealth);
  app.get('/healthz', handleHealth);
  app.get('/api/health', handleHealth);

  // ---------------------------------------------------------------------
  // Uthibitishaji wa nenosiri pekee (Password-only login)
  // ---------------------------------------------------------------------
  app.get('/api/auth/status', (req: Request, res: Response) => {
    const token = extractBearerToken(req);
    res.json({
      authenticated: verifyAppSessionToken(token),
      mode: getAuthMode(),
    });
  });

  app.post('/api/auth/setup', authRateLimitByIp, (req: Request, res: Response) => {
    if (getAuthMode() !== 'needs_setup') {
      res.status(409).json({ error: 'Nenosiri tayari limeshawekwa.' });
      return;
    }
    const body = req.body as { password?: unknown };
    const password = typeof body.password === 'string' ? body.password : '';
    const claimed = claimInitialPassword(password);
    if (!claimed.ok) {
      res.status(400).json({ error: claimed.error || 'Nenosiri halikubaliki.' });
      return;
    }
    const token = createAppSession();
    setImmediate(() => {
      prewarmNidaBot({
        targetUrl: process.env.TARGET_PORTAL_URL?.trim() || '',
        username: process.env.BOT_USERNAME?.trim() || '',
        password: process.env.BOT_PASSWORD || '',
      });
    });
    res.json({ ok: true, token, mode: getAuthMode() });
  });

  app.post('/api/auth/login', authRateLimitByIp, (req: Request, res: Response) => {
    const mode = getAuthMode();
    if (mode === 'needs_setup') {
      res.status(409).json({ error: 'Weka nenosiri la kwanza kwanza.', mode });
      return;
    }
    const body = req.body as { password?: unknown };
    const password = typeof body.password === 'string' ? body.password : '';
    if (!verifyLoginPassword(password)) {
      res.status(401).json({ error: 'Nenosiri si sahihi. Jaribu tena.' });
      return;
    }
    const token = createAppSession();
    setImmediate(() => {
      prewarmNidaBot({
        targetUrl: process.env.TARGET_PORTAL_URL?.trim() || '',
        username: process.env.BOT_USERNAME?.trim() || '',
        password: process.env.BOT_PASSWORD || '',
      });
    });
    res.json({ ok: true, token, mode });
  });

  app.post('/api/auth/logout', (req: Request, res: Response) => {
    revokeAppSessionToken(extractBearerToken(req));
    res.json({ ok: true });
  });

  app.use('/api', (_req: Request, res: Response, next: () => void) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  app.use('/api/bot', requireAppAuth, rateLimitByIp);
  app.use('/api/admin', requireAppAuth, rateLimitByIp);

  // Check whether required server-side portal configuration is present (never expose URL or credentials)
  app.get('/api/bot/env-status', (_req: Request, res: Response) => {
    const hasTargetUrl = Boolean(process.env.TARGET_PORTAL_URL?.trim());
    const hasUsername = Boolean(process.env.BOT_USERNAME?.trim());
    const hasPassword = Boolean(process.env.BOT_PASSWORD?.trim());
    res.json({
      configured: hasTargetUrl && hasUsername && hasPassword,
      hasTargetUrl,
      hasUsername,
      hasPassword,
    });
  });

  // ---------------------------------------------------------------------
  // Usimamizi wa Funguo za API (Admin API Hub — zinahifadhiwa kwa hash pekee)
  // ---------------------------------------------------------------------
  app.get('/api/admin/keys', async (_req: Request, res: Response) => {
    await apiKeyRegistry.ensureLoaded(true);
    res.json({
      ok: true,
      keys: apiKeyRegistry.listPublicKeys(),
      auditEvents: apiKeyRegistry.getRecentAuditEvents(),
      storageStatus: apiKeyRegistry.getStorageStatus(),
    });
  });

  app.post('/api/admin/keys', async (req: Request, res: Response) => {
    try {
      const body = req.body as {
        clientName?: unknown;
        dailyLimit?: unknown;
      };
      const clientName = typeof body.clientName === 'string' ? body.clientName : '';
      const dailyLimit =
        typeof body.dailyLimit === 'number'
          ? body.dailyLimit
          : body.dailyLimit !== undefined
            ? Number(body.dailyLimit)
            : 100;

      const created = await apiKeyRegistry.createDashboardKey({
        clientName,
        dailyLimit: Number.isFinite(dailyLimit) ? dailyLimit : 100,
      });

      res.status(201).json({
        ok: true,
        rawKey: created.rawKey,
        item: created.item,
        storageStatus: apiKeyRegistry.getStorageStatus(),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Imeshindikana kutengeneza funguo ya API.';
      res.status(400).json({ ok: false, error: sanitizeText(msg, 220) });
    }
  });

  app.patch('/api/admin/keys/:id', async (req: Request, res: Response) => {
    const body = req.body as { clientName?: unknown; dailyLimit?: unknown; active?: unknown };
    const parsedLimit =
      typeof body.dailyLimit === 'number'
        ? body.dailyLimit
        : body.dailyLimit !== undefined && body.dailyLimit !== ''
          ? Number(body.dailyLimit)
          : undefined;
    const updated = await apiKeyRegistry.updateKey(String(req.params.id || ''), {
      ...(typeof body.clientName === 'string' ? { clientName: body.clientName } : {}),
      ...(parsedLimit !== undefined && Number.isFinite(parsedLimit) ? { dailyLimit: parsedLimit } : {}),
      ...(typeof body.active === 'boolean' ? { active: body.active } : {}),
    });
    if (!updated) {
      res.status(404).json({ ok: false, error: 'Funguo haikupatikana.' });
      return;
    }
    res.json({ ok: true, item: updated });
  });

  app.post('/api/admin/keys/:id/reset-usage', async (req: Request, res: Response) => {
    const updated = await apiKeyRegistry.resetDailyUsage(String(req.params.id || ''));
    if (!updated) {
      res.status(404).json({ ok: false, error: 'Funguo haikupatikana.' });
      return;
    }
    res.json({ ok: true, item: updated });
  });

  app.post('/api/admin/keys/:id/rotate', async (req: Request, res: Response) => {
    const rotated = await apiKeyRegistry.rotateKey(String(req.params.id || ''));
    if (!rotated) {
      res.status(404).json({ ok: false, error: 'Funguo haikupatikana au haiwezi kubadilishwa.' });
      return;
    }
    res.json({ ok: true, rawKey: rotated.rawKey, item: rotated.item });
  });

  app.post('/api/admin/keys/:id/toggle', async (req: Request, res: Response) => {
    const updated = await apiKeyRegistry.toggleActive(String(req.params.id || ''));
    if (!updated) {
      res.status(404).json({ ok: false, error: 'Funguo haikupatikana.' });
      return;
    }
    res.json({ ok: true, item: updated });
  });

  app.delete('/api/admin/keys/:id', async (req: Request, res: Response) => {
    const outcome = await apiKeyRegistry.deleteKey(String(req.params.id || ''));
    if (!outcome.deleted) {
      res.status(400).json({ ok: false, error: outcome.reason || 'Imeshindikana kufuta funguo.' });
      return;
    }
    res.json({ ok: true });
  });

  // ---------------------------------------------------------------------
  // Malipo (Dalipay): mteja analipa KWANZA, picha inatolewa baada ya malipo kuthibitishwa.
  // ---------------------------------------------------------------------
  app.get('/api/pay/config', (_req: Request, res: Response) => {
    res.json({ enabled: paymentsEnabled(), price: getPrice() });
  });

  app.post('/api/pay/start', requireAppAuth, rateLimitByIp, async (req: Request, res: Response) => {
    const body = req.body as { nidaNumber?: unknown; phone?: unknown };
    const nidaNumber = typeof body.nidaNumber === 'string' ? body.nidaNumber.trim() : '';
    const phone = typeof body.phone === 'string' ? body.phone.trim() : '';
    if (!nidaNumber || nidaNumber.length > 64) {
      res.status(400).json({ error: 'Tafadhali andika namba sahihi ya NIDA.' });
      return;
    }
    if (!phone || phone.length > 20) {
      res.status(400).json({ error: 'Tafadhali andika namba ya simu ya kulipia.' });
      return;
    }
    const result = await startPayment(nidaNumber, phone);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }

    setImmediate(() => {
      prewarmNidaBot({
        targetUrl: process.env.TARGET_PORTAL_URL?.trim() || '',
        username: process.env.BOT_USERNAME?.trim() || '',
        password: process.env.BOT_PASSWORD || '',
      });
    });

    res.json({ paymentId: result.paymentId, amount: result.amount });
  });

  // Polling ya hali ya malipo (haina rate limit ya IP kwa sababu mteja anaiuliza kila sekunde chache).
  app.get('/api/pay/status/:id', requireAppAuth, async (req: Request, res: Response) => {
    const result = await getPaymentStatus(String(req.params.id || ''));
    res.json(result);
  });

  // ---------------------------------------------------------------------
  // Public integration API v1 (/api/v1/ping, /api/v1/quota & /api/v1/nida-photo)
  //
  // Multi-system compatible (no IP lock) with per-key daily quota & auto-reset.
  // ---------------------------------------------------------------------
  const apiBruteForce = new Map<string, { failures: number; blockedUntil: number }>();

  // Prune expired IP rate-limit & brute-force maps every 5 minutes for multi-day 24/7 memory hygiene
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits.entries()) {
      if (v.resetAt < now) hits.delete(k);
    }
    for (const [k, v] of authHits.entries()) {
      if (v.resetAt < now) authHits.delete(k);
    }
    for (const [k, v] of apiBruteForce.entries()) {
      if (v.blockedUntil > 0 && v.blockedUntil < now) apiBruteForce.delete(k);
    }
  }, 5 * 60_000).unref();

  const setQuotaHeaders = (
    res: Response,
    quota: { dailyLimit: number; dailyUsed: number; dailyRemaining: number | null; dailyDate: string }
  ) => {
    res.setHeader('X-Daily-Limit', quota.dailyLimit === 0 ? 'unlimited' : String(quota.dailyLimit));
    res.setHeader('X-Daily-Used', String(quota.dailyUsed));
    res.setHeader(
      'X-Daily-Remaining',
      quota.dailyRemaining === null ? 'unlimited' : String(quota.dailyRemaining)
    );
    res.setHeader('X-Daily-Date', quota.dailyDate);
  };

  const authenticateExternalApi = async (
    req: Request,
    res: Response,
    consumeDaily: boolean
  ): Promise<Extract<ReturnType<ApiKeyRegistry['check']>, { status: 'ok' }> | null> => {
    const clientIp = normalizeIp(req.ip);
    const now = Date.now();
    const ban = apiBruteForce.get(clientIp);
    if (ban && ban.blockedUntil > now) {
      res.status(429).json({
        ok: false,
        code: 'TOO_MANY_FAILED_ATTEMPTS',
        error: 'Majaribio mengi yasiyo sahihi. Jaribu tena baada ya dakika 5.',
      });
      return null;
    }

    // Block cross-origin browser requests to prevent exposing API keys in public client websites
    const secFetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
    if (secFetchSite === 'cross-site') {
      res.status(403).json({
        ok: false,
        code: 'CROSS_SITE_BLOCKED',
        error: 'API hii hairuhusiwi kuitwa moja kwa moja kutoka kwenye kivinjari cha tovuti nyingine. Tumia backend/seva.',
      });
      return null;
    }

    await apiKeyRegistry.ensureLoaded();

    if (apiKeyRegistry.configuredCount === 0) {
      await apiKeyRegistry.ensureLoaded(true);
    }

    if (apiKeyRegistry.configuredCount === 0) {
      res.status(501).json({
        ok: false,
        code: 'NO_API_KEYS_CONFIGURED',
        error: 'Hakuna funguo ya API iliyowashwa. Tengeneza funguo mpya kwenye dashibodi ya API.',
      });
      return null;
    }

    const providedKey =
      req.headers['x-api-key']?.toString().trim() || extractBearerToken(req) || '';

    if (!providedKey) {
      res.status(401).json({
        ok: false,
        code: 'MISSING_API_KEY',
        error: 'Tuma funguo ya API kupitia header X-API-Key au Authorization: Bearer.',
      });
      return null;
    }

    const meta = ApiKeyRegistry.extractMetadata(req);
    let keyCheck = apiKeyRegistry.check(providedKey, meta, { consumeDaily });

    if (keyCheck.status === 'unknown_key') {
      await apiKeyRegistry.ensureLoaded(true);
      keyCheck = apiKeyRegistry.check(providedKey, meta, { consumeDaily });
    }

    if (keyCheck.status === 'unknown_key') {
      const entry = apiBruteForce.get(clientIp) || { failures: 0, blockedUntil: 0 };
      entry.failures += 1;
      if (entry.failures >= 12) {
        entry.blockedUntil = now + 5 * 60_000;
      }
      apiBruteForce.set(clientIp, entry);
      logApiEvent({ endpoint: req.path, event: 'auth_failed', ip: clientIp });
      res.status(401).json({
        ok: false,
        code: 'INVALID_API_KEY',
        error: 'Funguo ya API si sahihi.',
      });
      return null;
    }

    if (keyCheck.status === 'revoked') {
      res.status(403).json({
        ok: false,
        code: 'API_KEY_DISABLED',
        error: 'Funguo hii ya API imesitishwa kwa sasa. Wasiliana na msimamizi.',
      });
      return null;
    }

    if (keyCheck.status === 'daily_limit_reached') {
      setQuotaHeaders(res, {
        dailyLimit: keyCheck.dailyLimit,
        dailyUsed: keyCheck.dailyUsed,
        dailyRemaining: 0,
        dailyDate: keyCheck.dailyDate,
      });
      res.status(429).json({
        ok: false,
        code: 'DAILY_LIMIT_REACHED',
        error: `Kikomo chako cha maombi ${keyCheck.dailyLimit} kwa siku kimefikiwa. Kitarejea kesho saa 6:00 usiku (EAT) au muombe msimamizi akuongezee.`,
        quota: {
          dailyLimit: keyCheck.dailyLimit,
          dailyUsed: keyCheck.dailyUsed,
          dailyRemaining: 0,
          resetsDate: keyCheck.dailyDate,
        },
      });
      return null;
    }

    apiBruteForce.delete(clientIp);
    setQuotaHeaders(res, {
      dailyLimit: keyCheck.dailyLimit,
      dailyUsed: keyCheck.dailyUsed,
      dailyRemaining: keyCheck.dailyRemaining,
      dailyDate: keyCheck.dailyDate,
    });
    return keyCheck;
  };

  // Instant connectivity & daily quota inspection (0 quota cost)
  const handlePingOrQuota = async (req: Request, res: Response) => {
    const auth = await authenticateExternalApi(req, res, false);
    if (!auth) return;
    res.json({
      ok: true,
      status: 'active',
      clientName: auth.clientName,
      multiSystem: true,
      quota: {
        dailyLimit: auth.dailyLimit,
        dailyUsed: auth.dailyUsed,
        dailyRemaining: auth.dailyRemaining,
        resetsDate: auth.dailyDate,
      },
      message: 'Funguo ya API ni sahihi na iko tayari kutumika.',
    });
  };

  app.get('/api/v1/ping', handlePingOrQuota);
  app.get('/api/v1/quota', handlePingOrQuota);

  const handleV1NidaLookup = async (req: Request, res: Response, rawNidaInput: string) => {
    res.setTimeout(180_000);
    const startedAt = Date.now();

    // First verify key is valid & active without burning quota yet
    const preAuth = await authenticateExternalApi(req, res, false);
    if (!preAuth) return;

    const cleanNida = rawNidaInput.trim();
    const digitsOnly = cleanNida.replace(/\D/g, '');
    if (!cleanNida || cleanNida.length > 32 || !/^[0-9-]+$/.test(cleanNida) || digitsOnly.length < 10) {
      res.status(400).json({
        ok: false,
        code: 'INVALID_NIDA_FORMAT',
        error: 'Tuma namba sahihi ya NIDA yenye tarakimu 20 (mfano: "19900101123450000112").',
      });
      return;
    }

    const targetUrl = process.env.TARGET_PORTAL_URL?.trim() || '';
    const username = process.env.BOT_USERNAME?.trim() || '';
    const password = process.env.BOT_PASSWORD || '';

    if (!targetUrl || !username || !password) {
      res.status(500).json({
        ok: false,
        code: 'SERVER_CONFIG_INCOMPLETE',
        error: 'Mipangilio ya seva haijakamilika. Wasiliana na msimamizi.',
      });
      return;
    }

    // Now consume 1 daily request credit
    const auth = await authenticateExternalApi(req, res, true);
    if (!auth) return;

    logApiEvent({
      endpoint: 'nida-photo',
      event: 'request_received',
      client: auth.clientName,
      dailyUsed: auth.dailyUsed,
      dailyLimit: auth.dailyLimit,
      queuedAhead: Math.max(0, botQueue.activeCount - MAX_CONCURRENT_BOT_SESSIONS + 1),
    });

    const bypassCache = String(req.query.fresh || '') === '1';
    const abortController = new AbortController();
    const onApiClose = () => {
      if (!res.writableFinished) {
        abortController.abort();
      }
    };
    res.on('close', onApiClose);

    try {
      const result = await photoCache.runDeduplicated(cleanNida, bypassCache, () =>
        botQueue.run(
          () => runFullNidaPhotoLookup({ targetUrl, username, password, nidaNumber: cleanNida }),
          { signal: abortController.signal, timeoutMs: 120_000 }
        )
      );
      res.off('close', onApiClose);
      const durationMs = Date.now() - startedAt;

      if (!result.ok || !result.photo) {
        apiKeyRegistry.recordAudit({
          event: 'lookup_no_photo',
          clientName: auth.clientName,
          maskedKey: auth.maskedKey,
          ip: normalizeIp(req.ip),
          systemId: auth.systemLabel,
          detail: result.error || 'Picha haikupatikana.',
        });
        logApiEvent({
          endpoint: 'nida-photo',
          event: 'lookup_failed',
          client: auth.clientName,
          durationMs,
        });
        res.status(422).json({
          ok: false,
          code: 'PHOTO_NOT_FOUND',
          error: result.error || 'Picha haikupatikana kwa namba hiyo ya NIDA.',
          quota: {
            dailyLimit: auth.dailyLimit,
            dailyUsed: auth.dailyUsed,
            dailyRemaining: auth.dailyRemaining,
            resetsDate: auth.dailyDate,
          },
        });
        return;
      }

      apiKeyRegistry.markLookupSuccess(auth.keyId);
      apiKeyRegistry.recordAudit({
        event: 'lookup_succeeded',
        clientName: auth.clientName,
        maskedKey: auth.maskedKey,
        ip: normalizeIp(req.ip),
        systemId: auth.systemLabel,
        detail: result.cached
          ? 'Picha imetolewa papo hapo (cache).'
          : `Picha imetolewa ndani ya ${(durationMs / 1000).toFixed(1)}s.`,
      });
      logApiEvent({
        endpoint: 'nida-photo',
        event: 'lookup_succeeded',
        client: auth.clientName,
        cached: result.cached,
        durationMs,
      });

      const wantsBinaryPng =
        String(req.query.format || '').toLowerCase() === 'png' ||
        req.headers.accept === 'image/png';
      const rawBase64 = result.photo.base64Png.replace(/^data:image\/png;base64,/i, '');

      if (wantsBinaryPng) {
        const safeFilename = (result.photo.filename || 'nida_photo.png').replace(/[^a-zA-Z0-9._-]/g, '_');
        const pngBuffer = Buffer.from(rawBase64, 'base64');
        res.status(200);
        res.setHeader('Content-Type', 'image/png');
        res.setHeader('Content-Disposition', `inline; filename="${safeFilename}"`);
        res.send(pngBuffer);
        return;
      }

      res.json({
        ok: true,
        nida: cleanNida,
        cached: result.cached,
        durationMs,
        quota: {
          dailyLimit: auth.dailyLimit,
          dailyUsed: auth.dailyUsed,
          dailyRemaining: auth.dailyRemaining,
          resetsDate: auth.dailyDate,
        },
        photo: {
          filename: result.photo.filename,
          mimeType: 'image/png',
          width: result.photo.width,
          height: result.photo.height,
          base64Png: result.photo.base64Png,
          rawBase64,
          sourceHint: result.photo.sourceHint,
        },
      });
    } catch (err) {
      const durationMs = Date.now() - startedAt;
      const message = err instanceof Error ? err.message : 'Hitilafu imetokea wakati wa kutafuta picha.';
      logApiEvent({
        endpoint: 'nida-photo',
        event: 'lookup_error',
        client: auth.clientName,
        durationMs,
        error: message,
      });
      res.status(500).json({
        ok: false,
        code: 'LOOKUP_ERROR',
        error: sanitizeText(message, 300),
      });
    }
  };

  app.post('/api/v1/nida-photo', async (req: Request, res: Response) => {
    const body = req.body as { nida?: unknown; nidaNumber?: unknown };
    const nidaNumber =
      (typeof body?.nida === 'string' && body.nida.trim()) ||
      (typeof body?.nidaNumber === 'string' && body.nidaNumber.trim()) ||
      '';
    await handleV1NidaLookup(req, res, nidaNumber);
  });

  app.get('/api/v1/nida-photo/:nida', async (req: Request, res: Response) => {
    await handleV1NidaLookup(req, res, String(req.params.nida || ''));
  });

  // Single-shot NIDA photo extraction: takes only NIDA number and runs full login -> update profile -> NIDA submit -> clean PNG
  app.post('/api/bot/fetch-photo', async (req: Request, res: Response) => {
    res.setTimeout(180_000);
    const wantsStream =
      req.headers.accept?.includes('application/x-ndjson') || req.query.stream === '1';
    let claimedPaymentId = '';
    let photoDelivered = false;

    try {
      const body = req.body as {
        nidaNumber?: unknown;
        targetUrl?: unknown;
        paymentId?: unknown;
      };

      const nidaNumber = typeof body.nidaNumber === 'string' ? body.nidaNumber.trim() : '';
      if (!nidaNumber || nidaNumber.length > 64) {
        res.status(400).json({ error: 'Tafadhali andika namba sahihi ya NIDA.' });
        return;
      }

      const targetUrl =
        process.env.TARGET_PORTAL_URL?.trim() ||
        (typeof body.targetUrl === 'string' ? body.targetUrl.trim() : '') ||
        '';
      const username = process.env.BOT_USERNAME?.trim() || '';
      const password = process.env.BOT_PASSWORD || '';

      if (!targetUrl || !username || !password) {
        res.status(400).json({
          error:
            'Mipangilio ya server (TARGET_PORTAL_URL, BOT_USERNAME, BOT_PASSWORD) haijakamilika kwenye Secrets.',
        });
        return;
      }

      // Hakuna picha bila malipo yaliyothibitishwa na Dalipay (pindi malipo yakiwa yamewashwa).
      if (PAYMENTS_REQUIRED) {
        const paymentId = typeof body.paymentId === 'string' ? body.paymentId.trim() : '';
        const claim = claimPaidPayment(paymentId, nidaNumber);
        if (!claim.ok) {
          res.status(402).json({ error: claim.error });
          return;
        }
        claimedPaymentId = paymentId;
      }

      const bypassCache = String(req.query.fresh || '') === '1';

      if (wantsStream) {
        res.status(200);
        res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache, no-transform');
        res.setHeader('X-Accel-Buffering', 'no');
        res.flushHeaders?.();

        let clientClosed = false;
        const abortController = new AbortController();
        res.on('close', () => {
          if (!res.writableFinished) {
            clientClosed = true;
            abortController.abort();
          }
        });

        let currentPercent = 1;
        let currentStage = 'starting';
        const sendLine = (payload: Record<string, unknown>) => {
          if (payload.type === 'progress') {
            if (typeof payload.percent === 'number') currentPercent = payload.percent;
            if (typeof payload.stage === 'string') currentStage = payload.stage;
          }
          if (!clientClosed && !res.writableEnded) {
            res.write(`${JSON.stringify(payload)}\n`);
          }
        };

        const cachedHit = !bypassCache ? photoCache.get(nidaNumber) : null;
        if (!cachedHit && botQueue.activeCount >= MAX_CONCURRENT_BOT_SESSIONS) {
          // Every slot is busy — let the client know it's waiting in line.
          sendLine({ type: 'progress', percent: 1, stage: 'queued' });
        } else {
          sendLine({ type: 'progress', percent: 5, stage: 'starting' });
        }

        // Keep mobile/proxy NDJSON streams alive while waiting or processing
        const heartbeat = setInterval(() => {
          sendLine({ type: 'progress', percent: currentPercent, stage: currentStage });
        }, 10_000);
        heartbeat.unref?.();

        try {
          const result = await photoCache.runDeduplicated(nidaNumber, bypassCache, () =>
            botQueue.run(
              () =>
                runFullNidaPhotoLookup({
                  targetUrl,
                  username,
                  password,
                  nidaNumber,
                  onProgress: ({ percent, stage }) => {
                    sendLine({ type: 'progress', percent, stage });
                  },
                }),
              { signal: abortController.signal, timeoutMs: 120_000 }
            )
          );

          if (!result.ok || !result.photo) {
            sendLine({
              type: 'error',
              error: result.error || 'Picha haikupatikana kwa namba hiyo ya NIDA.',
            });
          } else {
            sendLine({ type: 'result', photo: result.photo });
            photoDelivered = !clientClosed;
          }
        } finally {
          clearInterval(heartbeat);
          if (claimedPaymentId && !photoDelivered) releasePayment(claimedPaymentId);
          if (!res.writableEnded) {
            res.end();
          }
        }
        return;
      }

      const abortController = new AbortController();
      const onJsonClose = () => {
        if (!res.writableFinished) {
          abortController.abort();
        }
      };
      res.on('close', onJsonClose);

      const result = await photoCache.runDeduplicated(nidaNumber, bypassCache, () =>
        botQueue.run(
          () =>
            runFullNidaPhotoLookup({
              targetUrl,
              username,
              password,
              nidaNumber,
            }),
          { signal: abortController.signal, timeoutMs: 120_000 }
        )
      );
      res.off('close', onJsonClose);

      if (!result.ok || !result.photo) {
        if (claimedPaymentId) releasePayment(claimedPaymentId);
        res.status(422).json({
          error: result.error || 'Picha haikupatikana kwa namba hiyo ya NIDA.',
        });
        return;
      }

      photoDelivered = true;
      res.json({ photo: result.photo });
    } catch (err) {
      if (claimedPaymentId && !photoDelivered) releasePayment(claimedPaymentId);
      const message = err instanceof Error ? err.message : 'Hitilafu imetokea wakati wa kutafuta picha.';
      if (wantsStream && res.headersSent) {
        if (!res.writableEnded) {
          res.write(`${JSON.stringify({ type: 'error', error: sanitizeText(message, 300) })}\n`);
          res.end();
        }
        return;
      }
      res.status(400).json({ error: sanitizeText(message, 300) });
    }
  });

  // Step 1: Login with credentials, click Sign In, click Update Profile, pause at NIDA field
  app.post('/api/bot/start', async (req: Request, res: Response) => {
    res.setTimeout(180_000);
    try {
      const body = req.body as {
        targetUrl?: unknown;
        username?: unknown;
        password?: unknown;
        selectors?: SelectorOverrides;
      };

      const targetUrl =
        (typeof body.targetUrl === 'string' && body.targetUrl.trim()) ||
        process.env.TARGET_PORTAL_URL?.trim() ||
        '';
      const username =
        (typeof body.username === 'string' && body.username.trim()) ||
        process.env.BOT_USERNAME?.trim() ||
        '';
      const password =
        (typeof body.password === 'string' && body.password) ||
        process.env.BOT_PASSWORD ||
        '';

      if (!targetUrl) {
        res.status(400).json({ error: 'Target portal URL is required (fill TARGET_URL variable).' });
        return;
      }
      if (!username || !password) {
        res.status(400).json({ error: 'Username and password are required.' });
        return;
      }

      const selectors: SelectorOverrides = {};
      if (body.selectors && typeof body.selectors === 'object') {
        if (typeof body.selectors.username === 'string') selectors.username = body.selectors.username.slice(0, 180);
        if (typeof body.selectors.password === 'string') selectors.password = body.selectors.password.slice(0, 180);
        if (typeof body.selectors.signInButton === 'string')
          selectors.signInButton = body.selectors.signInButton.slice(0, 180);
        if (typeof body.selectors.updateProfileButton === 'string')
          selectors.updateProfileButton = body.selectors.updateProfileButton.slice(0, 180);
        if (typeof body.selectors.nidaInput === 'string') selectors.nidaInput = body.selectors.nidaInput.slice(0, 180);
        if (typeof body.selectors.submitNidaButton === 'string')
          selectors.submitNidaButton = body.selectors.submitNidaButton.slice(0, 180);
      }

      const result = await botQueue.run(
        () =>
          startBotLoginAndOpenProfile({
            targetUrl,
            username,
            password,
            selectors,
          }),
        { timeoutMs: 90_000 }
      );

      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to start bot.';
      res.status(400).json({ error: sanitizeText(message, 300) });
    }
  });

  // Step 2: User enters NIDA number and clicks Submit -> bot submits on live page & returns outcome
  app.post('/api/bot/submit-nida', async (req: Request, res: Response) => {
    res.setTimeout(180_000);
    let claimedPaymentId = '';
    let photoDelivered = false;
    try {
      const body = req.body as {
        paymentId?: unknown;
        sessionId?: unknown;
        sessionToken?: unknown;
        nidaNumber?: unknown;
        customNidaSelector?: unknown;
        customSubmitSelector?: unknown;
      };
      const token =
        req.headers['x-bot-session-token']?.toString().trim() ||
        (typeof body.sessionToken === 'string' ? body.sessionToken.trim() : '') ||
        extractBearerToken(req);

      if (typeof body.sessionId !== 'string' || !body.sessionId.trim()) {
        res.status(400).json({ error: 'Missing sessionId.' });
        return;
      }
      if (typeof body.nidaNumber !== 'string' || !body.nidaNumber.trim()) {
        res.status(400).json({ error: 'NIDA number is required.' });
        return;
      }
      const sessionId = body.sessionId.trim();
      const nidaNumber = body.nidaNumber.trim();

      // Njia hii pia inatoa picha, kwa hiyo inahitaji malipo yaliyothibitishwa (pindi malipo yakiwa yamewashwa).
      if (PAYMENTS_REQUIRED) {
        const paymentId = typeof body.paymentId === 'string' ? body.paymentId.trim() : '';
        const claim = claimPaidPayment(paymentId, nidaNumber);
        if (!claim.ok) {
          res.status(402).json({ error: claim.error });
          return;
        }
        claimedPaymentId = paymentId;
      }

      const result = await botQueue.run(
        () =>
          submitNidaAndGetResult({
            sessionId,
            sessionToken: token,
            nidaNumber,
            customNidaSelector:
              typeof body.customNidaSelector === 'string' ? body.customNidaSelector.slice(0, 180) : undefined,
            customSubmitSelector:
              typeof body.customSubmitSelector === 'string' ? body.customSubmitSelector.slice(0, 180) : undefined,
          }),
        { timeoutMs: 120_000 }
      );

      photoDelivered = (result.outcomeDetails?.extractedPhotos?.length ?? 0) > 0;
      if (claimedPaymentId && !photoDelivered) releasePayment(claimedPaymentId);
      res.json(result);
    } catch (err) {
      if (claimedPaymentId && !photoDelivered) releasePayment(claimedPaymentId);
      const message = err instanceof Error ? err.message : 'Failed to submit NIDA.';
      const status = message.includes('Unauthorized') ? 401 : 400;
      res.status(status).json({ error: sanitizeText(message, 300) });
    }
  });

  // Cancel active browser session
  app.post('/api/bot/cancel', async (req: Request, res: Response) => {
    try {
      const body = req.body as { sessionId?: unknown; sessionToken?: unknown };
      const token =
        req.headers['x-bot-session-token']?.toString().trim() ||
        (typeof body.sessionToken === 'string' ? body.sessionToken.trim() : '') ||
        extractBearerToken(req);
      if (typeof body.sessionId !== 'string' || !body.sessionId.trim()) {
        res.status(400).json({ error: 'Missing sessionId.' });
        return;
      }
      const closed = await cancelSession(body.sessionId.trim(), token);
      res.json({ closed });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to cancel session.';
      res.status(401).json({ error: sanitizeText(message, 200) });
    }
  });

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('/{*splat}', (_req: Request, res: Response) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  const httpServer = app.listen(PORT, '0.0.0.0', () => {
    console.log(`NIDA Automation Server listening on http://0.0.0.0:${PORT}`);
    setTimeout(() => {
      void apiKeyRegistry.ensureLoaded();
      prewarmNidaBot({
        targetUrl: process.env.TARGET_PORTAL_URL?.trim() || '',
        username: process.env.BOT_USERNAME?.trim() || '',
        password: process.env.BOT_PASSWORD || '',
      });
    }, 250).unref();
  });

  // Prevent reverse-proxy 502s (Railway/Cloudflare 60s idle connections) and tolerate long lookup streams
  httpServer.keepAliveTimeout = 65_000;
  httpServer.headersTimeout = 66_000;

  let shuttingDown = false;
  const handleShutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}; shutting down cleanly...`);
    void shutdownBotEngine().finally(() => {
      httpServer.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 5_000).unref();
    });
  };
  process.once('SIGTERM', () => handleShutdown('SIGTERM'));
  process.once('SIGINT', () => handleShutdown('SIGINT'));
}

process.on('unhandledRejection', (reason) => {
  console.error('[24/7 guard] Unhandled rejection:', reason instanceof Error ? reason.message : reason);
});

process.on('uncaughtException', (err) => {
  console.error('[24/7 guard] Uncaught exception:', err instanceof Error ? err.message : err);
});

void createApp();
