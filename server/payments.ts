import crypto from 'node:crypto';

/**
 * Malipo ya Dalipay (USSD push) — imechukuliwa kutoka mfumo wa SULE (app.py):
 *   - Anzisha:   POST {BASE}/api/v1/collections   (X-Public-Key / X-Secret-Key)
 *   - Hali:      GET  {BASE}/api/v1/collections/{uuid}/status
 *   - Webhook:   X-Signature = HMAC-SHA256(rawBody, DALIPAY_CALLBACK_SECRET)
 *
 * Picha haitolewi mpaka malipo yathibitishwe na Dalipay (status = success).
 */

const DALIPAY_BASE_URL = 'https://app.dalipay.co.tz';
const DALIPAY_COLLECT_PATH = '/api/v1/collections';

const SUCCESS_STATES = new Set(['success', 'successful', 'completed', 'paid']);
const FAILED_STATES = new Set([
  'failed', 'cancelled', 'canceled', 'rejected', 'expired', 'declined',
  'timeout', 'timed_out', 'insufficient_funds', 'error', 'reversed',
]);

// processing = tunasubiri mteja athibitishe | paid = imelipwa, picha bado haijatolewa
// used = picha inachukuliwa/imeshatolewa    | failed = malipo hayakukamilika
type PaymentState = 'processing' | 'paid' | 'used' | 'failed';

interface PaymentRecord {
  id: string;
  externalId: string;
  uuid: string;
  nida: string;
  amount: number;
  phone: string;
  state: PaymentState;
  reason: string;
  createdAt: number;
  checkedAt: number;
}

const payments = new Map<string, PaymentRecord>();
const byExternalId = new Map<string, string>();

function numEnv(name: string, fallback: number): number {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/** Bei ya picha moja (TZS). Weka NIDA_PRICE kwenye Environment Variables. */
export function getPrice(): number {
  return Math.floor(numEnv('NIDA_PRICE', 1000));
}

// Sekunde bila jibu la mwisho kutoka Dalipay → inahesabiwa imeshindwa
const PAYMENT_EXPIRE_SEC = numEnv('PAYMENT_EXPIRE_SEC', 180);
// Malipo yaliyokamilika lakini picha haikutoka yanabaki kwa marudio kwa muda huu
const PAID_KEEP_MS = 2 * 60 * 60 * 1000;

function keys() {
  return {
    publicKey: process.env.DALIPAY_PUBLIC_KEY?.trim() || '',
    secretKey: process.env.DALIPAY_SECRET_KEY?.trim() || '',
    callbackSecret: process.env.DALIPAY_CALLBACK_SECRET?.trim() || '',
  };
}

// Malipo yamefichwa kwa muda; badili kuwa true ili kuyarudisha tena.
export const PAYMENTS_REQUIRED = false;

export function paymentsEnabled(): boolean {
  if (!PAYMENTS_REQUIRED) return false;
  const k = keys();
  return Boolean(k.publicKey && k.secretKey && getPrice() > 0);
}

function headers(json: boolean): Record<string, string> {
  const k = keys();
  const h: Record<string, string> = {
    'X-Public-Key': k.publicKey,
    'X-Secret-Key': k.secretKey,
    Accept: 'application/json',
  };
  if (json) h['Content-Type'] = 'application/json';
  return h;
}

/** Namba ya Tanzania → 255XXXXXXXXX (kama normalize_phone ya SULE). */
export function normalizePhone(raw: string): string {
  const phone = String(raw ?? '').trim().replace(/[\s-]/g, '');
  if (phone.startsWith('+255')) return phone.slice(1);
  if (phone.startsWith('0')) return `255${phone.slice(1)}`;
  if (!phone.startsWith('255')) return `255${phone}`;
  return phone;
}

export function isValidTzPhone(normalized: string): boolean {
  return /^255[67]\d{8}$/.test(normalized);
}

/** Ujumbe safi wa kumwonyesha mteja (kamwe si JSON ghafi wala jina la mtoa huduma). */
function cleanError(body: unknown, fallback: string): string {
  let msg = '';
  if (body && typeof body === 'object') {
    const b = body as Record<string, unknown>;
    const raw = b.message ?? b.error ?? b.msg ?? b.detail ?? '';
    msg = Array.isArray(raw) ? raw.join(' ') : String(raw ?? '');
  } else if (typeof body === 'string') {
    msg = body;
  }
  msg = msg.replace(/[{}[\]"']/g, ' ').replace(/\s+/g, ' ').trim();
  const low = msg.toLowerCase();
  if (!msg || /dali\s*-?\s*pay/.test(low)) return fallback;
  if (low.includes('insufficient') || low.includes('salio') || low.includes('balance')) {
    return 'Salio halitoshi kwenye akaunti ya malipo. Ongeza salio kisha ujaribu tena.';
  }
  if (low.includes('timeout') || low.includes('timed out')) return 'Muda wa malipo umeisha. Jaribu tena.';
  if (low.includes('invalid phone') || low.includes('phone number')) {
    return 'Namba ya simu si sahihi. Hakikisha namba yenye pesa.';
  }
  if (low.includes('cancel')) return 'Malipo yameghairiwa. Jaribu tena ukiwa tayari.';
  if (low.includes('pin') && (low.includes('wrong') || low.includes('invalid') || low.includes('incorrect'))) {
    return 'PIN si sahihi. Jaribu tena.';
  }
  if (/token|unauthorized|forbidden|api key/.test(low)) return fallback;
  if (msg.length > 160 || /https?:\/\/|traceback|exception|stack/.test(low)) return fallback;
  return msg;
}

function cleanup(): void {
  const now = Date.now();
  for (const [id, p] of payments) {
    const age = now - p.createdAt;
    const stale =
      (p.state === 'paid' && age > PAID_KEEP_MS) ||
      ((p.state === 'used' || p.state === 'failed') && age > 60 * 60 * 1000) ||
      (p.state === 'processing' && age > 24 * 60 * 60 * 1000);
    if (stale) {
      payments.delete(id);
      byExternalId.delete(p.externalId);
    }
  }
}
setInterval(cleanup, 10 * 60 * 1000).unref();

export interface StartResult {
  ok: boolean;
  paymentId?: string;
  amount?: number;
  error?: string;
}

/** Anzisha ombi la malipo (USSD push) kwa simu ya mteja. */
export async function startPayment(nida: string, phoneRaw: string): Promise<StartResult> {
  if (!paymentsEnabled()) {
    return { ok: false, error: 'Mfumo wa malipo haupatikani kwa sasa. Wasiliana na admin.' };
  }
  const phone = normalizePhone(phoneRaw);
  if (!isValidTzPhone(phone)) {
    return { ok: false, error: 'Namba ya simu si sahihi. Mfano: 07XXXXXXXX au 06XXXXXXXX.' };
  }

  const amount = getPrice();
  const externalId = `NP${crypto.randomBytes(8).toString('hex')}`.toUpperCase(); // max 30
  const payload = { account_number: phone, amount, currency: 'TZS', external_id: externalId };

  let res: Response;
  let body: unknown = {};
  try {
    res = await fetch(`${DALIPAY_BASE_URL}${DALIPAY_COLLECT_PATH}`, {
      method: 'POST',
      headers: headers(true),
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(30_000),
    });
    body = await res.json().catch(() => ({}));
  } catch (err) {
    console.error('dalipay start error:', err instanceof Error ? err.message : err);
    return { ok: false, error: 'Tatizo la mtandao. Jaribu tena baada ya muda mfupi.' };
  }

  const data =
    body && typeof body === 'object' && (body as { data?: unknown }).data &&
    typeof (body as { data?: unknown }).data === 'object'
      ? ((body as { data: Record<string, unknown> }).data)
      : {};
  const uuid = typeof data.uuid === 'string' ? data.uuid : '';

  if (res.ok && uuid) {
    const id = crypto.randomBytes(24).toString('hex');
    payments.set(id, {
      id,
      externalId,
      uuid,
      nida,
      amount,
      phone,
      state: 'processing',
      reason: '',
      createdAt: Date.now(),
      checkedAt: 0,
    });
    byExternalId.set(externalId, id);
    return { ok: true, paymentId: id, amount };
  }

  if (res.status === 401 || res.status === 403) {
    return { ok: false, error: 'Mfumo wa malipo haupatikani kwa sasa. Wasiliana na admin.' };
  }
  return { ok: false, error: cleanError(body, 'Malipo yameshindwa kuanzishwa. Jaribu tena.') };
}

async function dalipayGetStatus(uuid: string): Promise<{ status: string; amount: unknown } | null> {
  try {
    const res = await fetch(`${DALIPAY_BASE_URL}${DALIPAY_COLLECT_PATH}/${encodeURIComponent(uuid)}/status`, {
      headers: headers(false),
      signal: AbortSignal.timeout(6_000),
    });
    if (!res.ok) return null;
    const body = (await res.json()) as Record<string, unknown>;
    const data =
      body && typeof body.data === 'object' && body.data ? (body.data as Record<string, unknown>) : body;
    if (!data || typeof data !== 'object') return null;
    return { status: String(data.status ?? '').toLowerCase(), amount: data.amount };
  } catch (err) {
    console.error('dalipay status error:', err instanceof Error ? err.message : err);
    return null;
  }
}

/** Tumia matokeo ya Dalipay kwenye malipo. Salama kuitwa mara nyingi (idempotent). */
function settle(p: PaymentRecord, statusRaw: string, paidAmount?: unknown, reason = ''): void {
  const status = statusRaw.toLowerCase();

  if (SUCCESS_STATES.has(status)) {
    if (p.state === 'paid' || p.state === 'used') return;
    const paid = paidAmount === undefined || paidAmount === null ? null : Number(paidAmount);
    if (paid !== null && (!Number.isFinite(paid) || Math.trunc(paid) !== p.amount)) {
      console.error(`dalipay amount mismatch: ${p.externalId} paid=${String(paidAmount)} expected=${p.amount}`);
      p.state = 'failed';
      p.reason = 'Kiasi kilicholipwa hakilingani.';
      return;
    }
    p.state = 'paid';
    p.reason = '';
    return;
  }

  if (FAILED_STATES.has(status) && p.state === 'processing') {
    p.state = 'failed';
    p.reason = cleanError({ message: reason }, 'Malipo yameshindwa. Jaribu tena.');
  }
}

export interface StatusResult {
  status: 'processing' | 'paid' | 'failed' | 'used' | 'unknown';
  error?: string;
}

/** Hali ya malipo kwa mteja (inauliza Dalipay moja kwa moja iwapo webhook imechelewa). */
export async function getPaymentStatus(paymentId: string): Promise<StatusResult> {
  const p = payments.get(paymentId);
  if (!p) return { status: 'unknown', error: 'Malipo hayakupatikana. Anza upya.' };

  if (p.state === 'processing') {
    const now = Date.now();
    if (now - p.checkedAt >= 3_000) {
      p.checkedAt = now;
      const remote = await dalipayGetStatus(p.uuid);
      if (remote?.status) settle(p, remote.status, remote.amount);
      if (p.state === 'processing' && now - p.createdAt > PAYMENT_EXPIRE_SEC * 1000) {
        settle(p, 'timeout', undefined, 'Muda wa malipo umeisha. Jaribu tena.');
      }
    }
  }
  return { status: p.state, error: p.state === 'failed' ? p.reason : undefined };
}

/** Saini ya webhook: HMAC-SHA256 ya body ghafi kwa DALIPAY_CALLBACK_SECRET. */
export function verifyWebhookSignature(rawBody: Buffer, signatureHeader: string): boolean {
  const secret = keys().callbackSecret;
  if (!secret) return false;
  let sig = (signatureHeader || '').trim().toLowerCase();
  if (sig.startsWith('sha256=')) sig = sig.slice(7);
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(sig);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** Webhook: rudisha false kama malipo si ya mfumo huu. */
export function handleWebhookPayload(payload: {
  event?: unknown;
  data?: { external_id?: unknown; status?: unknown; amount?: unknown; message?: unknown; reason?: unknown };
}): boolean {
  const data = payload.data ?? {};
  const externalId = typeof data.external_id === 'string' ? data.external_id : '';
  const id = externalId ? byExternalId.get(externalId) : undefined;
  const p = id ? payments.get(id) : undefined;
  if (!p) return false;

  const event = String(payload.event ?? '');
  let status = String(data.status ?? '').toLowerCase();
  if (event === 'collection.success') status = 'success';
  else if (event.startsWith('collection.') && !FAILED_STATES.has(status)) status = 'failed';

  const reason = String(data.message ?? data.reason ?? '').slice(0, 200);
  settle(p, status, data.amount, reason);
  return true;
}

export interface ClaimResult {
  ok: boolean;
  error?: string;
}

/**
 * Kabla ya kutoa picha: malipo lazima yawe 'paid' na yawe ya namba hii ya NIDA.
 * Inayafunga ('used') ili yasitumike mara mbili kwa wakati mmoja.
 */
export function claimPaidPayment(paymentId: string, nida: string): ClaimResult {
  const p = paymentId ? payments.get(paymentId) : undefined;
  if (!p) return { ok: false, error: 'Lipia kwanza ili kupata picha.' };
  if (p.nida !== nida) return { ok: false, error: 'Malipo haya ni ya namba nyingine ya NIDA. Lipia upya.' };
  if (p.state === 'processing') return { ok: false, error: 'Malipo bado hayajathibitishwa.' };
  if (p.state === 'failed') return { ok: false, error: 'Malipo hayakukamilika. Lipia tena.' };
  if (p.state === 'used') return { ok: false, error: 'Malipo haya tayari yametumika. Lipia upya.' };
  p.state = 'used';
  return { ok: true };
}

/** Picha haikutoka (hitilafu) → mteja asipoteze pesa: malipo yarudi 'paid' kwa jaribio jingine. */
export function releasePayment(paymentId: string): void {
  const p = payments.get(paymentId);
  if (p && p.state === 'used') p.state = 'paid';
}
