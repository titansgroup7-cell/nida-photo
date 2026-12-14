import type { BrowserContext, Page, Response } from 'playwright';
import { sanitizeText } from './security.ts';

export interface ExtractedPhoto {
  base64Png: string;
  width: number;
  height: number;
  filename: string;
  sourceHint: string;
}

export interface NetworkPhotoCandidate {
  kind: 'buffer' | 'dataUri' | 'url';
  buffer?: Buffer;
  dataUri?: string;
  url?: string;
  mime: string;
  hint: string;
  score: number;
}

export interface LearnedNidaApiTrigger {
  url: string;
  method: string;
  headers: Record<string, string>;
  postData: string | null;
  matchedToken: string;
}

const IGNORED_IMAGE_PATH_PATTERN =
  /logo|banner|coat.?of.?arms|emblem|flag|spinner|loader|favicon|brand|watermark|placeholder|sprite|icon[-_./]|no[-_.]?photo|no[-_.]?image|no[-_.]?pic|missing[-_.]?photo|empty[-_.]?photo|blank[-_.]?photo|silhouette|anonymous|default[-_.]?(?:avatar|photo|image|user|profile|pic)|(?:avatar|photo|user|profile)[-_.]?default|\.svg(?:\?|$)|(?:^|\/)(?:avatar|default|user|person|blank|empty|dummy|sample|anon|silhouette|placeholder|no[-_.]?photo|no[-_.]?image|no[-_.]?pic)(?:[-_.]\w+)?\.(?:svg|png|jpe?g|webp|gif)(?:\?.*)?$/i;

const PHOTO_KEY_PATTERN =
  /photo|image|img|pic|picture|passport|portrait|avatar|face|nida|biometric|snapshot|filecontent|content|data|base64|thumbnail|media|attachment|document/i;

export function isIgnoredImageUrl(rawUrl: string): boolean {
  if (!rawUrl) return true;
  if (/^data:image\/svg/i.test(rawUrl)) return true;
  if (rawUrl.startsWith('data:') || rawUrl.startsWith('blob:')) return false;
  try {
    const parsed = new URL(rawUrl, 'https://placeholder.local');
    const pathAndQuery = `${parsed.pathname}${parsed.search}`;
    return IGNORED_IMAGE_PATH_PATTERN.test(pathAndQuery);
  } catch {
    return IGNORED_IMAGE_PATH_PATTERN.test(rawUrl);
  }
}

/**
 * Detect image MIME type from raw binary magic headers (0ms, no browser required).
 */
export function detectImageMimeFromBuffer(buf: Buffer): string | null {
  if (buf.byteLength < 12) return null;
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return 'image/png';
  }
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return 'image/jpeg';
  }
  if (buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') {
    return 'image/webp';
  }
  if (buf.toString('ascii', 0, 4) === 'GIF8') {
    return 'image/gif';
  }
  if (buf[0] === 0x42 && buf[1] === 0x4d) {
    return 'image/bmp';
  }
  return null;
}

/**
 * Parse width & height directly from PNG IHDR chunk (bytes 16..23) in 0ms.
 */
export function parsePngDimensions(buf: Buffer): { width: number; height: number } | null {
  if (buf.byteLength < 24) return null;
  if (detectImageMimeFromBuffer(buf) !== 'image/png') return null;
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  if (!width || !height || width > 20_000 || height > 20_000) return null;
  return { width, height };
}

function tryDecodeBase64Image(raw: string): { buffer: Buffer; mime: string } | null {
  let cleaned = raw.replace(/\s+/g, '');
  if (cleaned.startsWith('unsafe:')) {
    cleaned = cleaned.slice('unsafe:'.length);
  }
  if (cleaned.length < 100 || cleaned.length > 20_000_000) return null;

  if (cleaned.startsWith('data:image/')) {
    const commaIdx = cleaned.indexOf(',');
    if (commaIdx === -1) return null;
    const header = cleaned.slice(0, commaIdx).toLowerCase();
    if (!header.includes(';base64') || header.includes('image/svg')) return null;
    const b64 = cleaned.slice(commaIdx + 1).replace(/-/g, '+').replace(/_/g, '/');
    const buf = Buffer.from(b64, 'base64');
    const mime = detectImageMimeFromBuffer(buf);
    return mime ? { buffer: buf, mime } : null;
  }

  const normalizedB64 = cleaned.replace(/-/g, '+').replace(/_/g, '/');
  if (!/^(?:\/9j\/|iVBORw0KGgo|UklGR|R0lGOD|Qk)/.test(normalizedB64)) {
    return null;
  }
  const buf = Buffer.from(normalizedB64, 'base64');
  const mime = detectImageMimeFromBuffer(buf);
  return mime ? { buffer: buf, mime } : null;
}

function collectCandidatesFromJson(
  node: unknown,
  keyHint: string,
  depth: number,
  out: NetworkPhotoCandidate[]
): void {
  if (depth > 7 || out.length >= 8 || node === null || node === undefined) return;

  if (typeof node === 'string') {
    const val = node.trim();
    if (!val) return;

    const decoded = tryDecodeBase64Image(val);
    if (decoded && decoded.buffer.byteLength >= 120) {
      const score = PHOTO_KEY_PATTERN.test(keyHint) ? 95 : 75;
      out.push({
        kind: 'buffer',
        buffer: decoded.buffer,
        mime: decoded.mime,
        hint: keyHint || 'api-base64-photo',
        score,
      });
      return;
    }

    if (
      PHOTO_KEY_PATTERN.test(keyHint) &&
      val.length < 1024 &&
      (/^(?:https?:\/\/|\/)/i.test(val) || /\.(?:png|jpe?g|webp|bmp)(?:\?.*)?$/i.test(val)) &&
      !isIgnoredImageUrl(val)
    ) {
      out.push({
        kind: 'url',
        url: val,
        mime: 'image/*',
        hint: keyHint || 'api-photo-url',
        score: 70,
      });
    }
    return;
  }

  if (Array.isArray(node)) {
    for (let i = 0; i < Math.min(node.length, 25); i++) {
      collectCandidatesFromJson(node[i], keyHint, depth + 1, out);
    }
    return;
  }

  if (typeof node === 'object') {
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      collectCandidatesFromJson(v, k, depth + 1, out);
    }
  }
}

function extractApiErrorMessage(node: unknown): string {
  if (!node || typeof node !== 'object') return '';
  const obj = node as Record<string, unknown>;
  const isErrorLike =
    obj.ok === false ||
    obj.success === false ||
    obj.status === 'error' ||
    obj.status === 'failed' ||
    Boolean(obj.error);
  const raw = obj.message ?? obj.error ?? obj.detail ?? obj.msg ?? obj.errorMessage;
  if (typeof raw === 'string' && raw.trim() && (isErrorLike || !obj.data)) {
    return sanitizeText(raw, 300);
  }
  return '';
}

export interface FailedApiRequest {
  url: string;
  method: string;
  errorText: string;
}

export interface StartedApiRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  postData: string | null;
}

export interface NetworkPhotoInterceptor {
  getCandidates: () => NetworkPhotoCandidate[];
  getLearnedApiTrigger: (nidaAttemptValue: string) => LearnedNidaApiTrigger | null;
  getLastLookupApiRequest: (nidaAttemptValue: string) => StartedApiRequest | null;
  getFailedApiRequests: () => FailedApiRequest[];
  hasFailedApiTraffic: () => boolean;
  getLastNonGetStatus: () => number | null;
  getLastApiError: () => string;
  getLastResponseSummary: () => string;
  hasSeenNonGetResponse: () => boolean;
  hasSeenApiTraffic: () => boolean;
  hasInFlightRequests: () => boolean;
  hasInFlightApiRequests: () => boolean;
  hasPendingReads: () => boolean;
  hasReadyPhotoCandidate: () => boolean;
  waitForSubmitTraffic: (maxWaitMs: number) => Promise<void>;
  detach: () => void;
}

export function attachNetworkPhotoInterceptor(page: Page): NetworkPhotoInterceptor {
  const candidates: NetworkPhotoCandidate[] = [];
  const failedApiRequests: FailedApiRequest[] = [];
  const startedApiRequests: StartedApiRequest[] = [];
  const apiTriggerRecords: StartedApiRequest[] = [];
  let lastNonGetStatus: number | null = null;
  let lastApiError = '';
  let lastResponseSummary = '';
  let seenNonGet = false;
  let seenApiTraffic = false;
  let inFlightApiRequests = 0;
  let inFlightPhotoGet = 0;
  let firstApiSeenAt = 0;

  let resolveApi!: () => void;
  const apiPromise = new Promise<void>((r) => {
    resolveApi = r;
  });

  const pendingReads = new Set<Promise<void>>();

  const extractSafeHeaders = (req: import('playwright').Request): Record<string, string> => {
    const rawHeaders = req.headers();
    const safeHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawHeaders)) {
      const lk = k.toLowerCase();
      if (
        lk === 'authorization' ||
        lk === 'content-type' ||
        lk === 'accept' ||
        lk.startsWith('x-')
      ) {
        safeHeaders[lk] = v;
      }
    }
    return safeHeaders;
  };

  const recordTriggerRequest = (req: import('playwright').Request) => {
    apiTriggerRecords.push({
      url: req.url(),
      method: req.method(),
      headers: extractSafeHeaders(req),
      postData: req.postData() ?? null,
    });
  };

  const onRequest = (req: import('playwright').Request) => {
    const rt = req.resourceType();
    if (!['document', 'xhr', 'fetch', 'image'].includes(rt)) return;
    if (['xhr', 'fetch'].includes(rt) || (req.method() !== 'GET' && rt === 'document')) {
      inFlightApiRequests += 1;
      if (['xhr', 'fetch'].includes(rt)) {
        startedApiRequests.push({
          url: req.url(),
          method: req.method(),
          headers: extractSafeHeaders(req),
          postData: req.postData() ?? null,
        });
      }
    } else if (rt === 'image' && !isIgnoredImageUrl(req.url())) {
      inFlightPhotoGet += 1;
    }
  };

  const onRequestFinished = (req: import('playwright').Request) => {
    const rt = req.resourceType();
    if (['xhr', 'fetch'].includes(rt) || (req.method() !== 'GET' && rt === 'document')) {
      inFlightApiRequests = Math.max(0, inFlightApiRequests - 1);
    } else if (rt === 'image' && !isIgnoredImageUrl(req.url())) {
      inFlightPhotoGet = Math.max(0, inFlightPhotoGet - 1);
    }
  };

  const onRequestFailed = (req: import('playwright').Request) => {
    const rt = req.resourceType();
    const isApiTraffic = ['xhr', 'fetch'].includes(rt) || (req.method() !== 'GET' && rt === 'document');
    if (isApiTraffic) {
      inFlightApiRequests = Math.max(0, inFlightApiRequests - 1);
      failedApiRequests.push({
        url: req.url(),
        method: req.method(),
        errorText: req.failure()?.errorText || 'net::ERR_FAILED',
      });
      if (!seenApiTraffic) {
        seenApiTraffic = true;
        firstApiSeenAt = Date.now();
        resolveApi();
      }
    } else if (rt === 'image' && !isIgnoredImageUrl(req.url())) {
      inFlightPhotoGet = Math.max(0, inFlightPhotoGet - 1);
    }
  };

  const onResponse = (res: Response) => {
    const req = res.request();
    const rt = req.resourceType();
    const method = req.method();
    const url = res.url();
    const ct = (res.headers()['content-type'] || '').toLowerCase();

    const isApiTraffic = ['xhr', 'fetch'].includes(rt) || (rt === 'document' && method !== 'GET');
    if (isApiTraffic) {
      if (method !== 'GET' || res.status() >= 400 || lastNonGetStatus === null) {
        lastNonGetStatus = res.status();
      }
      if (method !== 'GET') {
        seenNonGet = true;
      }
      if (!seenApiTraffic) {
        seenApiTraffic = true;
        firstApiSeenAt = Date.now();
        resolveApi();
      }
    }

    const work = (async () => {
      try {
        if (!res.ok()) {
          if (['xhr', 'fetch'].includes(rt) && (ct.includes('json') || ct.includes('text/plain'))) {
            const text = await res.text().catch(() => '');
            if (text) {
              lastResponseSummary = sanitizeText(text, 400);
              try {
                const parsed = JSON.parse(text);
                const errMsg = extractApiErrorMessage(parsed);
                if (errMsg) lastApiError = errMsg;
              } catch {
                // plain text error
              }
            }
          }
          return;
        }

        if (ct.startsWith('image/') && !ct.includes('svg') && !isIgnoredImageUrl(url)) {
          const buf = await res.body().catch(() => null);
          if (buf && buf.byteLength >= 120) {
            const detected = detectImageMimeFromBuffer(buf);
            if (detected) {
              const score = /\/dms\/|photo|avatar|portrait|focal|nida|person|user|member|profile|passport/i.test(url)
                ? 95
                : 70;
              candidates.push({
                kind: 'buffer',
                buffer: buf,
                mime: detected,
                hint: url.split('/').pop()?.split('?')[0] || 'network-image',
                score,
              });
              recordTriggerRequest(req);
            }
          }
          return;
        }

        if (ct.includes('octet-stream') && !isIgnoredImageUrl(url)) {
          const buf = await res.body().catch(() => null);
          if (buf && buf.byteLength >= 120) {
            const detected = detectImageMimeFromBuffer(buf);
            if (detected) {
              candidates.push({
                kind: 'buffer',
                buffer: buf,
                mime: detected,
                hint: url.split('/').pop()?.split('?')[0] || 'network-binary-image',
                score: 85,
              });
            }
          }
          return;
        }

        if (['xhr', 'fetch'].includes(rt) && (ct.includes('json') || ct.includes('text/plain') || !ct)) {
          const text = await res.text().catch(() => '');
          if (!text) return;

          if (method !== 'GET' || !lastResponseSummary) {
            lastResponseSummary = sanitizeText(text, 400);
          }

          if (text.trim().startsWith('{') || text.trim().startsWith('[')) {
            try {
              const parsed = JSON.parse(text);
              const beforeLen = candidates.length;
              collectCandidatesFromJson(parsed, '', 0, candidates);
              if (candidates.length > beforeLen) {
                recordTriggerRequest(req);
              }
              const errMsg = extractApiErrorMessage(parsed);
              if (errMsg && !lastApiError) lastApiError = errMsg;
            } catch {
              // ignore non-json
            }
          } else {
            const decoded = tryDecodeBase64Image(text.trim());
            if (decoded && decoded.buffer.byteLength >= 120) {
              candidates.push({
                kind: 'buffer',
                buffer: decoded.buffer,
                mime: decoded.mime,
                hint: 'text-base64-photo',
                score: 80,
              });
              recordTriggerRequest(req);
            }
          }
        }
      } catch {
        // ignore response inspection errors
      }
    })();

    pendingReads.add(work);
    void work.finally(() => pendingReads.delete(work));
  };

  page.on('request', onRequest);
  page.on('requestfinished', onRequestFinished);
  page.on('requestfailed', onRequestFailed);
  page.on('response', onResponse);

  return {
    getCandidates: () => [...candidates].sort((a, b) => b.score - a.score),
    getLearnedApiTrigger: (nidaAttemptValue: string): LearnedNidaApiTrigger | null => {
      const trimmed = nidaAttemptValue.trim();
      const digits = trimmed.replace(/\D/g, '');
      const tokens = Array.from(new Set([trimmed, digits].filter((t) => t.length >= 10)));
      if (tokens.length === 0) return null;
      for (let i = apiTriggerRecords.length - 1; i >= 0; i--) {
        const rec = apiTriggerRecords[i];
        const haystack = `${rec.url}\n${rec.postData || ''}`;
        for (const tok of tokens) {
          if (haystack.includes(tok)) {
            return { ...rec, matchedToken: tok };
          }
        }
      }
      return null;
    },
    getLastLookupApiRequest: (nidaAttemptValue: string): StartedApiRequest | null => {
      const trimmed = nidaAttemptValue.trim();
      const digits = trimmed.replace(/\D/g, '');
      const tokens = Array.from(new Set([trimmed, digits].filter((t) => t.length >= 10)));
      if (tokens.length > 0) {
        for (let i = startedApiRequests.length - 1; i >= 0; i--) {
          const rec = startedApiRequests[i];
          const haystack = `${rec.url}\n${rec.postData || ''}`;
          for (const tok of tokens) {
            if (haystack.includes(tok)) {
              return rec;
            }
          }
        }
      }
      return startedApiRequests.length > 0 ? startedApiRequests[startedApiRequests.length - 1] : null;
    },
    getFailedApiRequests: () => [...failedApiRequests],
    hasFailedApiTraffic: () => failedApiRequests.length > 0,
    getLastNonGetStatus: () => lastNonGetStatus,
    getLastApiError: () => lastApiError,
    getLastResponseSummary: () => lastResponseSummary,
    hasSeenNonGetResponse: () => seenNonGet,
    hasSeenApiTraffic: () => seenApiTraffic,
    hasInFlightRequests: () => inFlightApiRequests > 0 || inFlightPhotoGet > 0 || pendingReads.size > 0,
    hasInFlightApiRequests: () => inFlightApiRequests > 0 || pendingReads.size > 0,
    hasPendingReads: () => pendingReads.size > 0,
    hasReadyPhotoCandidate: () => candidates.some((c) => c.kind === 'buffer' || c.kind === 'dataUri'),
    waitForSubmitTraffic: async (maxWaitMs: number) => {
      const deadline = Date.now() + maxWaitMs;
      await Promise.race([
        apiPromise,
        new Promise<void>((r) => setTimeout(r, Math.min(maxWaitMs, 3_500))),
      ]);

      while (Date.now() < deadline) {
        if (pendingReads.size > 0) {
          await Promise.race([
            Promise.allSettled(Array.from(pendingReads)),
            new Promise<void>((r) => setTimeout(r, 250)),
          ]);
        }
        if (inFlightApiRequests === 0 && inFlightPhotoGet === 0 && pendingReads.size === 0) {
          const sinceFirst = firstApiSeenAt ? Date.now() - firstApiSeenAt : 999;
          if (sinceFirst >= 160 || candidates.length > 0) {
            break;
          }
        }
        await new Promise<void>((r) => setTimeout(r, 80));
      }

      if (pendingReads.size > 0) {
        await Promise.race([
          Promise.allSettled(Array.from(pendingReads)),
          new Promise<void>((r) => setTimeout(r, 1_500)),
        ]);
      }
    },
    detach: () => {
      page.off('request', onRequest);
      page.off('requestfinished', onRequestFinished);
      page.off('requestfailed', onRequestFailed);
      page.off('response', onResponse);
    },
  };
}

export async function snapshotPreSubmitMedia(page: Page): Promise<void> {
  await page
    .evaluate(() => {
      document.querySelectorAll('img').forEach((img) => {
        const htmlImg = img as HTMLImageElement;
        htmlImg.setAttribute('data-bot-pre-src', htmlImg.currentSrc || htmlImg.src || '');
      });
      document.querySelectorAll('canvas').forEach((canvas) => {
        const c = canvas as HTMLCanvasElement;
        try {
          c.setAttribute('data-bot-pre-len', String(c.toDataURL('image/png').length));
        } catch {
          c.setAttribute('data-bot-pre-len', 'tainted');
        }
      });
      document
        .querySelectorAll('[role="alert"], .alert, .toast, .mat-snack-bar-container, .mat-mdc-snack-bar-container, .swal2-popup')
        .forEach((el) => {
          el.setAttribute('data-bot-pre-alert', (el.textContent || '').trim().slice(0, 200));
        });
    })
    .catch(() => {});
}

export async function convertBufferToPngViaContext(
  context: BrowserContext,
  dataUrl: string,
  existingPage?: Page
): Promise<{ base64Png: string; width: number; height: number; isPlaceholder?: boolean } | null> {
  const canReusePage = Boolean(existingPage && !existingPage.isClosed());
  const targetPage = canReusePage ? existingPage! : await context.newPage();

  try {
    const result = await Promise.race([
      targetPage.evaluate(async (srcUrl) => {
        return new Promise<{ base64Png: string; width: number; height: number; isPlaceholder: boolean } | null>(
          (resolve) => {
            const img = new Image();
            const timer = setTimeout(() => resolve(null), 5000);
            img.onload = () => {
              clearTimeout(timer);
              try {
                const w = img.naturalWidth || img.width;
                const h = img.naturalHeight || img.height;
                if (!w || !h) {
                  resolve(null);
                  return;
                }
                const sampleW = Math.min(48, w);
                const sampleH = Math.min(48, h);
                const sCanvas = document.createElement('canvas');
                sCanvas.width = sampleW;
                sCanvas.height = sampleH;
                const sCtx = sCanvas.getContext('2d');
                let isPlaceholder = false;
                if (sCtx) {
                  sCtx.drawImage(img, 0, 0, sampleW, sampleH);
                  const px = sCtx.getImageData(0, 0, sampleW, sampleH).data;
                  const counts = new Map<number, number>();
                  let transparent = 0;
                  const total = sampleW * sampleH;
                  for (let p = 0; p < px.length; p += 4) {
                    if (px[p + 3] < 30) {
                      transparent++;
                    } else {
                      const bucket = ((px[p] >> 3) << 10) | ((px[p + 1] >> 3) << 5) | (px[p + 2] >> 3);
                      counts.set(bucket, (counts.get(bucket) || 0) + 1);
                    }
                  }
                  const opaqueTotal = total - transparent;
                  let top1 = 0;
                  let top2 = 0;
                  counts.forEach((c) => {
                    if (c >= top1) {
                      top2 = top1;
                      top1 = c;
                    } else if (c > top2) {
                      top2 = c;
                    }
                  });
                  const unique = counts.size;
                  const transShare = transparent / Math.max(1, total);
                  const top2Share = opaqueTotal > 0 ? (top1 + top2) / opaqueTotal : 1;
                  if (
                    opaqueTotal < total * 0.25 ||
                    (transShare > 0.45 && unique <= 45) ||
                    (w >= 64 && h >= 64 && (unique <= 12 || (unique <= 28 && top2Share > 0.92)))
                  ) {
                    isPlaceholder = true;
                  }
                }
                if (isPlaceholder) {
                  resolve({ base64Png: '', width: w, height: h, isPlaceholder: true });
                  return;
                }

                const canvas = document.createElement('canvas');
                canvas.width = w;
                canvas.height = h;
                const ctx = canvas.getContext('2d');
                if (!ctx) {
                  resolve(null);
                  return;
                }
                ctx.drawImage(img, 0, 0, w, h);
                resolve({ base64Png: canvas.toDataURL('image/png'), width: w, height: h, isPlaceholder: false });
              } catch {
                resolve(null);
              }
            };
            img.onerror = () => {
              clearTimeout(timer);
              resolve(null);
            };
            img.src = srcUrl;
          }
        );
      }, dataUrl),
      new Promise<null>((r) => setTimeout(() => r(null), 5500)),
    ]);

    if (result?.isPlaceholder) {
      return { base64Png: '', width: result.width, height: result.height, isPlaceholder: true };
    }
    if (result && result.base64Png) {
      return result;
    }
  } catch {
    // fall through to PNG header check
  } finally {
    if (!canReusePage) {
      await targetPage.close().catch(() => {});
    }
  }

  if (dataUrl.startsWith('data:image/png;base64,')) {
    const rawBuf = Buffer.from(dataUrl.slice('data:image/png;base64,'.length), 'base64');
    const dims = parsePngDimensions(rawBuf);
    if (dims) {
      return { base64Png: dataUrl, width: dims.width, height: dims.height };
    }
  }
  return null;
}

async function resolveBufferCandidateToPng(
  context: BrowserContext,
  buf: Buffer,
  mime: string,
  existingPage?: Page
): Promise<{ base64Png: string; width: number; height: number } | null> {
  // 0ms pure-Node fast path for valid PNG portraits >= 3.5KB (skips Chromium CDP + canvas round-trip)
  const pngDims = parsePngDimensions(buf);
  if (pngDims && pngDims.width >= 40 && pngDims.height >= 40 && buf.byteLength >= 3_500) {
    return {
      base64Png: `data:image/png;base64,${buf.toString('base64')}`,
      width: pngDims.width,
      height: pngDims.height,
    };
  }

  const dataUri = `data:${mime};base64,${buf.toString('base64')}`;
  const converted = await convertBufferToPngViaContext(context, dataUri, existingPage);
  if (converted?.isPlaceholder) return null;
  if (converted && converted.width >= 40 && converted.height >= 40 && converted.base64Png) {
    return converted;
  }

  if (pngDims && (!converted || !converted.isPlaceholder)) {
    if (pngDims.width < 40 || pngDims.height < 40) return null;
    return {
      base64Png: `data:image/png;base64,${buf.toString('base64')}`,
      width: pngDims.width,
      height: pngDims.height,
    };
  }
  return null;
}

export async function extractPhotoFromDirectPayload(params: {
  page: Page;
  context: BrowserContext;
  nidaValue: string;
  contentType: string;
  bodyBase64?: string;
  bodyText?: string;
  blockedPhotoHashes?: Set<string>;
}): Promise<ExtractedPhoto | null> {
  const { page, context, nidaValue, contentType, bodyBase64, bodyText, blockedPhotoHashes } = params;
  const safeTag = nidaValue.replace(/[^a-zA-Z0-9_-]/g, '').slice(-12) || 'profile';
  const isBlocked = (base64Png: string): boolean => {
    if (!blockedPhotoHashes || blockedPhotoHashes.size === 0) return false;
    return blockedPhotoHashes.has(base64Png.slice(0, 220) + ':' + base64Png.length);
  };

  if (bodyBase64) {
    const buf = Buffer.from(bodyBase64, 'base64');
    const mime = detectImageMimeFromBuffer(buf) || contentType.split(';')[0] || 'image/png';
    if (buf.byteLength >= 120 && detectImageMimeFromBuffer(buf)) {
      const resolved = await resolveBufferCandidateToPng(context, buf, mime, page);
      if (resolved && !isBlocked(resolved.base64Png)) {
        return {
          base64Png: resolved.base64Png,
          width: resolved.width,
          height: resolved.height,
          filename: `nida_profile_${safeTag}.png`,
          sourceHint: 'direct-api-binary',
        };
      }
    }
    return null;
  }

  if (bodyText) {
    const trimmed = bodyText.trim();
    if (!trimmed) return null;
    const directCandidates: NetworkPhotoCandidate[] = [];
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        collectCandidatesFromJson(JSON.parse(trimmed), '', 0, directCandidates);
      } catch {
        return null;
      }
    } else {
      const decoded = tryDecodeBase64Image(trimmed);
      if (decoded && decoded.buffer.byteLength >= 120) {
        directCandidates.push({
          kind: 'buffer',
          buffer: decoded.buffer,
          mime: decoded.mime,
          hint: 'direct-api-base64',
          score: 90,
        });
      }
    }
    directCandidates.sort((a, b) => b.score - a.score);
    for (const c of directCandidates) {
      if (c.kind === 'buffer' && c.buffer) {
        const resolved = await resolveBufferCandidateToPng(context, c.buffer, c.mime, page);
        if (resolved && !isBlocked(resolved.base64Png)) {
          return {
            base64Png: resolved.base64Png,
            width: resolved.width,
            height: resolved.height,
            filename: `nida_profile_${safeTag}.png`,
            sourceHint: sanitizeText(c.hint, 80),
          };
        }
      } else if (c.kind === 'url' && c.url && !isIgnoredImageUrl(c.url)) {
        try {
          const absUrl = new URL(c.url, page.url()).toString();
          const res = await page.request.get(absUrl, { timeout: 5_000 });
          if (res.ok()) {
            const buf = await res.body();
            const mime = detectImageMimeFromBuffer(buf);
            if (mime) {
              const resolved = await resolveBufferCandidateToPng(context, buf, mime, page);
              if (resolved && !isBlocked(resolved.base64Png)) {
                return {
                  base64Png: resolved.base64Png,
                  width: resolved.width,
                  height: resolved.height,
                  filename: `nida_profile_${safeTag}.png`,
                  sourceHint: sanitizeText(c.hint, 80),
                };
              }
            }
          }
        } catch {
          // try next candidate
        }
      }
    }
  }

  return null;
}

export async function extractCleanPngPhotos(params: {
  page: Page;
  context: BrowserContext;
  nidaValue: string;
  networkCandidates?: NetworkPhotoCandidate[];
  onlyChangedMediaFirst?: boolean;
  strictChangedOnly?: boolean;
  blockedPhotoHashes?: Set<string>;
}): Promise<ExtractedPhoto[]> {
  const {
    page,
    context,
    nidaValue,
    networkCandidates = [],
    onlyChangedMediaFirst = true,
    strictChangedOnly = false,
    blockedPhotoHashes,
  } = params;
  const safeTag = nidaValue.replace(/[^a-zA-Z0-9_-]/g, '').slice(-12) || 'profile';

  const isBlockedHash = (base64Png: string): boolean => {
    if (!blockedPhotoHashes || blockedPhotoHashes.size === 0) return false;
    return blockedPhotoHashes.has(base64Png.slice(0, 220) + ':' + base64Png.length);
  };

  // Fast path: if the network interceptor already captured a high-confidence image buffer
  // during this submission, convert & return it immediately without waiting for DOM scans.
  for (const netItem of networkCandidates) {
    if (netItem.kind !== 'buffer' || !netItem.buffer || netItem.score < 70) continue;
    try {
      const resolved = await resolveBufferCandidateToPng(context, netItem.buffer, netItem.mime, page);
      if (resolved && !isBlockedHash(resolved.base64Png)) {
        return [
          {
            base64Png: resolved.base64Png,
            width: resolved.width,
            height: resolved.height,
            filename: `nida_profile_${safeTag}.png`,
            sourceHint: sanitizeText(netItem.hint, 80),
          },
        ];
      }
    } catch {
      // continue to DOM scan
    }
  }

  await page
    .evaluate(() => {
      document.querySelectorAll('img').forEach((img) => {
        const htmlImg = img as HTMLImageElement;
        const style = window.getComputedStyle(htmlImg);
        if (style.display === 'none' || style.visibility === 'hidden') return;
        const inChrome = Boolean(
          htmlImg.closest(
            'header, nav, footer, mat-toolbar, nz-avatar, .ant-avatar, .navbar, .topbar, .app-header, .site-header, .main-header, .user-profile'
          )
        );
        if (inChrome) return;
        const src = htmlImg.currentSrc || htmlImg.src || '';
        const preSrc = htmlImg.getAttribute('data-bot-pre-src');
        if (
          src &&
          (preSrc === null || preSrc !== src) &&
          (!htmlImg.complete || htmlImg.getAttribute('loading') === 'lazy')
        ) {
          try {
            htmlImg.scrollIntoView({ block: 'center', behavior: 'instant' as ScrollBehavior });
          } catch {
            // ignore scroll errors
          }
        }
      });
    })
    .catch(() => {});

  await page
    .waitForFunction(
      () => {
        let stillLoadingBar = false;
        const loaders = document.querySelectorAll(
          'app-loader, mat-progress-bar[mode="query"], mat-progress-bar[mode="indeterminate"], mat-spinner, nz-spin, .ant-spin-spinning, .ant-btn-loading, img[alt*="loading" i], [role="progressbar"]'
        );
        for (let i = 0; i < loaders.length; i++) {
          const el = loaders[i] as HTMLElement;
          const st = window.getComputedStyle(el);
          const rc = el.getBoundingClientRect();
          if (st.display !== 'none' && st.visibility !== 'hidden' && st.opacity !== '0' && rc.width > 0 && rc.height > 0) {
            stillLoadingBar = true;
            break;
          }
        }
        const imgs = Array.from(document.querySelectorAll('img'));
        let hasNewLoadingImg = false;
        let hasNewReadyRealImg = false;
        for (const img of imgs) {
          const style = window.getComputedStyle(img);
          const rect = img.getBoundingClientRect();
          if (style.display === 'none' || style.visibility === 'hidden' || rect.width < 40 || rect.height < 40) {
            continue;
          }
          const inHeader = Boolean(
            img.closest(
              'header, nav, footer, mat-toolbar, nz-avatar, .ant-avatar, .navbar, .topbar, .app-header, .site-header, .main-header, .user-profile'
            )
          );
          if (inHeader) continue;
          const src = img.currentSrc || img.src || '';
          const meta = `${img.alt || ''} ${img.className || ''} ${src.startsWith('data:') ? '' : src}`.toLowerCase();
          if (
            /placeholder|loading\s*photo|no[-_.]?photo|no[-_.]?image|silhouette|avatar\.svg|\.svg(?:\?|$)|data:image\/svg/.test(
              meta
            )
          ) {
            continue;
          }
          const preSrc = img.getAttribute('data-bot-pre-src');
          const isNewOrChanged = preSrc === null || preSrc !== src;
          if (!isNewOrChanged) continue;
          if (img.complete && img.naturalWidth >= 40) {
            hasNewReadyRealImg = true;
          } else if (src) {
            hasNewLoadingImg = true;
          }
        }
        if (hasNewReadyRealImg) return true;
        return !stillLoadingBar && !hasNewLoadingImg;
      },
      undefined,
      { timeout: 3_500 }
    )
    .catch(() => {});

  // NOTE: Never declare named inner functions inside page.evaluate (tsx keepNames injects __name).
  const domScan = await Promise.race([
    page.evaluate(
    async ({ preferChanged, strictOnly }) => {
      const imgCandidates: Array<{
        index: number;
        score: number;
        src: string;
        width: number;
        height: number;
        inPagePng: string | null;
        blobDataUri: string | null;
        hint: string;
        changed: boolean;
      }> = [];
      const canvasCandidates: Array<{ base64Png: string; width: number; height: number; score: number }> = [];
      const bgUrls: Array<{ url: string; blobDataUri: string | null; score: number }> = [];

      const targets: Array<{ doc: Document; win: Window; isIframe: boolean }> = [
        { doc: document, win: window, isIframe: false },
      ];
      document.querySelectorAll('iframe').forEach((frame) => {
        try {
          if (frame.contentDocument && frame.contentWindow) {
            targets.push({ doc: frame.contentDocument, win: frame.contentWindow, isIframe: true });
          }
        } catch {
          // cross-origin iframe
        }
      });

      const junkMetaRe =
        /logo|banner|coat.?of.?arms|emblem|flag|spinner|loader|brand|watermark|placeholder|loading\s*photo|no[-_.]?photo|no[-_.]?image|no[-_.]?pic|missing[-_.]?photo|empty[-_.]?photo|blank[-_.]?photo|silhouette|anonymous|default[-_.]?(?:avatar|photo|image|user|profile|pic)|(?:avatar|photo|user|profile)[-_.]?default|avatar\.svg/;

      const genericAssetPathRe =
        /(?:^|\/)(?:avatar|default|user|person|blank|empty|dummy|sample|anon|silhouette|placeholder|no[-_.]?photo|no[-_.]?image|no[-_.]?pic)(?:[-_.]\w+)?\.(?:svg|png|jpe?g|webp|gif)(?:\?.*)?$/i;

      for (const target of targets) {
        const { doc, win, isIframe } = target;
        const imgs = Array.from(doc.querySelectorAll('img'));

        for (let i = 0; i < imgs.length; i++) {
          const img = imgs[i] as HTMLImageElement;
          const style = win.getComputedStyle(img);
          const rect = img.getBoundingClientRect();
          if (
            style.display === 'none' ||
            style.visibility === 'hidden' ||
            rect.width < 40 ||
            rect.height < 40 ||
            !img.complete ||
            img.naturalWidth < 40 ||
            img.naturalHeight < 40
          ) {
            continue;
          }

          const src = img.currentSrc || img.src || '';
          if (!src) continue;
          if (/^data:image\/svg/i.test(src) || /\.svg(?:\?|$)/i.test(src)) continue;

          const alt = img.alt || '';
          const cls = typeof img.className === 'string' ? img.className : '';
          const id = img.id || '';
          const inHeaderOrFooter = Boolean(
            img.closest(
              'header, nav, footer, mat-toolbar, nz-avatar, .ant-avatar, .navbar, .topbar, .app-header, .site-header, .main-header, .user-profile, .dropdown-menu'
            )
          );
          let urlPathPart = '';
          if (!src.startsWith('data:') && !src.startsWith('blob:')) {
            try {
              const parsedUrl = new URL(src, win.location.href);
              urlPathPart = `${parsedUrl.pathname}${parsedUrl.search}`;
            } catch {
              urlPathPart = src;
            }
          }
          const meta = `${alt} ${cls} ${id} ${urlPathPart}`.toLowerCase();

          if (
            inHeaderOrFooter ||
            (rect.top < 45 && rect.height < 48) ||
            junkMetaRe.test(meta) ||
            (urlPathPart && genericAssetPathRe.test(urlPathPart))
          ) {
            continue;
          }

          const aspect = img.naturalWidth / img.naturalHeight;
          if (aspect > 3.0 || aspect < 0.25) continue;

          const preSrc = img.getAttribute('data-bot-pre-src');
          const changed = preSrc === null || preSrc !== src;

          let score = 10;
          if (changed) score += 120;
          if (src.startsWith('data:image/')) score += 60;
          if (src.startsWith('blob:')) score += 55;
          if (/\/dms\/|photo|avatar|profile|portrait|focal|nida|person|user|member|passport|biometric/.test(meta)) {
            score += 45;
          }
          if (aspect >= 0.55 && aspect <= 1.45) score += 25;
          if (style.borderRadius && style.borderRadius !== '0px') score += 15;
          if (rect.top > 60 && rect.top < 850) score += 10;

          let inPagePng: string | null = null;
          let looksPlaceholder = false;
          try {
            const sampleW = Math.min(48, img.naturalWidth);
            const sampleH = Math.min(48, img.naturalHeight);
            const sCanvas = doc.createElement('canvas');
            sCanvas.width = sampleW;
            sCanvas.height = sampleH;
            const sCtx = sCanvas.getContext('2d');
            if (sCtx) {
              sCtx.drawImage(img, 0, 0, sampleW, sampleH);
              const px = sCtx.getImageData(0, 0, sampleW, sampleH).data;
              const counts = new Map<number, number>();
              let transparent = 0;
              const total = sampleW * sampleH;
              for (let p = 0; p < px.length; p += 4) {
                if (px[p + 3] < 30) {
                  transparent++;
                } else {
                  const bucket = ((px[p] >> 3) << 10) | ((px[p + 1] >> 3) << 5) | (px[p + 2] >> 3);
                  counts.set(bucket, (counts.get(bucket) || 0) + 1);
                }
              }
              const opaqueTotal = total - transparent;
              let top1 = 0;
              let top2 = 0;
              counts.forEach((c) => {
                if (c >= top1) {
                  top2 = top1;
                  top1 = c;
                } else if (c > top2) {
                  top2 = c;
                }
              });
              const unique = counts.size;
              const transShare = transparent / Math.max(1, total);
              const top2Share = opaqueTotal > 0 ? (top1 + top2) / opaqueTotal : 1;
              if (
                opaqueTotal < total * 0.25 ||
                (transShare > 0.45 && unique <= 45) ||
                (img.naturalWidth >= 64 &&
                  img.naturalHeight >= 64 &&
                  (unique <= 12 || (unique <= 28 && top2Share > 0.92)))
              ) {
                looksPlaceholder = true;
              }
            }

            if (!looksPlaceholder) {
              const canvas = doc.createElement('canvas');
              canvas.width = img.naturalWidth;
              canvas.height = img.naturalHeight;
              const ctx = canvas.getContext('2d');
              if (ctx) {
                ctx.drawImage(img, 0, 0, img.naturalWidth, img.naturalHeight);
                inPagePng = canvas.toDataURL('image/png');
              }
            }
          } catch {
            inPagePng = null;
          }

          if (looksPlaceholder) continue;

          let blobDataUri: string | null = null;
          if (!inPagePng && src.startsWith('blob:')) {
            try {
              const ctrl = new AbortController();
              const t = setTimeout(() => ctrl.abort(), 3_500);
              const blobResp = await win.fetch(src, { signal: ctrl.signal }).finally(() => clearTimeout(t));
              const blob = await blobResp.blob();
              blobDataUri = await new Promise<string | null>((resolve) => {
                const reader = new FileReader();
                reader.onloadend = () => resolve(typeof reader.result === 'string' ? reader.result : null);
                reader.onerror = () => resolve(null);
                reader.readAsDataURL(blob);
              });
            } catch {
              blobDataUri = null;
            }
          }

          if (!isIframe) {
            img.setAttribute('data-bot-photo-idx', String(i));
          }
          if (!isIframe || inPagePng || blobDataUri) {
            imgCandidates.push({
              index: isIframe ? -1 : i,
              score,
              src,
              width: img.naturalWidth,
              height: img.naturalHeight,
              inPagePng,
              blobDataUri,
              hint:
                alt ||
                (src.startsWith('data:')
                  ? 'embedded-image'
                  : src.startsWith('blob:')
                    ? 'blob-image'
                    : urlPathPart.split('/').pop()?.split('?')[0] || 'profile-photo'),
              changed,
            });
          }
        }

        doc.querySelectorAll('canvas').forEach((node) => {
          const c = node as HTMLCanvasElement;
          const style = win.getComputedStyle(c);
          const rect = c.getBoundingClientRect();
          if (
            style.display === 'none' ||
            style.visibility === 'hidden' ||
            rect.width < 40 ||
            rect.height < 40 ||
            c.width < 40 ||
            c.height < 40
          ) {
            return;
          }
          try {
            const png = c.toDataURL('image/png');
            const preLen = c.getAttribute('data-bot-pre-len');
            if (preLen && preLen === String(png.length)) return;
            const ctx = c.getContext('2d');
            if (ctx) {
              const sample = ctx.getImageData(0, 0, Math.min(c.width, 48), Math.min(c.height, 48)).data;
              const counts = new Map<number, number>();
              let transparent = 0;
              const total = Math.floor(sample.length / 4);
              for (let p = 0; p < sample.length; p += 4) {
                if (sample[p + 3] < 30) {
                  transparent++;
                } else {
                  const bucket = ((sample[p] >> 3) << 10) | ((sample[p + 1] >> 3) << 5) | (sample[p + 2] >> 3);
                  counts.set(bucket, (counts.get(bucket) || 0) + 1);
                }
              }
              const opaqueTotal = total - transparent;
              let top1 = 0;
              let top2 = 0;
              counts.forEach((cnt) => {
                if (cnt >= top1) {
                  top2 = top1;
                  top1 = cnt;
                } else if (cnt > top2) {
                  top2 = cnt;
                }
              });
              const unique = counts.size;
              const top2Share = opaqueTotal > 0 ? (top1 + top2) / opaqueTotal : 1;
              if (
                opaqueTotal < total * 0.25 ||
                (c.width >= 64 && c.height >= 64 && (unique <= 12 || (unique <= 28 && top2Share > 0.92)))
              ) {
                return;
              }
            }
            canvasCandidates.push({ base64Png: png, width: c.width, height: c.height, score: 130 });
          } catch {
            // ignore tainted canvas
          }
        });

        if (imgCandidates.length === 0 && canvasCandidates.length === 0) {
          const bgNodes = Array.from(doc.querySelectorAll('div, span, figure, a, section'));
          for (const node of bgNodes) {
            const el = node as HTMLElement;
            const rect = el.getBoundingClientRect();
            if (rect.width < 48 || rect.height < 48 || rect.width > 600 || rect.height > 600) continue;
            if (
              el.closest(
                'header, nav, footer, mat-toolbar, nz-avatar, .ant-avatar, .navbar, .topbar, .app-header, .site-header, .main-header, .user-profile'
              )
            ) {
              continue;
            }
            const style = win.getComputedStyle(el);
            const bg = style.backgroundImage;
            if (!bg || bg === 'none' || !bg.includes('url(')) continue;
            const match = bg.match(/url\(["']?([^"')]+)["']?\)/i);
            const rawUrl = match?.[1]?.trim() || '';
            if (
              !rawUrl ||
              /^data:image\/svg/i.test(rawUrl) ||
              /\.svg(?:\?|$)/i.test(rawUrl) ||
              junkMetaRe.test(rawUrl) ||
              /gradient/i.test(rawUrl)
            ) {
              continue;
            }
            const cls = `${typeof el.className === 'string' ? el.className : ''} ${el.id || ''}`.toLowerCase();
            const score = /photo|avatar|profile|portrait|nida|pic|passport/.test(cls + ' ' + rawUrl) ? 105 : 60;
            let bgBlobUri: string | null = null;
            if (rawUrl.startsWith('blob:')) {
              try {
                const ctrl = new AbortController();
                const t = setTimeout(() => ctrl.abort(), 3_500);
                const blobResp = await win.fetch(rawUrl, { signal: ctrl.signal }).finally(() => clearTimeout(t));
                const blob = await blobResp.blob();
                bgBlobUri = await new Promise<string | null>((resolve) => {
                  const reader = new FileReader();
                  reader.onloadend = () => resolve(typeof reader.result === 'string' ? reader.result : null);
                  reader.onerror = () => resolve(null);
                  reader.readAsDataURL(blob);
                });
              } catch {
                bgBlobUri = null;
              }
            }
            bgUrls.push({ url: rawUrl, blobDataUri: bgBlobUri, score });
          }

          doc.querySelectorAll('svg image').forEach((node) => {
            const href = node.getAttribute('href') || node.getAttribute('xlink:href') || '';
            const rect = node.getBoundingClientRect();
            if (href && rect.width >= 40 && rect.height >= 40 && !junkMetaRe.test(href) && !/\.svg(?:\?|$)/i.test(href)) {
              bgUrls.push({ url: href, blobDataUri: null, score: 90 });
            }
          });
        }
      }

      imgCandidates.sort((a, b) => b.score - a.score);
      const filteredImgs = preferChanged ? imgCandidates.filter((c) => c.changed) : imgCandidates;
      const hadOnlyUnchangedImgs = filteredImgs.length === 0 && imgCandidates.length > 0;

      const imgs = strictOnly && preferChanged ? filteredImgs.slice(0, 4) : (filteredImgs.length > 0 ? filteredImgs : imgCandidates).slice(0, 4);

      return {
        imgs,
        hadOnlyUnchangedImgs,
        canvases: canvasCandidates.sort((a, b) => b.score - a.score).slice(0, 2),
        bgUrls: bgUrls.sort((a, b) => b.score - a.score).slice(0, 3),
      };
    },
    { preferChanged: onlyChangedMediaFirst, strictOnly: strictChangedOnly }
  ),
  new Promise<{
    imgs: Array<{
      index: number;
      score: number;
      src: string;
      width: number;
      height: number;
      inPagePng: string | null;
      blobDataUri: string | null;
      hint: string;
      changed: boolean;
    }>;
    hadOnlyUnchangedImgs: boolean;
    canvases: Array<{ base64Png: string; width: number; height: number; score: number }>;
    bgUrls: Array<{ url: string; blobDataUri: string | null; score: number }>;
  }>((resolve) =>
    setTimeout(
      () => resolve({ imgs: [], hadOnlyUnchangedImgs: false, canvases: [], bgUrls: [] }),
      5_500
    )
  ),
  ]);

  const extracted: ExtractedPhoto[] = [];

  const imgsToProcess =
    onlyChangedMediaFirst && domScan.hadOnlyUnchangedImgs && (strictChangedOnly || networkCandidates.length > 0)
      ? []
      : domScan.imgs;

  for (let idx = 0; idx < imgsToProcess.length; idx++) {
    const item = imgsToProcess[idx];
    const filename =
      extracted.length === 0
        ? `nida_profile_${safeTag}.png`
        : `nida_profile_${safeTag}_${extracted.length + 1}.png`;

    if (item.inPagePng && item.inPagePng.startsWith('data:image/png;base64,')) {
      if (!isBlockedHash(item.inPagePng)) {
        extracted.push({
          base64Png: item.inPagePng,
          width: item.width,
          height: item.height,
          filename,
          sourceHint: sanitizeText(item.hint, 80),
        });
      }
      continue;
    }

    if (item.blobDataUri && item.blobDataUri.startsWith('data:image/')) {
      const converted = await convertBufferToPngViaContext(context, item.blobDataUri, page);
      if (converted && !converted.isPlaceholder && converted.width >= 40 && converted.height >= 40 && converted.base64Png) {
        if (!isBlockedHash(converted.base64Png)) {
          extracted.push({
            base64Png: converted.base64Png,
            width: converted.width,
            height: converted.height,
            filename,
            sourceHint: sanitizeText(item.hint, 80),
          });
        }
        continue;
      }
    }

    if (/^https?:/i.test(item.src) && !isIgnoredImageUrl(item.src)) {
      try {
        const res = await page.request.get(item.src, { timeout: 6_000 });
        if (res.ok()) {
          const buf = await res.body();
          const mime = detectImageMimeFromBuffer(buf) || res.headers()['content-type']?.split(';')[0] || 'image/jpeg';
          const resolved = await resolveBufferCandidateToPng(context, buf, mime, page);
          if (resolved && !isBlockedHash(resolved.base64Png)) {
            extracted.push({
              base64Png: resolved.base64Png,
              width: resolved.width,
              height: resolved.height,
              filename,
              sourceHint: sanitizeText(item.hint, 80),
            });
            continue;
          }
        }
      } catch {
        // fall through to element screenshot
      }
    }

    if (item.index >= 0) {
      try {
        const loc = page.locator(`img[data-bot-photo-idx="${item.index}"]`).first();
        if ((await loc.count()) > 0 && (await loc.isVisible())) {
          await loc.evaluate((el) => {
            const htmlEl = el as HTMLElement;
            htmlEl.dataset.prevRadius = htmlEl.style.borderRadius;
            htmlEl.style.borderRadius = '0px';
          });
          const pngBuf = await loc.screenshot({ type: 'png', timeout: 4_500 });
          await loc.evaluate((el) => {
            const htmlEl = el as HTMLElement;
            htmlEl.style.borderRadius = htmlEl.dataset.prevRadius || '';
          });
          const resolved = await resolveBufferCandidateToPng(context, pngBuf, 'image/png', page);
          if (resolved && !isBlockedHash(resolved.base64Png)) {
            extracted.push({
              base64Png: resolved.base64Png,
              width: resolved.width,
              height: resolved.height,
              filename,
              sourceHint: sanitizeText(item.hint, 80),
            });
          }
        }
      } catch {
        // ignore screenshot fallback failure
      }
    }
  }

  if (extracted.length > 0) return extracted;

  for (const c of domScan.canvases) {
    if (!isBlockedHash(c.base64Png)) {
      extracted.push({
        base64Png: c.base64Png,
        width: c.width,
        height: c.height,
        filename: `nida_profile_${safeTag}.png`,
        sourceHint: 'canvas-photo',
      });
    }
  }
  if (extracted.length > 0) return extracted;

  for (const netItem of networkCandidates) {
    try {
      if (netItem.kind === 'buffer' && netItem.buffer) {
        const resolved = await resolveBufferCandidateToPng(context, netItem.buffer, netItem.mime, page);
        if (resolved && !isBlockedHash(resolved.base64Png)) {
          extracted.push({
            base64Png: resolved.base64Png,
            width: resolved.width,
            height: resolved.height,
            filename: `nida_profile_${safeTag}.png`,
            sourceHint: sanitizeText(netItem.hint, 80),
          });
          return extracted;
        }
      } else if (netItem.kind === 'url' && netItem.url && !isIgnoredImageUrl(netItem.url)) {
        const resolvedUrl = new URL(netItem.url, page.url()).toString();
        const res = await page.request.get(resolvedUrl, { timeout: 6_000 });
        if (res.ok()) {
          const buf = await res.body();
          const mime = detectImageMimeFromBuffer(buf);
          if (mime) {
            const resolved = await resolveBufferCandidateToPng(context, buf, mime, page);
            if (resolved && !isBlockedHash(resolved.base64Png)) {
              extracted.push({
                base64Png: resolved.base64Png,
                width: resolved.width,
                height: resolved.height,
                filename: `nida_profile_${safeTag}.png`,
                sourceHint: sanitizeText(netItem.hint, 80),
              });
              return extracted;
            }
          }
        }
      }
    } catch {
      // try next network candidate
    }
  }

  for (const bg of domScan.bgUrls) {
    try {
      const dataOrBlobUri = bg.blobDataUri || (bg.url.startsWith('data:image/') ? bg.url : '');
      if (dataOrBlobUri) {
        const converted = await convertBufferToPngViaContext(context, dataOrBlobUri, page);
        if (converted && !converted.isPlaceholder && converted.width >= 40 && converted.height >= 40 && converted.base64Png) {
          if (!isBlockedHash(converted.base64Png)) {
            extracted.push({
              base64Png: converted.base64Png,
              width: converted.width,
              height: converted.height,
              filename: `nida_profile_${safeTag}.png`,
              sourceHint: 'css-background-photo',
            });
            return extracted;
          }
        }
      } else if (!isIgnoredImageUrl(bg.url)) {
        const absUrl = new URL(bg.url, page.url()).toString();
        const res = await page.request.get(absUrl, { timeout: 6_000 });
        if (res.ok()) {
          const buf = await res.body();
          const mime = detectImageMimeFromBuffer(buf);
          if (mime) {
            const resolved = await resolveBufferCandidateToPng(context, buf, mime, page);
            if (resolved && !isBlockedHash(resolved.base64Png)) {
              extracted.push({
                base64Png: resolved.base64Png,
                width: resolved.width,
                height: resolved.height,
                filename: `nida_profile_${safeTag}.png`,
                sourceHint: 'css-background-photo',
              });
              return extracted;
            }
          }
        }
      }
    } catch {
      // continue
    }
  }

  if (!strictChangedOnly && onlyChangedMediaFirst && domScan.hadOnlyUnchangedImgs && domScan.imgs.length > 0) {
    const first = domScan.imgs[0];
    if (first.inPagePng && first.inPagePng.startsWith('data:image/png;base64,') && !isBlockedHash(first.inPagePng)) {
      extracted.push({
        base64Png: first.inPagePng,
        width: first.width,
        height: first.height,
        filename: `nida_profile_${safeTag}.png`,
        sourceHint: sanitizeText(first.hint, 80),
      });
    }
  }

  return extracted;
}
