import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import type { BrowserContext, Locator, Page } from 'playwright';
import {
  attachNetworkPhotoInterceptor,
  extractCleanPngPhotos,
  snapshotPreSubmitMedia,
  type ExtractedPhoto,
} from './photoExtractor.ts';
import { sanitizeText } from './security.ts';

const AI_MODEL = 'gemini-4-hydrogen';

let cachedClient: GoogleGenAI | null = null;
let cachedApiKey = '';

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim() || '';
  if (!apiKey) return null;
  if (!cachedClient || cachedApiKey !== apiKey) {
    cachedApiKey = apiKey;
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });
  }
  return cachedClient;
}

export function isAiBackupRobotEnabled(): boolean {
  return Boolean(process.env.GEMINI_API_KEY?.trim());
}

interface CompactElementInfo {
  idx: number;
  tag: string;
  type: string;
  name: string;
  id: string;
  placeholder: string;
  label: string;
  text: string;
  valueLen: number;
  disabled: boolean;
}

interface CompactImageInfo {
  idx: number;
  tag: string;
  width: number;
  height: number;
  alt: string;
  hasSrc: boolean;
}

interface PageObservation {
  url: string;
  title: string;
  alerts: string[];
  bodyExcerpt: string;
  elements: CompactElementInfo[];
  images: CompactImageInfo[];
  screenshotBase64: string;
}

type AiActionType =
  | 'fill_login'
  | 'click_element'
  | 'submit_nida'
  | 'dismiss_overlay'
  | 'step_back_reload'
  | 'extract_photo_element'
  | 'wait_briefly'
  | 'abort';

interface AiDecision {
  action: AiActionType;
  usernameIndex?: number;
  passwordIndex?: number;
  nidaInputIndex?: number;
  clickIndex?: number;
  photoImageIndex?: number;
  useDashedNida?: boolean;
  reason?: string;
}

const AI_DECISION_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    action: {
      type: Type.STRING,
      enum: [
        'fill_login',
        'click_element',
        'submit_nida',
        'dismiss_overlay',
        'step_back_reload',
        'extract_photo_element',
        'wait_briefly',
        'abort',
      ],
      description: 'Exact next browser action to progress toward obtaining the NIDA member photo.',
    },
    usernameIndex: {
      type: Type.INTEGER,
      description: 'Element idx for username/email input when action is fill_login.',
    },
    passwordIndex: {
      type: Type.INTEGER,
      description: 'Element idx for password input when action is fill_login.',
    },
    nidaInputIndex: {
      type: Type.INTEGER,
      description: 'Element idx for NIDA / NIN input field when action is submit_nida.',
    },
    clickIndex: {
      type: Type.INTEGER,
      description: 'Element idx of button/link to click (Sign In, Update Profile, Submit, Dismiss, Confirm).',
    },
    photoImageIndex: {
      type: Type.INTEGER,
      description: 'Image idx from images[] if a real member passport/ID photo is already visible on screen.',
    },
    useDashedNida: {
      type: Type.BOOLEAN,
      description: 'True if NIDA field requires dashed format YYYYMMDD-XXXXX-XXXXX-XX instead of 20 compact digits.',
    },
    reason: {
      type: Type.STRING,
      description: 'Brief 1-sentence reason for this step.',
    },
  },
  required: ['action'],
};

async function observeCompactPageState(page: Page): Promise<PageObservation> {
  const domState = await page.evaluate(() => {
    const prevMarked = document.querySelectorAll('[data-ai-idx], [data-ai-img-idx]');
    for (let i = 0; i < prevMarked.length; i++) {
      prevMarked[i].removeAttribute('data-ai-idx');
      prevMarked[i].removeAttribute('data-ai-img-idx');
    }

    const rawElements = Array.from(
      document.querySelectorAll('input, textarea, select, button, a, [role="button"], [type="submit"]')
    );
    const elements: Array<{
      idx: number;
      tag: string;
      type: string;
      name: string;
      id: string;
      placeholder: string;
      label: string;
      text: string;
      valueLen: number;
      disabled: boolean;
    }> = [];

    let idx = 0;
    for (let i = 0; i < rawElements.length && idx < 45; i++) {
      const el = rawElements[i] as HTMLElement;
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) continue;
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') continue;

      const inputEl = el as HTMLInputElement;
      const type = (inputEl.type || '').toLowerCase();
      if (type === 'hidden') continue;

      let labelText = '';
      if (inputEl.id) {
        const lbl = document.querySelector(`label[for="${CSS.escape(inputEl.id)}"]`);
        if (lbl) labelText = (lbl.textContent || '').trim();
      }
      if (!labelText) {
        const matField = el.closest('mat-form-field, .form-group, label');
        if (matField) {
          const matLbl = matField.querySelector('mat-label, label');
          if (matLbl) labelText = (matLbl.textContent || '').trim();
        }
      }

      el.setAttribute('data-ai-idx', String(idx));
      elements.push({
        idx,
        tag: el.tagName.toLowerCase(),
        type,
        name: (inputEl.name || '').slice(0, 40),
        id: (el.id || '').slice(0, 40),
        placeholder: (inputEl.placeholder || '').slice(0, 60),
        label: labelText.replace(/\s+/g, ' ').slice(0, 60),
        text: (el.innerText || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().slice(0, 60),
        valueLen: typeof inputEl.value === 'string' ? inputEl.value.length : 0,
        disabled: Boolean((el as HTMLButtonElement).disabled),
      });
      idx += 1;
    }

    const alerts: string[] = [];
    const alertNodes = document.querySelectorAll(
      '[role="alert"], .mat-snack-bar-container, .mat-mdc-snack-bar-container, .swal2-popup, .alert, .toast, .error-message'
    );
    for (let i = 0; i < alertNodes.length && alerts.length < 6; i++) {
      const node = alertNodes[i] as HTMLElement;
      const rect = node.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) continue;
      const style = window.getComputedStyle(node);
      if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') continue;
      const txt = (node.innerText || '').replace(/\s+/g, ' ').trim();
      if (txt) alerts.push(txt.slice(0, 200));
    }

    const images: Array<{
      idx: number;
      tag: string;
      width: number;
      height: number;
      alt: string;
      hasSrc: boolean;
    }> = [];
    const imgNodes = document.querySelectorAll('img, canvas');
    let imgIdx = 0;
    for (let i = 0; i < imgNodes.length && imgIdx < 16; i++) {
      const el = imgNodes[i] as HTMLElement;
      const rect = el.getBoundingClientRect();
      if (rect.width < 36 || rect.height < 36) continue;
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') continue;
      el.setAttribute('data-ai-img-idx', String(imgIdx));
      images.push({
        idx: imgIdx,
        tag: el.tagName.toLowerCase(),
        width: Math.round(rect.width),
        height: Math.round(rect.height),
        alt: ((el as HTMLImageElement).alt || '').slice(0, 50),
        hasSrc: el.tagName.toLowerCase() === 'canvas' || Boolean((el as HTMLImageElement).src),
      });
      imgIdx += 1;
    }

    const bodyExcerpt = (document.body?.innerText || '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 1200);

    return {
      url: window.location.href,
      title: document.title || '',
      alerts,
      bodyExcerpt,
      elements,
      images,
    };
  });

  const shotBuf = await page
    .screenshot({ type: 'jpeg', quality: 52, fullPage: false })
    .catch(() => null);

  return {
    ...domState,
    screenshotBase64: shotBuf ? shotBuf.toString('base64') : '',
  };
}

async function askGeminiNextStep(
  ai: GoogleGenAI,
  observation: PageObservation,
  history: string[],
  nidaFormats: { compact: string; dashed: string }
): Promise<AiDecision> {
  const promptText = [
    `Current URL: ${observation.url}`,
    `Title: ${observation.title}`,
    observation.alerts.length > 0 ? `Visible Alerts: ${observation.alerts.join(' | ')}` : 'Visible Alerts: none',
    `Page Text Excerpt: ${observation.bodyExcerpt}`,
    `Interactive Elements (use data-ai-idx values): ${JSON.stringify(observation.elements)}`,
    `Visible Images/Canvases (use data-ai-img-idx values): ${JSON.stringify(observation.images)}`,
    `NIDA formats available -> compact: ${nidaFormats.compact}, dashed: ${nidaFormats.dashed}`,
    history.length > 0 ? `Previous AI steps taken: ${history.join(' -> ')}` : 'Previous AI steps taken: none',
  ].join('\n');

  const parts: Array<{ text: string } | { inlineData: { mimeType: string; data: string } }> = [];
  if (observation.screenshotBase64) {
    parts.push({
      inlineData: {
        mimeType: 'image/jpeg',
        data: observation.screenshotBase64,
      },
    });
  }
  parts.push({ text: promptText });

  const maxAttempts = 2;
  let lastErr: unknown;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      const response = await ai.models.generateContent({
        model: AI_MODEL,
        contents: { parts },
        config: {
          systemInstruction:
            'You are an ultra-fast browser automation navigator for the NHIF Employer Portal NIDA photo lookup flow. ' +
            'Goal: reach the member profile result showing the NIDA passport/ID photo as fast as possible. ' +
            'Rules:\n' +
            '1) If a visible login form (username + password) is present, return action="fill_login" with usernameIndex, passwordIndex, and clickIndex (Sign In button).\n' +
            '2) If a modal/toast/alert like "Service Temporarily Unavailable" blocks the page and we already submitted NIDA, return action="step_back_reload" so the page reloads cleanly back to the Update Profile entry step.\n' +
            '3) If a confirmation dialog ("Confirm", "Yes", "OK", "Continue") is open, return action="click_element" on that confirm button.\n' +
            '4) If an "Update Profile" / "Sasisha Wasifu" button or link is shown before the NIDA form, return action="click_element" on it.\n' +
            '5) If a NIDA / NIN input field is visible, return action="submit_nida" with nidaInputIndex and clickIndex (the submit/search button next to it). Set useDashedNida=true only if placeholder shows hyphens/dashes or previous compact attempt failed validation.\n' +
            '6) If a genuine member portrait photo is visible in images[] (exclude small icons/logos), return action="extract_photo_element" with photoImageIndex.\n' +
            '7) If a spinner/loading indicator ("Loading...", "Logging in...") is still active, return action="wait_briefly".\n' +
            '8) Only return action="abort" if the portal explicitly states the NIDA number does not exist / has no photo after submission, or credentials are invalid.',
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          responseMimeType: 'application/json',
          responseSchema: AI_DECISION_SCHEMA,
        },
      });

      const rawJson = (response.text ?? '{}').trim();
      const parsed = JSON.parse(rawJson) as AiDecision;
      if (parsed && typeof parsed.action === 'string') {
        return parsed;
      }
    } catch (err) {
      lastErr = err;
      const errStr = err instanceof Error ? err.message : String(err);
      if (/400|401|403|404|API_KEY_INVALID|PERMISSION_DENIED|NOT_FOUND/i.test(errStr)) {
        throw err;
      }
      if (attempt < maxAttempts - 1) {
        await new Promise<void>((r) => setTimeout(r, 400 * (attempt + 1)));
      }
    }
  }

  throw lastErr instanceof Error ? lastErr : new Error('AI backup navigation failed.');
}

async function fillByAiIndex(page: Page, idx: number, value: string): Promise<boolean> {
  const loc: Locator = page.locator(`[data-ai-idx="${idx}"]`).first();
  if ((await loc.count().catch(() => 0)) === 0) return false;
  await loc.scrollIntoViewIfNeeded({ timeout: 2_000 }).catch(() => {});
  await loc.click({ timeout: 2_000 }).catch(() => {});
  await loc.fill(value, { timeout: 3_000 }).catch(async () => {
    await loc.evaluate((el, v) => {
      const inp = el as HTMLInputElement;
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
      if (setter) setter.call(inp, v);
      else inp.value = v;
      inp.dispatchEvent(new Event('input', { bubbles: true }));
      inp.dispatchEvent(new Event('change', { bubbles: true }));
    }, value);
  });
  await loc.blur().catch(() => {});
  return true;
}

async function clickByAiIndex(page: Page, idx: number): Promise<boolean> {
  const loc: Locator = page.locator(`[data-ai-idx="${idx}"]`).first();
  if ((await loc.count().catch(() => 0)) === 0) return false;
  await loc.scrollIntoViewIfNeeded({ timeout: 2_000 }).catch(() => {});
  await loc.click({ timeout: 3_500 }).catch(async () => {
    await loc.evaluate((el) => (el as HTMLElement).click());
  });
  return true;
}

async function extractPhotoByAiImageIndex(
  page: Page,
  imgIdx: number,
  nidaValue: string
): Promise<ExtractedPhoto | null> {
  const loc = page.locator(`[data-ai-img-idx="${imgIdx}"]`).first();
  if ((await loc.count().catch(() => 0)) === 0) return null;

  const digits = nidaValue.replace(/\D/g, '') || 'member';
  const naturalExport = await loc
    .evaluate((el) => {
      try {
        if (el.tagName.toLowerCase() === 'canvas') {
          const c = el as HTMLCanvasElement;
          if (c.width >= 45 && c.height >= 45) {
            return { dataUrl: c.toDataURL('image/png'), width: c.width, height: c.height };
          }
        }
        if (el.tagName.toLowerCase() === 'img') {
          const img = el as HTMLImageElement;
          if (img.complete && img.naturalWidth >= 45 && img.naturalHeight >= 45) {
            const c = document.createElement('canvas');
            c.width = img.naturalWidth;
            c.height = img.naturalHeight;
            const ctx = c.getContext('2d');
            if (ctx) {
              ctx.drawImage(img, 0, 0);
              return { dataUrl: c.toDataURL('image/png'), width: c.width, height: c.height };
            }
          }
        }
      } catch {
        // cross-origin canvas tainted; fall back to Playwright element screenshot
      }
      return null;
    })
    .catch(() => null);

  if (naturalExport && naturalExport.dataUrl.startsWith('data:image/png;base64,')) {
    return {
      filename: `nida_${digits}.png`,
      base64Png: naturalExport.dataUrl,
      width: naturalExport.width,
      height: naturalExport.height,
      sourceHint: 'ai-visual-natural',
    };
  }

  const box = await loc.boundingBox().catch(() => null);
  if (!box || box.width < 45 || box.height < 45) return null;

  const shotPng = await loc.screenshot({ type: 'png', timeout: 3_000 }).catch(() => null);
  if (!shotPng || shotPng.byteLength < 1200) return null;

  return {
    filename: `nida_${digits}.png`,
    base64Png: `data:image/png;base64,${shotPng.toString('base64')}`,
    width: Math.round(box.width),
    height: Math.round(box.height),
    sourceHint: 'ai-visual-element',
  };
}

function buildCompactAndDashed(rawNida: string): { compact: string; dashed: string } {
  const digits = rawNida.replace(/\D/g, '');
  if (digits.length === 20) {
    return {
      compact: digits,
      dashed: `${digits.slice(0, 8)}-${digits.slice(8, 13)}-${digits.slice(13, 18)}-${digits.slice(18, 20)}`,
    };
  }
  return { compact: rawNida.trim(), dashed: rawNida.trim() };
}

export async function drivePageWithAiBackupRobot(params: {
  context: BrowserContext;
  page: Page;
  rootUrl: string;
  username: string;
  password: string;
  nidaNumber: string;
  maxSteps?: number;
  blockedPhotoHashes?: Set<string>;
  onStepBackReload?: () => Promise<void>;
  onWaitSettlement?: (urlBefore: string) => Promise<void>;
}): Promise<{ ok: true; photo: ExtractedPhoto } | { ok: false; error: string }> {
  const ai = getGeminiClient();
  if (!ai) {
    return { ok: false, error: 'GEMINI_API_KEY haijawekwa kwenye seva.' };
  }

  const {
    context,
    page,
    rootUrl,
    username,
    password,
    nidaNumber,
    maxSteps = 8,
    blockedPhotoHashes,
    onStepBackReload,
    onWaitSettlement,
  } = params;

  const formats = buildCompactAndDashed(nidaNumber);
  const interceptor = attachNetworkPhotoInterceptor(page);
  const history: string[] = [];
  let submittedNidaAtLeastOnce = false;

  try {
    for (let step = 0; step < maxSteps; step++) {
      if (page.isClosed()) {
        return { ok: false, error: 'Ukurasa wa bot ulifungwa.' };
      }

      if (submittedNidaAtLeastOnce) {
        const directPhotos = await extractCleanPngPhotos({
          page,
          context,
          nidaValue: nidaNumber,
          networkCandidates: interceptor.getCandidates(),
          onlyChangedMediaFirst: false,
          blockedPhotoHashes,
        });
        if (directPhotos.length > 0) {
          return { ok: true, photo: directPhotos[0] };
        }
      }

      const observation = await observeCompactPageState(page);
      const decision = await askGeminiNextStep(ai, observation, history, formats);
      history.push(`${decision.action}(${sanitizeText(decision.reason || '', 45)})`);

      if (decision.action === 'extract_photo_element' && typeof decision.photoImageIndex === 'number') {
        const directPhotos = await extractCleanPngPhotos({
          page,
          context,
          nidaValue: nidaNumber,
          networkCandidates: interceptor.getCandidates(),
          onlyChangedMediaFirst: false,
          blockedPhotoHashes,
        });
        if (directPhotos.length > 0) {
          return { ok: true, photo: directPhotos[0] };
        }
        const visualPhoto = await extractPhotoByAiImageIndex(page, decision.photoImageIndex, nidaNumber);
        if (visualPhoto) {
          return { ok: true, photo: visualPhoto };
        }
      }

      if (decision.action === 'abort') {
        const alertMsg = observation.alerts[0] || decision.reason || 'Picha haikupatikana.';
        return { ok: false, error: sanitizeText(alertMsg, 220) };
      }

      if (decision.action === 'wait_briefly') {
        await new Promise<void>((r) => setTimeout(r, 900));
        continue;
      }

      if (decision.action === 'step_back_reload') {
        if (onStepBackReload) {
          await onStepBackReload();
        } else {
          const beforeBack = page.url();
          await page.goBack({ waitUntil: 'domcontentloaded', timeout: 8_000 }).catch(() => {});
          if (page.url() === beforeBack || page.url() === 'about:blank') {
            await page.goto(rootUrl, { waitUntil: 'domcontentloaded', timeout: 25_000 }).catch(() => {});
          }
        }
        await new Promise<void>((r) => setTimeout(r, 350));
        continue;
      }

      if (decision.action === 'dismiss_overlay') {
        if (typeof decision.clickIndex === 'number') {
          await clickByAiIndex(page, decision.clickIndex);
        } else {
          await page.keyboard.press('Escape').catch(() => {});
        }
        await new Promise<void>((r) => setTimeout(r, 250));
        continue;
      }

      if (decision.action === 'fill_login') {
        if (typeof decision.usernameIndex === 'number') {
          await fillByAiIndex(page, decision.usernameIndex, username);
        }
        if (typeof decision.passwordIndex === 'number') {
          await fillByAiIndex(page, decision.passwordIndex, password);
        }
        const urlBefore = page.url();
        if (typeof decision.clickIndex === 'number') {
          await clickByAiIndex(page, decision.clickIndex);
        } else {
          await page.keyboard.press('Enter').catch(() => {});
        }
        await Promise.race([
          page.waitForURL((u) => u.toString() !== urlBefore, { timeout: 10_000 }).catch(() => {}),
          new Promise<void>((r) => setTimeout(r, 2_500)),
        ]);
        continue;
      }

      if (decision.action === 'click_element') {
        if (typeof decision.clickIndex === 'number') {
          await clickByAiIndex(page, decision.clickIndex);
        }
        await new Promise<void>((r) => setTimeout(r, 600));
        continue;
      }

      if (decision.action === 'submit_nida') {
        const chosenNida = decision.useDashedNida ? formats.dashed : formats.compact;
        await snapshotPreSubmitMedia(page);
        if (typeof decision.nidaInputIndex === 'number') {
          await fillByAiIndex(page, decision.nidaInputIndex, chosenNida);
        }
        const urlBefore = page.url();
        if (typeof decision.clickIndex === 'number') {
          await clickByAiIndex(page, decision.clickIndex);
        } else if (typeof decision.nidaInputIndex === 'number') {
          await page.locator(`[data-ai-idx="${decision.nidaInputIndex}"]`).first().press('Enter').catch(() => {});
        }
        submittedNidaAtLeastOnce = true;

        if (onWaitSettlement) {
          await onWaitSettlement(urlBefore);
        } else {
          await interceptor.waitForSubmitTraffic(15_000);
        }

        const extracted = await extractCleanPngPhotos({
          page,
          context,
          nidaValue: chosenNida,
          networkCandidates: interceptor.getCandidates(),
          onlyChangedMediaFirst: true,
          blockedPhotoHashes,
        });
        if (extracted.length > 0) {
          return { ok: true, photo: extracted[0] };
        }
        continue;
      }
    }

    if (submittedNidaAtLeastOnce) {
      const finalPhotos = await extractCleanPngPhotos({
        page,
        context,
        nidaValue: nidaNumber,
        networkCandidates: interceptor.getCandidates(),
        onlyChangedMediaFirst: false,
        blockedPhotoHashes,
      });
      if (finalPhotos.length > 0) {
        return { ok: true, photo: finalPhotos[0] };
      }
    }

    return {
      ok: false,
      error: 'Roboti ya ziada ya AI imemaliza hatua bila kupata picha ya NIDA.',
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Hitilafu kwenye roboti ya ziada ya AI.';
    return { ok: false, error: sanitizeText(msg, 220) };
  } finally {
    interceptor.detach();
  }
}
