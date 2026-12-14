import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  ClipboardPaste,
  Download,
  Eye,
  EyeOff,
  Image as ImageIcon,
  Loader2,
  Lock,
  RotateCcw,
  Send,
} from 'lucide-react';
import { TARGET_PORTAL_URL } from './config/portalLink';
import { copy, type Language } from './i18n/translations';
import ApiHub from './components/ApiHub';
import type {
  ExtractedPhoto,
  FetchPhotoResponse,
  PhotoLookupStage,
  StreamProgressEvent,
} from './types/bot';

type AuthMode = 'env' | 'claimed' | 'needs_setup';

const AUTH_STORAGE_KEY = 'nida_app_session_token';

function readStoredAuthToken(): string | null {
  try {
    const val = window.localStorage.getItem(AUTH_STORAGE_KEY);
    return val && val.trim() ? val.trim() : null;
  } catch {
    return null;
  }
}

function writeStoredAuthToken(token: string): void {
  try {
    window.localStorage.setItem(AUTH_STORAGE_KEY, token);
  } catch {
    // ignore storage quota/private mode errors
  }
}

function clearStoredAuthToken(): void {
  try {
    window.localStorage.removeItem(AUTH_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

const STAGE_NEXT_CEILING: Record<PhotoLookupStage, number> = {
  idle: 0,
  queued: 4,
  awaiting_payment: 4,
  starting: 13,
  opening: 27,
  login: 38,
  verifying_login: 57,
  update_profile: 72,
  submitting_nida: 87,
  extracting_photo: 97,
  completed: 100,
};

interface PaymentOutcome {
  paymentId?: string;
  unauthorized?: boolean;
  error?: string;
}

// Anzisha ombi la malipo (USSD push) kisha subiri mpaka Dalipay ithibitishe.
async function requestPaymentAndWait(
  nidaNumber: string,
  phone: string,
  authToken: string,
  timeoutMessage: string,
): Promise<PaymentOutcome> {
  const startRes = await fetch('/api/pay/start', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${authToken}`,
    },
    body: JSON.stringify({ nidaNumber, phone }),
  });
  if (startRes.status === 401) {
    return { unauthorized: true, error: 'Tafadhali ingia tena.' };
  }
  const startData = (await startRes.json().catch(() => ({}))) as { paymentId?: string; error?: string };
  if (!startRes.ok || !startData.paymentId) {
    return { error: startData.error || 'Malipo yameshindwa kuanzishwa. Jaribu tena.' };
  }

  const paymentId = startData.paymentId;
  const startedAt = Date.now();
  const deadline = startedAt + 5 * 60 * 1000;
  while (Date.now() < deadline) {
    const intervalMs = Date.now() - startedAt < 30_000 ? 1_500 : 2_500;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
    try {
      const res = await fetch(`/api/pay/status/${paymentId}`, {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.status === 401) {
        return { unauthorized: true, error: 'Tafadhali ingia tena.' };
      }
      const data = (await res.json()) as { status?: string; error?: string };
      if (data.status === 'paid') return { paymentId };
      if (data.status === 'failed' || data.status === 'unknown' || data.status === 'used') {
        return { error: data.error || 'Malipo hayakukamilika. Jaribu tena.' };
      }
    } catch {
      // Tatizo la mtandao la muda mfupi — endelea kuuliza.
    }
  }
  return { error: timeoutMessage };
}

function triggerPngDownload(dataUrl: string, filename: string): void {
  if (!dataUrl.startsWith('data:image/png;base64,')) return;
  const base64Part = dataUrl.slice('data:image/png;base64,'.length);
  const binary = atob(base64Part);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const blob = new Blob([bytes], { type: 'image/png' });
  const blobUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = blobUrl;
  link.download = filename.endsWith('.png') ? filename : `${filename}.png`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(blobUrl), 5_000);
}

export default function App() {
  const [lang, setLang] = useState<Language>('sw');
  const t = copy[lang];
  const [activeView, setActiveView] = useState<'lookup' | 'api'>('lookup');

  // Token inahifadhiwa kwenye state + localStorage na kuthibitishwa na seva ili isijitoe nje ukirudi au ukirefresh.
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [authMode, setAuthMode] = useState<AuthMode>('env');
  const [authChecking, setAuthChecking] = useState<boolean>(true);
  const [passwordInput, setPasswordInput] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [authLoading, setAuthLoading] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string>('');

  const [nidaNumber, setNidaNumber] = useState<string>('');
  const [phone, setPhone] = useState<string>('');
  const [paymentsRequired, setPaymentsRequired] = useState<boolean>(false);
  const [price, setPrice] = useState<number | null>(null);
  // Malipo yaliyokamilika lakini picha haijatoka (mteja asilipe mara mbili akijaribu tena)
  const [paidPayment, setPaidPayment] = useState<{ id: string; nida: string } | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [progressStage, setProgressStage] = useState<PhotoLookupStage>('idle');
  const [progressPercent, setProgressPercent] = useState<number>(0);
  const [errorMessage, setErrorMessage] = useState<string>('');
  const [photo, setPhoto] = useState<ExtractedPhoto | null>(null);
  const [recentPhotos, setRecentPhotos] = useState<Array<{ nida: string; photo: ExtractedPhoto }>>([]);

  function applyAuthToken(token: string | null): void {
    if (token) {
      writeStoredAuthToken(token);
      setAuthToken(token);
    } else {
      clearStoredAuthToken();
      setAuthToken(null);
    }
  }

  useEffect(() => {
    const savedToken = readStoredAuthToken();
    fetch('/api/auth/status', {
      headers: savedToken ? { Authorization: `Bearer ${savedToken}` } : {},
    })
      .then((r) => r.json())
      .then((d: { authenticated?: boolean; mode?: AuthMode }) => {
        if (d.mode === 'env' || d.mode === 'claimed' || d.mode === 'needs_setup') {
          setAuthMode(d.mode);
        }
        if (d.authenticated && savedToken) {
          setAuthToken(savedToken);
        } else if (savedToken) {
          clearStoredAuthToken();
        }
      })
      .catch(() => undefined)
      .finally(() => setAuthChecking(false));

    fetch('/api/pay/config')
      .then((r) => r.json())
      .then((d: { enabled?: boolean; price?: number }) => {
        setPaymentsRequired(Boolean(d.enabled));
        if (typeof d.price === 'number') setPrice(d.price);
      })
      .catch(() => undefined);
  }, []);

  // Keep the operator session sliding & alive 24/7 without interrupting work
  useEffect(() => {
    if (!authToken) return;
    const pingSession = () => {
      void fetch('/api/auth/status', {
        headers: { Authorization: `Bearer ${authToken}` },
      })
        .then((r) => (r.ok ? r.json() : null))
        .then((d: { authenticated?: boolean } | null) => {
          if (d && d.authenticated === false) {
            clearStoredAuthToken();
            setAuthToken(null);
          }
        })
        .catch(() => undefined);
    };
    const timer = window.setInterval(pingSession, 4 * 60 * 1000);
    const onVisibility = () => {
      if (document.visibilityState === 'visible') {
        pingSession();
      }
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [authToken]);

  // Smooth incremental tick between real backend milestones without exceeding the next milestone cap
  useEffect(() => {
    if (!isLoading) return;
    const ceiling = STAGE_NEXT_CEILING[progressStage];
    const timer = window.setInterval(() => {
      setProgressPercent((prev) => (prev < ceiling ? prev + 1 : prev));
    }, 650);
    return () => window.clearInterval(timer);
  }, [isLoading, progressStage]);

  async function handleLoginSubmit(e: FormEvent) {
    e.preventDefault();
    if (authLoading) return;

    const trimmed = passwordInput;
    if (!trimmed.trim()) {
      setAuthError(t.emptyPasswordError);
      return;
    }

    setAuthError('');
    setAuthLoading(true);
    try {
      const endpoint = authMode === 'needs_setup' ? '/api/auth/setup' : '/api/auth/login';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: trimmed }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        token?: string;
        mode?: AuthMode;
        error?: string;
      };
      if (!res.ok || !data.token) {
        if (data.mode) setAuthMode(data.mode);
        setAuthError(data.error || 'Nenosiri si sahihi.');
        return;
      }
      if (data.mode) setAuthMode(data.mode);
      applyAuthToken(data.token);
      setPasswordInput('');
      setAuthError('');
    } catch {
      setAuthError(
        lang === 'sw'
          ? 'Hitilafu ya mtandao wakati wa kuthibitisha nenosiri.'
          : 'Network error while verifying password.'
      );
    } finally {
      setAuthLoading(false);
    }
  }

  function handleLockSession() {
    if (isLoading) return;
    const token = authToken;
    applyAuthToken(null);
    setPasswordInput('');
    setAuthError('');
    setPhoto(null);
    setRecentPhotos([]);
    if (token) {
      void fetch('/api/auth/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      }).catch(() => undefined);
    }
  }

  function handleReset() {
    if (isLoading) return;
    setNidaNumber('');
    setErrorMessage('');
    setPhoto(null);
    setProgressStage('idle');
    setProgressPercent(0);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (isLoading || !authToken) return;

    const trimmed = nidaNumber.trim();
    if (!trimmed) {
      setErrorMessage(t.emptyNidaError);
      return;
    }

    const trimmedPhone = phone.trim();
    const alreadyPaid = !paymentsRequired || (paidPayment !== null && paidPayment.nida === trimmed);
    if (paymentsRequired && !alreadyPaid && !trimmedPhone) {
      setErrorMessage(t.emptyPhoneError);
      return;
    }

    setErrorMessage('');
    setPhoto(null);
    setProgressStage(alreadyPaid ? 'starting' : 'awaiting_payment');
    setProgressPercent(alreadyPaid ? 5 : 2);
    setIsLoading(true);

    try {
      // Hatua ya 1: LIPA KWANZA iwapo malipo yamewashwa; vinginevyo endelea moja kwa moja.
      let paymentId = paymentsRequired && paidPayment?.nida === trimmed ? paidPayment.id : '';
      if (paymentsRequired && !paymentId) {
        const paid = await requestPaymentAndWait(trimmed, trimmedPhone, authToken, t.paymentTimeoutError);
        if (paid.unauthorized) {
          applyAuthToken(null);
          setAuthError(paid.error || t.emptyPasswordError);
          setProgressStage('idle');
          setProgressPercent(0);
          return;
        }
        if (!paid.paymentId) {
          setProgressStage('idle');
          setProgressPercent(0);
          setErrorMessage(paid.error || t.paymentTimeoutError);
          return;
        }
        paymentId = paid.paymentId;
        setPaidPayment({ id: paymentId, nida: trimmed });
        setProgressStage('starting');
        setProgressPercent(5);
      }

      const fetchAbort = new AbortController();
      const fetchTimer = window.setTimeout(() => fetchAbort.abort(), 155_000);
      let response: Response;
      try {
        response = await fetch('/api/bot/fetch-photo?stream=1', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/x-ndjson',
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify({
            nidaNumber: trimmed,
            ...(paymentId ? { paymentId } : {}),
            targetUrl: TARGET_PORTAL_URL || undefined,
          }),
          signal: fetchAbort.signal,
        });
      } finally {
        window.clearTimeout(fetchTimer);
      }

      if (response.status === 401) {
        applyAuthToken(null);
        setProgressStage('idle');
        setProgressPercent(0);
        return;
      }

      const contentType = response.headers.get('content-type') || '';

      // Handle non-streaming validation error JSON responses
      if (!response.ok || !contentType.includes('application/x-ndjson') || !response.body) {
        const data = (await response.json().catch(() => ({}))) as FetchPhotoResponse;
        if (response.status === 402) setPaidPayment(null);
        setProgressStage('idle');
        setProgressPercent(0);
        setErrorMessage(
          data.error ||
            (lang === 'sw'
              ? 'Picha haikupatikana. Hakikisha namba ya NIDA ni sahihi.'
              : 'Photo could not be retrieved. Verify the NIDA number.')
        );
        return;
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let receivedPhoto: ExtractedPhoto | null = null;
      let streamError = '';

      const processLine = (line: string) => {
        const clean = line.trim();
        if (!clean) return;
        const event = JSON.parse(clean) as StreamProgressEvent;
        if (event.type === 'progress') {
          setProgressStage(event.stage);
          setProgressPercent((prev) => Math.max(prev, event.percent));
        } else if (event.type === 'result') {
          receivedPhoto = event.photo;
          setProgressStage('completed');
          setProgressPercent(100);
        } else if (event.type === 'error') {
          streamError = event.error;
        }
      };

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';
        for (const line of lines) {
          processLine(line);
        }
      }
      if (buffer.trim()) {
        processLine(buffer);
      }

      const finalPhoto = receivedPhoto as ExtractedPhoto | null;
      if (streamError || !finalPhoto) {
        setProgressStage('idle');
        setProgressPercent(0);
        setErrorMessage(
          streamError ||
            (lang === 'sw'
              ? 'Picha haikupatikana. Hakikisha namba ya NIDA ni sahihi.'
              : 'Photo could not be retrieved. Verify the NIDA number.')
        );
        return;
      }

      setPaidPayment(null);
      setPhoto(finalPhoto);
      setRecentPhotos((prev) => {
        const cleanDigits = trimmed.replace(/\D/g, '') || trimmed;
        const next = [
          { nida: trimmed, photo: finalPhoto },
          ...prev.filter((item) => (item.nida.replace(/\D/g, '') || item.nida) !== cleanDigits),
        ];
        return next.slice(0, 6);
      });
      setProgressStage('completed');
      setProgressPercent(100);
      triggerPngDownload(finalPhoto.base64Png, finalPhoto.filename);
    } catch (err) {
      setProgressStage('idle');
      setProgressPercent(0);
      const isTimeoutAbort = err instanceof DOMException && err.name === 'AbortError';
      setErrorMessage(
        isTimeoutAbort
          ? lang === 'sw'
            ? 'Muda wa kusubiri jibu umeisha. Tafadhali jaribu tena.'
            : 'Request timed out. Please try again.'
          : err instanceof Error
            ? err.message
            : lang === 'sw'
              ? 'Hitilafu ya mtandao wakati wa kuwasiliana na seva.'
              : 'Network error connecting to server.'
      );
    } finally {
      setIsLoading(false);
    }
  }

  if (authChecking) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 text-slate-700">
        <Loader2 className="h-7 w-7 animate-spin text-teal-700" aria-hidden="true" />
      </div>
    );
  }

  if (!authToken) {
    const isSetup = authMode === 'needs_setup';
    return (
      <div className="flex min-h-screen flex-col bg-slate-50 text-slate-900">
        <header className="border-b border-slate-200 bg-white">
          <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-8 px-6">
            <span className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
              {t.brand}
            </span>
            <div
              role="group"
              aria-label="Language"
              className="inline-flex items-center rounded-lg bg-slate-200/70 p-1"
            >
              <button
                type="button"
                onClick={() => setLang('sw')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  lang === 'sw' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Kiswahili
              </button>
              <button
                type="button"
                onClick={() => setLang('en')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  lang === 'en' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                English
              </button>
            </div>
          </div>
        </header>

        <main className="flex flex-1 items-center justify-center px-6 py-12">
          <section className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-7 shadow-xs">
            <div className="flex items-center gap-3 border-b border-slate-100 pb-4">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-teal-50 text-teal-700">
                <Lock className="h-5 w-5" aria-hidden="true" />
              </div>
              <div>
                <h1 className="text-lg font-bold tracking-tight text-slate-900">
                  {isSetup ? t.setupTitle : t.loginTitle}
                </h1>
                <p className="mt-0.5 text-xs leading-relaxed text-slate-500">
                  {isSetup ? t.setupSubtitle : t.loginSubtitle}
                </p>
              </div>
            </div>

            <form onSubmit={(e) => void handleLoginSubmit(e)} className="mt-6 space-y-5">
              <div>
                <label htmlFor="app-password" className="block text-xs font-medium text-slate-700">
                  {t.passwordLabel}
                </label>
                <div className="relative mt-2">
                  <input
                    id="app-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete={isSetup ? 'new-password' : 'current-password'}
                    autoFocus
                    disabled={authLoading}
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder={t.passwordPlaceholder}
                    className="w-full rounded-lg border border-slate-300 bg-white py-3 pl-4 pr-11 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/20 disabled:cursor-not-allowed disabled:bg-slate-100"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? t.hidePassword : t.showPassword}
                    className="absolute inset-y-0 right-0 flex items-center px-3.5 text-slate-400 hover:text-slate-700"
                  >
                    {showPassword ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </div>
              </div>

              {authError && (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs leading-relaxed text-red-900"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
                  <span>{authError}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={authLoading}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-teal-700 px-5 py-3 text-sm font-medium text-white hover:bg-teal-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-700 disabled:cursor-not-allowed disabled:opacity-60 transition-colors whitespace-nowrap"
              >
                {authLoading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    <span>{t.loggingInBtn}</span>
                  </>
                ) : (
                  <>
                    <Lock className="h-4 w-4" aria-hidden="true" />
                    <span>{isSetup ? t.setupBtn : t.loginBtn}</span>
                  </>
                )}
              </button>
            </form>
          </section>
        </main>
      </div>
    );
  }

  return (
    <div id="top" className="min-h-screen bg-slate-50 text-slate-900">
      {/* Top Bar Contract: 3 zones separated by gap-8 */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-8 px-6">
          <a
            href="#top"
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            {t.brand}
          </a>

          <nav className="flex items-center gap-5 text-sm font-medium text-slate-600">
            <button
              type="button"
              onClick={() => setActiveView('lookup')}
              className={`hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 ${
                activeView === 'lookup'
                  ? 'text-slate-900 underline decoration-teal-700 decoration-2 underline-offset-8'
                  : ''
              }`}
            >
              {t.navNida}
            </button>
            <button
              type="button"
              onClick={() => setActiveView('api')}
              className={`hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 ${
                activeView === 'api'
                  ? 'text-slate-900 underline decoration-teal-700 decoration-2 underline-offset-8'
                  : ''
              }`}
            >
              {t.navApi}
            </button>
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            {activeView === 'lookup' && (
              <button
                type="button"
                onClick={handleReset}
                disabled={isLoading}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t.resetBtn}</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleLockSession}
              disabled={isLoading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t.lockBtn}</span>
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-6 py-10">
        {/* Workspace Header & Language Switch */}
        <div className="flex flex-col gap-4 pb-8 md:flex-row md:items-end md:justify-between">
          <div className="max-w-2xl">
            <h1 className="text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl text-balance">
              {activeView === 'api' ? t.apiPageTitle : t.pageTitle}
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-600">
              {activeView === 'api' ? t.apiPageSubtitle : t.pageSubtitle}
            </p>
          </div>

          <div
            role="group"
            aria-label="Language"
            className="inline-flex items-center self-start rounded-lg bg-slate-200/70 p-1 md:self-auto"
          >
            <button
              type="button"
              onClick={() => setLang('sw')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                lang === 'sw' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Kiswahili
            </button>
            <button
              type="button"
              onClick={() => setLang('en')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                lang === 'en' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              English
            </button>
          </div>
        </div>

        {activeView === 'api' ? (
          <ApiHub
            authToken={authToken}
            lang={lang}
            onUnauthorized={() => {
              applyAuthToken(null);
              setActiveView('lookup');
            }}
          />
        ) : (
        <div className="grid grid-cols-1 items-stretch gap-8 lg:grid-cols-12">
          {/* SEHEMU YA 1: Kuweka NIDA */}
          <section
            id="weka-nida"
            className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-6 lg:col-span-5"
          >
            <div>
              <h2 className="border-b border-slate-100 pb-4 text-base font-semibold text-slate-900">
                {t.nidaSectionTitle}
              </h2>

              <form onSubmit={(e) => void handleSubmit(e)} className="mt-6 space-y-5">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor="nida-number" className="block text-xs font-medium text-slate-700">
                      {t.nidaLabel}
                    </label>
                    <button
                      type="button"
                      disabled={isLoading}
                      onClick={() => {
                        void navigator.clipboard
                          ?.readText()
                          .then((text) => {
                            if (text && text.trim()) {
                              setNidaNumber(text.trim());
                              setErrorMessage('');
                            }
                          })
                          .catch(() => undefined);
                      }}
                      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-teal-700 hover:bg-teal-50 disabled:opacity-50"
                    >
                      <ClipboardPaste className="h-3 w-3" aria-hidden="true" />
                      <span>{lang === 'sw' ? 'Bandika' : 'Paste'}</span>
                    </button>
                  </div>
                  <input
                    id="nida-number"
                    type="text"
                    inputMode="numeric"
                    disabled={isLoading}
                    value={nidaNumber}
                    onChange={(e) => {
                      setNidaNumber(e.target.value);
                      if (errorMessage) setErrorMessage('');
                    }}
                    placeholder={t.nidaPlaceholder}
                    className="mt-2 w-full rounded-lg border border-slate-300 bg-white px-4 py-3 font-mono text-sm tabular-nums text-slate-900 placeholder:text-slate-400 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/20 disabled:cursor-not-allowed disabled:bg-slate-100"
                  />
                  {(() => {
                    const digits = nidaNumber.replace(/\D/g, '').length;
                    return (
                      <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-500">
                        <span>
                          {lang === 'sw'
                            ? 'Unaweza kuandika na mistari au bila mistari.'
                            : 'Accepts digits with or without dashes.'}
                        </span>
                        <span
                          className={`font-mono tabular-nums font-medium ${
                            digits === 20
                              ? 'text-emerald-700'
                              : digits > 20
                                ? 'text-amber-700'
                                : 'text-slate-500'
                          }`}
                        >
                          {digits}/20
                        </span>
                      </div>
                    );
                  })()}
                </div>

                {paymentsRequired && (
                  <div>
                    <label htmlFor="payment-phone" className="block text-xs font-medium text-slate-700">
                      {t.phoneLabel}
                    </label>
                    <input
                      id="payment-phone"
                      type="tel"
                      inputMode="tel"
                      autoComplete="tel"
                      disabled={isLoading}
                      value={phone}
                      onChange={(e) => setPhone(e.target.value)}
                      placeholder={t.phonePlaceholder}
                      className="mt-2 w-full rounded-lg border border-slate-300 bg-white px-4 py-3 font-mono text-sm tabular-nums text-slate-900 placeholder:text-slate-400 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/20 disabled:cursor-not-allowed disabled:bg-slate-100"
                    />
                    <p className="mt-2 text-xs leading-relaxed text-slate-500">
                      {price !== null && (
                        <span className="font-medium text-slate-700">
                          {t.priceLabel}: TSh {price.toLocaleString('en-US')}.{' '}
                        </span>
                      )}
                      {t.payHint}
                    </p>
                  </div>
                )}

                {errorMessage && (
                  <div
                    role="alert"
                    className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs leading-relaxed text-red-900"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
                    <span>{errorMessage}</span>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={isLoading}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-teal-700 px-5 py-3 text-sm font-medium text-white hover:bg-teal-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-700 disabled:cursor-not-allowed disabled:opacity-60 transition-colors whitespace-nowrap"
                >
                  {isLoading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      <span>{t.submittingBtn}</span>
                    </>
                  ) : (
                    <>
                      <Send className="h-4 w-4" aria-hidden="true" />
                      <span>{t.submitBtn}</span>
                    </>
                  )}
                </button>
              </form>
            </div>
          </section>

          {/* SEHEMU YA 2: Kudownload Picha */}
          <section
            id="pakua-picha"
            className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-6 lg:col-span-7"
          >
            <div>
              <h2 className="border-b border-slate-100 pb-4 text-base font-semibold text-slate-900">
                {t.downloadSectionTitle}
              </h2>

              <div className="mt-6 flex h-72 w-full items-center justify-center overflow-hidden rounded-lg border border-slate-200 bg-slate-50 p-4">
                {isLoading ? (
                  <div className="flex flex-col items-center text-center text-slate-600">
                    <Loader2 className="h-8 w-8 animate-spin text-teal-700" aria-hidden="true" />
                    <p className="mt-3 text-sm font-medium text-slate-700">
                      {t.progressStages[progressStage]}
                    </p>
                  </div>
                ) : photo ? (
                  <img
                    src={photo.base64Png}
                    alt={photo.filename}
                    referrerPolicy="no-referrer"
                    className="max-h-full max-w-full object-contain"
                  />
                ) : (
                  <div className="flex flex-col items-center text-center text-slate-500">
                    <ImageIcon className="h-9 w-9 text-slate-300" aria-hidden="true" />
                    <p className="mt-3 max-w-xs text-xs leading-relaxed text-slate-500">
                      {t.photoEmptyHint}
                    </p>
                  </div>
                )}
              </div>

              {/* Percentage Progress Bar */}
              <div className="mt-5 space-y-2">
                <div className="flex items-center justify-between gap-4 text-xs">
                  <span className="font-medium text-slate-700 truncate">
                    {t.progressStages[progressStage]}
                  </span>
                  <span className="font-mono font-semibold tabular-nums text-slate-900 shrink-0">
                    {progressPercent}%
                  </span>
                </div>
                <progress
                  value={progressPercent}
                  max={100}
                  aria-label={t.progressStages[progressStage]}
                  className={`block h-2.5 w-full appearance-none overflow-hidden rounded-full bg-slate-200 [&::-webkit-progress-bar]:rounded-full [&::-webkit-progress-bar]:bg-slate-200 [&::-webkit-progress-value]:rounded-full [&::-webkit-progress-value]:transition-all [&::-webkit-progress-value]:duration-300 ${
                    progressPercent === 100
                      ? '[&::-webkit-progress-value]:bg-emerald-600 [&::-moz-progress-bar]:bg-emerald-600'
                      : '[&::-webkit-progress-value]:bg-teal-700 [&::-moz-progress-bar]:bg-teal-700'
                  }`}
                />
              </div>

              {photo && !isLoading && (
                <div className="mt-3 flex flex-wrap items-center justify-center gap-2 font-mono text-xs tabular-nums text-slate-600">
                  <span>{photo.filename}</span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {photo.width} × {photo.height} px
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>PNG</span>
                </div>
              )}
            </div>

            <button
              type="button"
              disabled={!photo || isLoading}
              onClick={() => photo && triggerPngDownload(photo.base64Png, photo.filename)}
              className="mt-5 inline-flex w-full items-center justify-center gap-2 rounded-lg bg-slate-900 px-5 py-3 text-sm font-medium text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:cursor-not-allowed disabled:bg-slate-200 disabled:text-slate-500 transition-colors whitespace-nowrap"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>{t.downloadPngBtn}</span>
            </button>
          </section>
        </div>
        )}

        {activeView === 'lookup' && recentPhotos.length > 0 && (
          <section className="mt-8 rounded-xl border border-slate-200 bg-white p-5">
            <div className="flex items-center justify-between gap-4 border-b border-slate-100 pb-3">
              <h3 className="text-sm font-semibold text-slate-900">
                {lang === 'sw' ? 'Picha Zilizovutwa Hivi Karibuni' : 'Recent Session Photos'}
              </h3>
              <span className="text-xs text-slate-500">
                {lang === 'sw'
                  ? 'Bonyeza kuona au kupakua tena papo hapo'
                  : 'Click to preview or re-download'}
              </span>
            </div>
            <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-6">
              {recentPhotos.map((entry) => (
                <button
                  key={entry.nida}
                  type="button"
                  onClick={() => {
                    setNidaNumber(entry.nida);
                    setPhoto(entry.photo);
                    setErrorMessage('');
                    setProgressStage('completed');
                    setProgressPercent(100);
                  }}
                  className="group flex flex-col items-center rounded-lg border border-slate-200 bg-slate-50 p-2 text-left hover:border-teal-600 hover:bg-white transition-colors"
                >
                  <img
                    src={entry.photo.base64Png}
                    alt={entry.nida}
                    className="h-16 w-16 rounded object-contain"
                  />
                  <span className="mt-1.5 w-full truncate text-center font-mono text-[10px] text-slate-600 group-hover:text-teal-800">
                    {entry.nida}
                  </span>
                </button>
              ))}
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
