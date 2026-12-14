import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  KeyRound,
  Loader2,
  PauseCircle,
  Pencil,
  PlayCircle,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type { Language } from '../i18n/translations';
import type { ApiAuditItem, ApiKeyItem, StorageStatus } from '../types/bot';

interface ApiHubProps {
  authToken: string;
  lang: Language;
  onUnauthorized: () => void;
}

type CodeLang = 'js' | 'php' | 'python' | 'curl';
type OutputFormat = 'json' | 'png';

const DAILY_PRESETS = [50, 100, 500, 1000, 0] as const;

function formatDateTime(ts: number | string | null | undefined, lang: Language): string {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleString(lang === 'sw' ? 'sw-TZ' : 'en-GB', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '—';
  }
}

function formatLimitText(limit: number, lang: Language): string {
  if (limit === 0) return lang === 'sw' ? 'Bila kikomo' : 'Unlimited';
  return limit.toLocaleString('en-US');
}

export default function ApiHub({ authToken, lang, onUnauthorized }: ApiHubProps) {
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [auditEvents, setAuditEvents] = useState<ApiAuditItem[]>([]);
  const [storageStatus, setStorageStatus] = useState<StorageStatus | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMsg, setErrorMsg] = useState<string>('');

  const [clientName, setClientName] = useState<string>('');
  const [dailyLimitInput, setDailyLimitInput] = useState<string>('100');
  const [creating, setCreating] = useState<boolean>(false);

  const [searchQuery, setSearchQuery] = useState<string>('');
  const [editingLimitId, setEditingLimitId] = useState<string | null>(null);
  const [editingLimitVal, setEditingLimitVal] = useState<string>('');

  const [newlyIssued, setNewlyIssued] = useState<{
    rawKey: string;
    clientName: string;
    dailyLimit: number;
    rotated?: boolean;
  } | null>(null);

  const [codeLang, setCodeLang] = useState<CodeLang>('js');
  const [outputFormat, setOutputFormat] = useState<OutputFormat>('json');
  const [copiedId, setCopiedId] = useState<string>('');
  const [busyKeyId, setBusyKeyId] = useState<string>('');

  const [pingTestKey, setPingTestKey] = useState<string>('');
  const [pingLoading, setPingLoading] = useState<boolean>(false);
  const [pingResult, setPingResult] = useState<{ ok: boolean; text: string } | null>(null);

  const baseUrl =
    typeof window !== 'undefined' ? window.location.origin : 'https://YOUR-DOMAIN';

  async function loadKeysAndAudit() {
    setLoading(true);
    setErrorMsg('');
    try {
      const res = await fetch('/api/admin/keys', {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.status === 401) {
        onUnauthorized();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        keys?: ApiKeyItem[];
        auditEvents?: ApiAuditItem[];
        storageStatus?: StorageStatus;
        error?: string;
      };
      if (!res.ok) {
        setErrorMsg(data.error || 'Imeshindikana kupakia orodha ya funguo.');
        return;
      }
      setKeys(Array.isArray(data.keys) ? data.keys : []);
      setAuditEvents(Array.isArray(data.auditEvents) ? data.auditEvents : []);
      if (data.storageStatus) {
        setStorageStatus(data.storageStatus);
      }
    } catch {
      setErrorMsg(
        lang === 'sw'
          ? 'Hitilafu ya mtandao wakati wa kupakia mipangilio ya API.'
          : 'Network error loading API settings.'
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadKeysAndAudit();
  }, [authToken]);

  async function copyText(id: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? '' : prev)), 2200);
    } catch {
      // ignore clipboard errors
    }
  }

  async function handleCreateKey(e: FormEvent) {
    e.preventDefault();
    if (creating) return;
    const trimmedName = clientName.trim();
    if (!trimmedName) {
      setErrorMsg(lang === 'sw' ? 'Weka jina la mteja au mfumo.' : 'Enter a client or system name.');
      return;
    }

    const parsedLimit = Number(dailyLimitInput);
    if (!Number.isFinite(parsedLimit) || parsedLimit < 0) {
      setErrorMsg(
        lang === 'sw'
          ? 'Weka namba sahihi ya kikomo cha siku (au 0 kwa bila kikomo).'
          : 'Enter a valid daily request limit (or 0 for unlimited).'
      );
      return;
    }

    setErrorMsg('');
    setCreating(true);
    try {
      const res = await fetch('/api/admin/keys', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          clientName: trimmedName,
          dailyLimit: Math.floor(parsedLimit),
        }),
      });
      if (res.status === 401) {
        onUnauthorized();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        rawKey?: string;
        item?: ApiKeyItem;
        error?: string;
      };
      if (!res.ok || !data.rawKey || !data.item) {
        setErrorMsg(data.error || 'Imeshindikana kutengeneza funguo.');
        return;
      }

      setNewlyIssued({
        rawKey: data.rawKey,
        clientName: data.item.clientName,
        dailyLimit: data.item.dailyLimit,
      });
      setPingTestKey(data.rawKey);
      setClientName('');
      await loadKeysAndAudit();
    } catch {
      setErrorMsg(lang === 'sw' ? 'Hitilafu ya mtandao.' : 'Network error.');
    } finally {
      setCreating(false);
    }
  }

  async function handleSaveDailyLimit(id: string) {
    if (busyKeyId) return;
    const parsed = Number(editingLimitVal);
    if (!Number.isFinite(parsed) || parsed < 0) {
      setErrorMsg(
        lang === 'sw'
          ? 'Kikomo lazima kiwe 0 (bila kikomo) au namba kubwa kuliko 0.'
          : 'Daily limit must be 0 (unlimited) or a positive number.'
      );
      return;
    }
    setBusyKeyId(id);
    setErrorMsg('');
    try {
      const res = await fetch(`/api/admin/keys/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ dailyLimit: Math.floor(parsed) }),
      });
      if (res.status === 401) {
        onUnauthorized();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setErrorMsg(data.error || 'Imeshindikana kubadilisha kikomo.');
        return;
      }
      setEditingLimitId(null);
      await loadKeysAndAudit();
    } finally {
      setBusyKeyId('');
    }
  }

  async function handleKeyAction(
    id: string,
    action: 'reset-usage' | 'rotate' | 'toggle' | 'delete'
  ) {
    if (busyKeyId) return;
    setBusyKeyId(id);
    setErrorMsg('');
    try {
      let res: Response;
      if (action === 'delete') {
        res = await fetch(`/api/admin/keys/${encodeURIComponent(id)}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${authToken}` },
        });
      } else {
        res = await fetch(`/api/admin/keys/${encodeURIComponent(id)}/${action}`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${authToken}` },
        });
      }
      if (res.status === 401) {
        onUnauthorized();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as {
        rawKey?: string;
        item?: ApiKeyItem;
        error?: string;
      };
      if (!res.ok) {
        setErrorMsg(data.error || 'Imeshindikana kutekeleza kitendo.');
        return;
      }
      if (action === 'rotate' && data.rawKey && data.item) {
        setNewlyIssued({
          rawKey: data.rawKey,
          clientName: data.item.clientName,
          dailyLimit: data.item.dailyLimit,
          rotated: true,
        });
        setPingTestKey(data.rawKey);
      }
      await loadKeysAndAudit();
    } finally {
      setBusyKeyId('');
    }
  }

  async function handleQuickPing(e: FormEvent) {
    e.preventDefault();
    if (pingLoading || !pingTestKey.trim()) return;
    setPingLoading(true);
    setPingResult(null);
    try {
      const res = await fetch('/api/v1/ping', {
        headers: { 'X-API-Key': pingTestKey.trim() },
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        clientName?: string;
        quota?: { dailyLimit: number; dailyUsed: number; dailyRemaining: number | null };
        error?: string;
      };
      if (res.ok && data.ok) {
        const q = data.quota;
        const quotaText = q
          ? q.dailyLimit === 0
            ? lang === 'sw'
              ? `Imetumika ${q.dailyUsed} leo (Bila kikomo)`
              : `Used ${q.dailyUsed} today (Unlimited)`
            : lang === 'sw'
              ? `Imetumika ${q.dailyUsed} / ${q.dailyLimit} leo (Imebaki ${q.dailyRemaining ?? 0})`
              : `Used ${q.dailyUsed} / ${q.dailyLimit} today (${q.dailyRemaining ?? 0} remaining)`
          : '';
        setPingResult({
          ok: true,
          text: `${data.clientName || 'Sawa'} — ${quotaText}`,
        });
      } else {
        setPingResult({
          ok: false,
          text: data.error || `HTTP ${res.status}`,
        });
      }
    } catch {
      setPingResult({
        ok: false,
        text: lang === 'sw' ? 'Hitilafu ya mtandao.' : 'Network error.',
      });
    } finally {
      setPingLoading(false);
    }
  }

  const snippetKey = newlyIssued?.rawKey || 'WEKA_FUNGUO_YAKO_HAPA';

  const codeSnippet = useMemo(() => {
    const endpoint =
      outputFormat === 'png'
        ? `${baseUrl}/api/v1/nida-photo/19900101123450000112?format=png`
        : `${baseUrl}/api/v1/nida-photo`;

    if (codeLang === 'js') {
      if (outputFormat === 'png') {
        return `// Pata picha halisi ya PNG moja kwa moja
const res = await fetch("${endpoint}", {
  headers: { "X-API-Key": "${snippetKey}" },
});

if (!res.ok) throw new Error(await res.text());
const pngBuffer = Buffer.from(await res.arrayBuffer());`;
      }
      return `const res = await fetch("${endpoint}", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-API-Key": "${snippetKey}",
  },
  body: JSON.stringify({ nida: "19900101123450000112" }),
});

const data = await res.json();
if (data.ok) {
  // base64Png -> weka moja kwa moja kwenye <img src={data.photo.base64Png} />
  // rawBase64 -> hifadhi kama faili la .png: Buffer.from(data.photo.rawBase64, "base64")
  console.log(data.photo.filename, "Imebaki leo:", data.quota.dailyRemaining);
} else {
  console.error(data.error);
}`;
    }

    if (codeLang === 'php') {
      if (outputFormat === 'png') {
        return `<?php
$ch = curl_init("${endpoint}");
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT => 180,
    CURLOPT_HTTPHEADER => ["X-API-Key: ${snippetKey}"],
]);
$pngBytes = curl_exec($ch);
file_put_contents("picha_nida.png", $pngBytes);`;
      }
      return `<?php
$ch = curl_init("${endpoint}");
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_POST => true,
    CURLOPT_TIMEOUT => 180,
    CURLOPT_HTTPHEADER => [
        "Content-Type: application/json",
        "X-API-Key: ${snippetKey}",
    ],
    CURLOPT_POSTFIELDS => json_encode(["nida" => "19900101123450000112"]),
]);
$data = json_decode(curl_exec($ch), true);
if (!empty($data["ok"])) {
    file_put_contents("picha_nida.png", base64_decode($data["photo"]["rawBase64"]));
}`;
    }

    if (codeLang === 'python') {
      if (outputFormat === 'png') {
        return `import requests

res = requests.get(
    "${endpoint}",
    headers={"X-API-Key": "${snippetKey}"},
    timeout=180,
)
res.raise_for_status()
open("picha_nida.png", "wb").write(res.content)`;
      }
      return `import base64, requests

res = requests.post(
    "${endpoint}",
    headers={"X-API-Key": "${snippetKey}"},
    json={"nida": "19900101123450000112"},
    timeout=180,
)
data = res.json()
if data.get("ok"):
    with open("picha_nida.png", "wb") as f:
        f.write(base64.b64decode(data["photo"]["rawBase64"]))`;
    }

    if (outputFormat === 'png') {
      return `curl "${endpoint}" \\
  -H "X-API-Key: ${snippetKey}" \\
  --output picha_nida.png`;
    }
    return `curl -X POST "${endpoint}" \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: ${snippetKey}" \\
  -d '{"nida":"19900101123450000112"}'`;
  }, [baseUrl, codeLang, outputFormat, snippetKey]);

  const handoffMessage = useMemo(() => {
    const quotaDesc =
      newlyIssued?.dailyLimit === 0
        ? 'Bila kikomo kwa siku'
        : `Maombi ${newlyIssued?.dailyLimit ?? 100} kwa siku (yanarejea upya kila siku)`;

    return `Habari! Haya ni maelekezo ya kuunganisha NIDA Photo API kwenye mfumo wa ${newlyIssued?.clientName || 'mteja'}:

1. Endpoint (POST JSON): ${baseUrl}/api/v1/nida-photo
   Au PNG moja kwa moja (GET): ${baseUrl}/api/v1/nida-photo/{NIDA}?format=png
   Kuangalia salio la leo (GET): ${baseUrl}/api/v1/quota

2. Header ya lazima (tumia kwenye Backend pekee):
   X-API-Key: ${snippetKey}

3. Body (JSON):
   { "nida": "19900101123450000112" }

KIKOMO CHAKO: ${quotaDesc}. Unaweza kutumia funguo hii kwenye mfumo mmoja au mifumo yako mingi bila kikwazo cha IP. Weka timeout ya sekunde 180.

Mfano:
${codeSnippet}`;
  }, [baseUrl, codeSnippet, newlyIssued, snippetKey]);

  const filteredKeys = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return keys;
    return keys.filter(
      (k) =>
        k.clientName.toLowerCase().includes(q) || k.maskedKey.toLowerCase().includes(q)
    );
  }, [keys, searchQuery]);

  const totalUsedToday = useMemo(
    () => keys.reduce((sum, k) => sum + (k.dailyUsed || 0), 0),
    [keys]
  );

  return (
    <div className="space-y-8">
      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs leading-relaxed text-red-900"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-700" aria-hidden="true" />
          <span>{errorMsg}</span>
        </div>
      )}

      {storageStatus && storageStatus.mode === 'unconfigured' && (
        <section className="rounded-xl border border-amber-200 bg-amber-50/70 p-5 text-xs text-slate-800">
          <div className="font-semibold text-slate-900">
            {lang === 'sw'
              ? 'Hatua ya Kudumu: Unganisha Supabase Ili Funguo Zisipotee Unapodeploy Upya'
              : 'Connect Supabase for Persistent API Keys Across Redeploys'}
          </div>
          <p className="mt-1.5 leading-relaxed text-slate-700">
            {lang === 'sw'
              ? 'Kwa sasa funguo zinahifadhiwa kwa muda ndani ya seva hii. Ili ziendelee kufanya kazi milele hata baada ya ku-deploy upya, fungua Settings -> Secrets na uongeze vigezo hivi viwili kutoka kwenye mradi wako wa Supabase:'
              : 'Keys are currently stored locally on this server instance. Add these two Secrets in Settings -> Secrets so keys and daily quotas survive redeploys:'}
          </p>
          <div className="mt-3 flex flex-wrap gap-2 font-mono text-[11px]">
            {(storageStatus.missingEnvVars.length > 0
              ? storageStatus.missingEnvVars
              : ['SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY']
            ).map((name) => (
              <code
                key={name}
                className="rounded-md border border-amber-300 bg-white px-2.5 py-1 font-semibold text-slate-900"
              >
                {name}
              </code>
            ))}
          </div>
        </section>
      )}

      {storageStatus && storageStatus.mode === 'error' && (
        <section className="rounded-xl border border-red-200 bg-red-50/80 p-5 text-xs text-red-950">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="font-semibold">
              {lang === 'sw' ? 'Kuna tatizo la muunganisho wa Supabase' : 'Supabase Connection Issue'}
            </div>
            <div className="flex items-center gap-2">
              {storageStatus.sqlSetup && (
                <button
                  type="button"
                  onClick={() => void copyText('supabase-sql-err', storageStatus.sqlSetup || '')}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-red-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-800 whitespace-nowrap"
                >
                  {copiedId === 'supabase-sql-err' ? (
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>
                    {copiedId === 'supabase-sql-err'
                      ? lang === 'sw'
                        ? 'SQL Imenakiliwa'
                        : 'SQL Copied'
                      : lang === 'sw'
                        ? 'Nakili SQL ya Ruhusa'
                        : 'Copy Permissions SQL'}
                  </span>
                </button>
              )}
              <button
                type="button"
                onClick={() => void loadKeysAndAudit()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-900 hover:bg-red-50"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{lang === 'sw' ? 'Hakiki Tena' : 'Retry'}</span>
              </button>
            </div>
          </div>
          <p className="mt-1.5 leading-relaxed">
            {storageStatus.errorMessage || 'Hakiki SUPABASE_URL na SUPABASE_SERVICE_ROLE_KEY kwenye Secrets.'}
          </p>
          {storageStatus.sqlSetup && (
            <pre className="mt-3 max-h-48 overflow-auto rounded-lg bg-slate-900 p-3.5 font-mono text-[11px] leading-relaxed text-slate-100">
              <code>{storageStatus.sqlSetup}</code>
            </pre>
          )}
        </section>
      )}

      {storageStatus && storageStatus.mode === 'needs_table' && storageStatus.sqlSetup && (
        <section className="rounded-xl border border-amber-300 bg-white p-5 text-xs text-slate-800">
          <div className="flex flex-col gap-3 border-b border-slate-100 pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                {lang === 'sw'
                  ? 'Sasisha Majedwali ya Supabase (Mara Moja Tu)'
                  : 'Update Supabase Tables (One-Time)'}
              </h2>
              <p className="mt-1 text-slate-600">
                {lang === 'sw'
                  ? 'Nakili SQL hii na uibandike (Run) kwenye Supabase SQL Editor kuunda au kusasisha safu za kikomo cha siku, kisha bonyeza Hakiki Tena.'
                  : 'Paste and run this SQL in your Supabase SQL Editor to create or upgrade daily quota columns, then click Verify Again.'}
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => void copyText('supabase-sql', storageStatus.sqlSetup || '')}
                className="inline-flex items-center gap-1.5 rounded-lg bg-teal-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-teal-800 whitespace-nowrap"
              >
                {copiedId === 'supabase-sql' ? (
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>
                  {copiedId === 'supabase-sql'
                    ? lang === 'sw'
                      ? 'SQL Imenakiliwa'
                      : 'SQL Copied'
                    : lang === 'sw'
                      ? 'Nakili SQL ya Supabase'
                      : 'Copy Supabase SQL'}
                </span>
              </button>
              <button
                type="button"
                onClick={() => void loadKeysAndAudit()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{lang === 'sw' ? 'Hakiki Tena' : 'Verify Again'}</span>
              </button>
            </div>
          </div>
          <pre className="mt-3 max-h-56 overflow-auto rounded-lg bg-slate-900 p-3.5 font-mono text-[11px] leading-relaxed text-slate-100">
            <code>{storageStatus.sqlSetup}</code>
          </pre>
        </section>
      )}

      {newlyIssued && (
        <section className="rounded-xl border border-teal-300 bg-white p-6">
          <div className="flex flex-col gap-4 border-b border-slate-100 pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                {newlyIssued.rotated
                  ? lang === 'sw'
                    ? `Funguo Mpya ya "${newlyIssued.clientName}" Imetolewa`
                    : `Rotated Key for "${newlyIssued.clientName}"`
                  : lang === 'sw'
                    ? `Funguo ya "${newlyIssued.clientName}" Iko Tayari`
                    : `New Key for "${newlyIssued.clientName}" Ready`}
              </h2>
              <p className="mt-1 text-xs text-slate-600">
                {lang === 'sw'
                  ? `Kikomo: ${
                      newlyIssued.dailyLimit === 0
                        ? 'Bila kikomo'
                        : `${newlyIssued.dailyLimit.toLocaleString('en-US')} maombi/siku`
                    }. Nakili funguo hii sasa — haitaonyeshwa tena kwa urefu baadaye.`
                  : `Daily limit: ${
                      newlyIssued.dailyLimit === 0
                        ? 'Unlimited'
                        : `${newlyIssued.dailyLimit.toLocaleString('en-US')} requests/day`
                    }. Copy it now — full key is shown once.`}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void copyText('handoff', handoffMessage)}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-teal-700 px-4 py-2.5 text-xs font-medium text-white hover:bg-teal-800 transition-colors whitespace-nowrap shrink-0"
            >
              {copiedId === 'handoff' ? (
                <>
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{lang === 'sw' ? 'Maelekezo Yamenakiliwa' : 'Guide Copied'}</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>
                    {lang === 'sw' ? 'Nakili Maelekezo Kamili ya Kutuma' : 'Copy Full Client Instructions'}
                  </span>
                </>
              )}
            </button>
          </div>

          <div className="mt-4">
            <div className="text-xs font-medium text-slate-500">X-API-Key</div>
            <div className="mt-1.5 flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
              <code className="truncate font-mono text-xs text-slate-900">{newlyIssued.rawKey}</code>
              <button
                type="button"
                onClick={() => void copyText('new-key', newlyIssued.rawKey)}
                className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-teal-700 hover:bg-teal-50 whitespace-nowrap shrink-0"
              >
                {copiedId === 'new-key' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedId === 'new-key' ? 'OK' : lang === 'sw' ? 'Nakili' : 'Copy'}</span>
              </button>
            </div>
          </div>
        </section>
      )}

      {/* Split Workspace: 01 Create Key & Daily Quota | 02 Integration Code */}
      <div className="grid grid-cols-1 items-stretch gap-8 lg:grid-cols-12">
        <section className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-6 lg:col-span-5">
          <div>
            <h2 className="border-b border-slate-100 pb-4 text-base font-semibold text-slate-900">
              {lang === 'sw' ? '01. Tengeneza Funguo & Kikomo cha Siku' : '01. Issue API Key & Daily Quota'}
            </h2>

            <form onSubmit={(e) => void handleCreateKey(e)} className="mt-5 space-y-5">
              <div>
                <label htmlFor="client-name" className="block text-xs font-medium text-slate-700">
                  {lang === 'sw' ? 'Jina la Mteja / Mradi' : 'Client / Project Name'}
                </label>
                <input
                  id="client-name"
                  type="text"
                  disabled={creating}
                  value={clientName}
                  onChange={(e) => setClientName(e.target.value)}
                  placeholder={lang === 'sw' ? 'Mfano: SACCO App / Mteja Juma' : 'e.g. SACCO App'}
                  className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/20"
                />
              </div>

              <div>
                <label htmlFor="daily-limit" className="block text-xs font-medium text-slate-700">
                  {lang === 'sw'
                    ? 'Idadi ya Maombi kwa Siku (Daily Limit)'
                    : 'Daily Request Limit'}
                </label>
                <input
                  id="daily-limit"
                  type="number"
                  min={0}
                  max={1000000}
                  step={1}
                  disabled={creating}
                  value={dailyLimitInput}
                  onChange={(e) => setDailyLimitInput(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono text-sm tabular-nums text-slate-900 focus:border-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-700/20"
                />

                <div className="mt-2.5 flex flex-wrap gap-1.5">
                  {DAILY_PRESETS.map((preset) => {
                    const active = dailyLimitInput === String(preset);
                    return (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => setDailyLimitInput(String(preset))}
                        className={`rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                          active
                            ? 'border-teal-700 bg-teal-700 text-white'
                            : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
                        }`}
                      >
                        {preset === 0
                          ? lang === 'sw'
                            ? 'Bila kikomo (0)'
                            : 'Unlimited (0)'
                          : `${preset.toLocaleString('en-US')}/siku`}
                      </button>
                    );
                  })}
                </div>
              </div>

              <p className="text-xs leading-relaxed text-slate-500">
                {lang === 'sw'
                  ? 'Hakuna kikwazo cha IP — mteja anaweza kutumia funguo hii kwenye mifumo mingi. Idadi ya maombi hurejea upya kila siku saa 6:00 usiku (EAT), na unaweza kubadilisha kikomo hiki muda wowote.'
                  : 'No IP restrictions — keys work across multiple systems. Daily counters reset automatically each day, and limits remain editable at any time.'}
              </p>

              <button
                type="submit"
                disabled={creating}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-teal-700 px-5 py-2.5 text-sm font-medium text-white hover:bg-teal-800 disabled:opacity-60 transition-colors whitespace-nowrap"
              >
                {creating ? (
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Plus className="h-4 w-4" aria-hidden="true" />
                )}
                <span>{lang === 'sw' ? 'Tengeneza Funguo ya API' : 'Generate API Key'}</span>
              </button>
            </form>
          </div>
        </section>

        <section className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-6 lg:col-span-7">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-4">
              <h2 className="text-base font-semibold text-slate-900">
                {lang === 'sw' ? '02. Kodi Rahisi ya Kuunganisha (Copy & Paste)' : '02. Ready-to-Use Integration Code'}
              </h2>
              <button
                type="button"
                onClick={() => void copyText('handoff-main', handoffMessage)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
              >
                {copiedId === 'handoff-main' ? (
                  <Check className="h-3.5 w-3.5 text-teal-700" aria-hidden="true" />
                ) : (
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>
                  {copiedId === 'handoff-main'
                    ? lang === 'sw'
                      ? 'Imenakiliwa'
                      : 'Copied'
                    : lang === 'sw'
                      ? 'Nakili Maelekezo kwa Mteja'
                      : 'Copy Client Guide'}
                </span>
              </button>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
              <div role="tablist" className="inline-flex items-center rounded-lg bg-slate-100 p-1">
                {(['js', 'php', 'python', 'curl'] as const).map((item) => (
                  <button
                    key={item}
                    type="button"
                    role="tab"
                    aria-selected={codeLang === item}
                    onClick={() => setCodeLang(item)}
                    className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                      codeLang === item
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {item === 'js' ? 'JavaScript' : item === 'php' ? 'PHP' : item === 'python' ? 'Python' : 'cURL'}
                  </button>
                ))}
              </div>

              <div role="group" aria-label="Output format" className="inline-flex items-center rounded-lg bg-slate-100 p-1">
                <button
                  type="button"
                  onClick={() => setOutputFormat('json')}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    outputFormat === 'json'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  JSON (base64)
                </button>
                <button
                  type="button"
                  onClick={() => setOutputFormat('png')}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    outputFormat === 'png'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  PNG Moja kwa Moja
                </button>
              </div>
            </div>

            <div className="relative mt-4 overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
              <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2 text-xs text-slate-400">
                <span className="font-mono">
                  {outputFormat === 'png'
                    ? 'GET /api/v1/nida-photo/:nida?format=png'
                    : 'POST /api/v1/nida-photo'}
                </span>
                <button
                  type="button"
                  onClick={() => void copyText('code-block', codeSnippet)}
                  className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
                >
                  {copiedId === 'code-block' ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  <span>{copiedId === 'code-block' ? 'OK' : lang === 'sw' ? 'Nakili Kodi' : 'Copy Code'}</span>
                </button>
              </div>
              <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-slate-100">
                <code>{codeSnippet}</code>
              </pre>
            </div>
          </div>

          <form onSubmit={(e) => void handleQuickPing(e)} className="mt-5 border-t border-slate-100 pt-4">
            <div className="text-xs font-medium text-slate-700">
              {lang === 'sw'
                ? 'Jaribu Funguo & Angalia Salio la Leo (GET /api/v1/ping)'
                : 'Test Key & Check Daily Quota (GET /api/v1/ping)'}
            </div>
            <div className="mt-2 flex flex-col gap-2 sm:flex-row">
              <input
                type="text"
                value={pingTestKey}
                onChange={(e) => setPingTestKey(e.target.value)}
                placeholder="X-API-Key"
                className="flex-1 rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-teal-700 focus:outline-none"
              />
              <button
                type="submit"
                disabled={pingLoading || !pingTestKey.trim()}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                {pingLoading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5" />
                )}
                <span>{lang === 'sw' ? 'Jaribu' : 'Test'}</span>
              </button>
            </div>
            {pingResult && (
              <p className={`mt-2 text-xs ${pingResult.ok ? 'text-emerald-700' : 'text-red-700'}`}>
                {pingResult.text}
              </p>
            )}
          </form>
        </section>
      </div>

      {/* 03. Keys & Editable Daily Quotas */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              {lang === 'sw' ? '03. Funguo za Wateja & Kikomo cha Kila Siku' : '03. Client Keys & Daily Limits'}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              {lang === 'sw'
                ? `Jumla ya maombi leo: ${totalUsedToday.toLocaleString('en-US')}`
                : `Total requests today: ${totalUsedToday.toLocaleString('en-US')}`}
              {storageStatus?.mode === 'connected' && (
                <span className="text-teal-800">
                  {lang === 'sw'
                    ? ' · Hifadhi ya kudumu: Supabase'
                    : ' · Persistent storage: Supabase'}
                </span>
              )}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {keys.length >= 2 && (
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={lang === 'sw' ? 'Tafuta mteja...' : 'Search client...'}
                  className="w-44 rounded-lg border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-800 placeholder:text-slate-400 focus:border-teal-700 focus:outline-none"
                />
              </div>
            )}
            <button
              type="button"
              onClick={() => void loadKeysAndAudit()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>{lang === 'sw' ? 'Onyesha Upya' : 'Refresh'}</span>
            </button>
          </div>
        </div>

        {loading && keys.length === 0 ? (
          <div className="flex items-center justify-center py-10 text-slate-500">
            <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
          </div>
        ) : filteredKeys.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500">
            <KeyRound className="mx-auto mb-2 h-7 w-7 text-slate-300" aria-hidden="true" />
            {keys.length === 0
              ? lang === 'sw'
                ? 'Bado hakuna funguo ya API iliyotengenezwa. Tumia fomu ya 01 hapo juu kutoa funguo ya kwanza.'
                : 'No API keys issued yet. Create your first key using section 01 above.'
              : lang === 'sw'
                ? 'Hakuna mteja anayelingana na utafutaji wako.'
                : 'No keys match your search.'}
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[780px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2.5 pr-4 font-medium">{lang === 'sw' ? 'Mteja / Mradi' : 'Client'}</th>
                  <th className="py-2.5 pr-4 font-medium">{lang === 'sw' ? 'Funguo' : 'Key'}</th>
                  <th className="py-2.5 pr-4 font-medium">{lang === 'sw' ? 'Kikomo & Matumizi ya Leo' : 'Daily Quota & Usage'}</th>
                  <th className="py-2.5 pr-4 text-right font-medium">{lang === 'sw' ? 'Jumla' : 'Total Calls'}</th>
                  <th className="py-2.5 pr-4 font-medium">{lang === 'sw' ? 'Hali' : 'Status'}</th>
                  <th className="py-2.5 text-right font-medium">{lang === 'sw' ? 'Vitendo' : 'Actions'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredKeys.map((item) => {
                  const isEditing = editingLimitId === item.id;
                  const pct =
                    item.dailyLimit > 0
                      ? Math.min(100, Math.round((item.dailyUsed / item.dailyLimit) * 100))
                      : 0;
                  const exhausted = item.dailyLimit > 0 && item.dailyUsed >= item.dailyLimit;

                  return (
                    <tr key={item.id} className="hover:bg-slate-50/70">
                      <td className="py-3 pr-4">
                        <div className="font-medium text-slate-900">{item.clientName}</div>
                        <div className="mt-0.5 text-[11px] text-slate-500">
                          {lang === 'sw' ? 'Mwisho:' : 'Last:'} {formatDateTime(item.lastSeenAt, lang)}
                        </div>
                      </td>

                      <td className="py-3 pr-4 font-mono text-slate-700">{item.maskedKey}</td>

                      <td className="py-3 pr-4">
                        {isEditing ? (
                          <div className="flex items-center gap-1.5">
                            <input
                              type="number"
                              min={0}
                              max={1000000}
                              value={editingLimitVal}
                              onChange={(e) => setEditingLimitVal(e.target.value)}
                              aria-label="Daily limit"
                              className="w-24 rounded-md border border-teal-600 bg-white px-2 py-1 font-mono text-xs tabular-nums text-slate-900 focus:outline-none"
                            />
                            <button
                              type="button"
                              disabled={busyKeyId === item.id}
                              onClick={() => void handleSaveDailyLimit(item.id)}
                              className="rounded-md bg-teal-700 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-teal-800 whitespace-nowrap"
                            >
                              {lang === 'sw' ? 'Hifadhi' : 'Save'}
                            </button>
                            <button
                              type="button"
                              onClick={() => setEditingLimitId(null)}
                              className="rounded-md border border-slate-200 px-2 py-1 text-[11px] text-slate-600 hover:bg-slate-100 whitespace-nowrap"
                            >
                              {lang === 'sw' ? 'Ghairi' : 'Cancel'}
                            </button>
                          </div>
                        ) : (
                          <div className="max-w-[240px]">
                            <div className="flex items-center justify-between gap-2">
                              <span
                                className={`font-mono tabular-nums font-medium ${
                                  exhausted ? 'text-red-700' : 'text-slate-900'
                                }`}
                              >
                                {item.dailyUsed.toLocaleString('en-US')} / {formatLimitText(item.dailyLimit, lang)}
                              </span>
                              <button
                                type="button"
                                onClick={() => {
                                  setEditingLimitId(item.id);
                                  setEditingLimitVal(String(item.dailyLimit));
                                }}
                                className="inline-flex items-center gap-1 text-[11px] font-medium text-teal-700 hover:underline whitespace-nowrap"
                              >
                                <Pencil className="h-3 w-3" aria-hidden="true" />
                                <span>{lang === 'sw' ? 'Badili' : 'Edit'}</span>
                              </button>
                            </div>
                            {item.dailyLimit > 0 && (
                              <progress
                                value={pct}
                                max={100}
                                aria-label={`${item.clientName} daily usage`}
                                className={`mt-1.5 block h-1.5 w-full appearance-none overflow-hidden rounded-full bg-slate-200 [&::-webkit-progress-bar]:rounded-full [&::-webkit-progress-bar]:bg-slate-200 [&::-webkit-progress-value]:rounded-full ${
                                  exhausted
                                    ? '[&::-webkit-progress-value]:bg-red-600 [&::-moz-progress-bar]:bg-red-600'
                                    : '[&::-webkit-progress-value]:bg-teal-700 [&::-moz-progress-bar]:bg-teal-700'
                                }`}
                              />
                            )}
                          </div>
                        )}
                      </td>

                      <td className="py-3 pr-4 text-right font-mono tabular-nums text-slate-800">
                        {item.requestCount.toLocaleString('en-US')}
                      </td>

                      <td className="py-3 pr-4">
                        <span
                          className={
                            !item.active
                              ? 'font-medium text-amber-700'
                              : exhausted
                                ? 'font-medium text-red-700'
                                : 'font-medium text-emerald-700'
                          }
                        >
                          {!item.active
                            ? lang === 'sw'
                              ? 'Imesitishwa'
                              : 'Paused'
                            : exhausted
                              ? lang === 'sw'
                                ? 'Kikomo Kimeisha'
                                : 'Limit Reached'
                              : lang === 'sw'
                                ? 'Inafanya kazi'
                                : 'Active'}
                        </span>
                      </td>

                      <td className="py-3 text-right">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          {item.dailyUsed > 0 && (
                            <button
                              type="button"
                              disabled={busyKeyId === item.id}
                              onClick={() => void handleKeyAction(item.id, 'reset-usage')}
                              title={lang === 'sw' ? 'Futa hesabu ya leo (anza 0)' : 'Reset today usage'}
                              className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap"
                            >
                              <RotateCcw className="h-3 w-3" aria-hidden="true" />
                              <span>{lang === 'sw' ? 'Reset Leo' : 'Reset Today'}</span>
                            </button>
                          )}
                          {item.source === 'dashboard' && (
                            <button
                              type="button"
                              disabled={busyKeyId === item.id}
                              onClick={() => void handleKeyAction(item.id, 'rotate')}
                              title={lang === 'sw' ? 'Toa funguo mpya ya siri' : 'Rotate secret key'}
                              className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap"
                            >
                              <RefreshCw className="h-3 w-3" aria-hidden="true" />
                              <span>{lang === 'sw' ? 'Funguo Mpya' : 'Rotate'}</span>
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={busyKeyId === item.id}
                            onClick={() => void handleKeyAction(item.id, 'toggle')}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap"
                          >
                            {item.active ? (
                              <>
                                <PauseCircle className="h-3 w-3" aria-hidden="true" />
                                <span>{lang === 'sw' ? 'Sitisha' : 'Pause'}</span>
                              </>
                            ) : (
                              <>
                                <PlayCircle className="h-3 w-3" aria-hidden="true" />
                                <span>{lang === 'sw' ? 'Washa' : 'Enable'}</span>
                              </>
                            )}
                          </button>
                          {item.source === 'dashboard' && (
                            <button
                              type="button"
                              disabled={busyKeyId === item.id}
                              onClick={() => void handleKeyAction(item.id, 'delete')}
                              aria-label={lang === 'sw' ? 'Futa funguo' : 'Delete key'}
                              className="inline-flex items-center rounded-md border border-red-200 p-1 text-red-700 hover:bg-red-50"
                            >
                              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 04. Audit Trail */}
      {auditEvents.length > 0 && (
        <section className="rounded-xl border border-slate-200 bg-white p-6">
          <h2 className="border-b border-slate-100 pb-4 text-base font-semibold text-slate-900">
            {lang === 'sw' ? '04. Kumbukumbu ya Matumizi ya API' : '04. API Activity Log'}
          </h2>
          <div className="mt-4 overflow-x-auto">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2 pr-4 font-medium">{lang === 'sw' ? 'Muda' : 'Time'}</th>
                  <th className="py-2 pr-4 font-medium">{lang === 'sw' ? 'Mteja' : 'Client'}</th>
                  <th className="py-2 pr-4 font-medium">{lang === 'sw' ? 'Funguo' : 'Key'}</th>
                  <th className="py-2 font-medium">{lang === 'sw' ? 'Tukio' : 'Event'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {auditEvents.slice(0, 12).map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                      {formatDateTime(ev.at, lang)}
                    </td>
                    <td className="py-2.5 pr-4 font-medium text-slate-800">{ev.clientName}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-600">{ev.maskedKey}</td>
                    <td
                      className={`py-2.5 ${
                        ev.event === 'daily_limit_reached' ||
                        ev.event === 'blocked_revoked' ||
                        ev.event === 'invalid_key'
                          ? 'font-medium text-red-700'
                          : ev.event === 'lookup_succeeded'
                            ? 'text-emerald-700'
                            : 'text-slate-700'
                      }`}
                    >
                      {ev.detail}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
