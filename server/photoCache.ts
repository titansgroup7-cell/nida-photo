import type { ExtractedPhoto } from './photoExtractor.ts';

interface CachedPhotoEntry {
  photo: ExtractedPhoto;
  cachedAt: number;
}

const DEFAULT_TTL_MS = 30 * 60 * 1000; // 30 minutes
const MAX_ENTRIES = 300;

export function normalizeNidaKey(rawNida: string): string {
  return rawNida.replace(/\D/g, '');
}

export class NidaPhotoCache {
  private readonly store = new Map<string, CachedPhotoEntry>();
  private readonly inFlight = new Map<string, Promise<{ ok: boolean; photo?: ExtractedPhoto; error?: string }>>();
  private readonly ttlMs: number;

  constructor(ttlMs = DEFAULT_TTL_MS) {
    this.ttlMs = ttlMs;
  }

  get(rawNida: string): ExtractedPhoto | null {
    const key = normalizeNidaKey(rawNida);
    if (!key) return null;
    const entry = this.store.get(key);
    if (!entry) return null;
    if (Date.now() - entry.cachedAt > this.ttlMs) {
      this.store.delete(key);
      return null;
    }
    // Refresh insertion order for simple LRU behavior
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.photo;
  }

  set(rawNida: string, photo: ExtractedPhoto): void {
    const key = normalizeNidaKey(rawNida);
    if (!key) return;
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= MAX_ENTRIES) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey) this.store.delete(oldestKey);
    }
    this.store.set(key, { photo, cachedAt: Date.now() });
  }

  async runDeduplicated(
    rawNida: string,
    bypassCache: boolean,
    fetcher: () => Promise<{ ok: boolean; photo?: ExtractedPhoto; error?: string }>
  ): Promise<{ ok: boolean; photo?: ExtractedPhoto; error?: string; cached: boolean }> {
    const key = normalizeNidaKey(rawNida);

    if (!bypassCache && key) {
      const cached = this.get(key);
      if (cached) {
        return { ok: true, photo: cached, cached: true };
      }
      const pending = this.inFlight.get(key);
      if (pending) {
        const sharedResult = await pending;
        return { ...sharedResult, cached: false };
      }
    }

    let job!: Promise<{ ok: boolean; photo?: ExtractedPhoto; error?: string }>;
    job = (async () => {
      try {
        const res = await fetcher();
        if (res.ok && res.photo && key) {
          this.set(key, res.photo);
        }
        return res;
      } finally {
        if (key && this.inFlight.get(key) === job) {
          this.inFlight.delete(key);
        }
      }
    })();

    if (key && !bypassCache) {
      this.inFlight.set(key, job);
    }

    const result = await job;
    return { ...result, cached: false };
  }
}
