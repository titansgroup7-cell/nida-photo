# NIDA Picha (PNG) Automation Bot

Mfumo wa kiotomatiki wa kuingia kwenye portal, kufungua **Update Profile**, kuweka namba ya NIDA, na kupakua picha safi ya **PNG**.

## Mahitaji (Prerequisites)

- Node.js 20+
- Chromium ya Playwright

## Hatua za Kuendesha (Setup)

1. Weka packages:
   ```bash
   npm install
   npx playwright install chromium
   ```

2. Tengeneza faili la `.env` kutoka `.env.example` na ujaze taarifa zako:
   ```env
   TARGET_PORTAL_URL=https://...
   BOT_USERNAME=...
   BOT_PASSWORD=...
   ```

3. Anzisha mfumo:
   ```bash
   npm run dev
   ```
   Kisha fungua `http://localhost:3000`.

## Deploy (Docker: Railway / Render / Fly.io / Cloud Run)

Vercel haifai kwa mradi huu (Express + Chromium). Tumia `Dockerfile` iliyopo.
Weka environment variables: `TARGET_PORTAL_URL`, `BOT_USERNAME`, `BOT_PASSWORD`,
`ALLOWED_PORTAL_HOSTS`.

## Concurrency limit

`MAX_CONCURRENT_BOT_SESSIONS` (default `2`) caps how many Chromium sessions
run at once. Requests beyond that wait their turn instead of starting in
parallel and exhausting RAM. Raise it only if your host has enough memory
(roughly 300-500MB per concurrent session, on top of the base ~300MB for the
shared Chromium process).

## Public integration API (`/api/v1/nida-photo`)

One API key per external system, and each key can only be actively used by
ONE system at a time — even if the same key is copy-pasted into a second
system, that second one gets rejected (`403`). See "One key, one system"
below for exactly how that's enforced.

**Setup**

1. Generate a key per system: `openssl rand -hex 32`
2. Set `API_KEYS` on the host as a comma list of `key:SystemName` pairs:

   ```
   API_KEYS=3f9a2b...:CRM,8bd2c1...:PartnerPortal
   ```

   (A legacy single `API_KEY` + `API_CLIENT_NAME` still works and is merged
   in automatically, for anyone upgrading from the single-key version.)
3. Give each system only its own key. Never reuse one key for two systems
   on purpose — the lock below exists to catch accidents/leaks, not as a
   substitute for issuing separate keys.

**Request**

```bash
curl -X POST https://YOUR-APP.example.com/api/v1/nida-photo \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_SYSTEM_API_KEY" \
  -H "X-System-Id: crm-prod" \
  -d '{"nida": "19900101123456789012"}'
```

`Authorization: Bearer YOUR_SYSTEM_API_KEY` also works instead of
`X-API-Key`. `X-System-Id` is optional but recommended (see below).

**Response — success (200)**

```json
{ "ok": true, "nida": "19900101123456789012", "photo": { "filename": "...", "base64Png": "..." } }
```

**Response — failure**

```json
{ "ok": false, "error": "Picha haikupatikana kwa namba hiyo ya NIDA." }
```

| Status | Meaning |
| --- | --- |
| 400 | NIDA number missing/invalid, or the lookup itself errored |
| 401 | Missing or wrong API key |
| 403 | Correct key, but it's already locked to a *different* system — see below |
| 422 | Portal reached, but no photo found for that NIDA number |
| 429 | Too many requests from this caller within a minute (`RATE_LIMIT_PER_MIN`) |
| 500 | Server missing `TARGET_PORTAL_URL`/`BOT_USERNAME`/`BOT_PASSWORD` |
| 501 | No `API_KEYS`/`API_KEY` configured on the server |

**One key, one system**

The first request that uses a given key "claims" it for whichever system
sent that request. Every later request with the *same key* must come from
that *same system*, or it's rejected with `403` — even though the key
itself is correct. This stops a key from quietly ending up in use by two
different systems at once (a leak, a copy-paste into the wrong config, etc).

How "which system" is identified:
- If the request sends `X-System-Id` (any short string you choose per
  system, e.g. `crm-prod`), that's used directly. **Recommended** — it's
  explicit and keeps working even if that system's IP address changes.
- If `X-System-Id` is absent, the server falls back to a fingerprint based
  on the caller's IP address and User-Agent. This works without any change
  on the caller's side, but can misfire if that system calls from behind a
  rotating IP or a shared outbound proxy — in that case, send `X-System-Id`.

Caveats, so this isn't oversold: the lock lives in the server's memory
only. It resets on every restart/redeploy (the first caller afterwards
simply reclaims the key, same as the very first time), and it isn't shared
across multiple server instances if you ever scale this app horizontally.
If you need the lock to be permanent and instance-wide, it would need to
move into a shared store (Redis/a database) — this app doesn't have one.
If a legitimate system needs to move (new server, new `X-System-Id`) while
its old binding is still in memory, the practical fix today is to rotate
that one key and give the new value to the system that should keep it.

**Other notes**

- Shares the same Chromium concurrency queue as the web UI
  (`MAX_CONCURRENT_BOT_SESSIONS`), so it can't be used to overload the server.
- Every call is logged as one JSON line (timestamp, system name, NIDA
  number, outcome, duration) — never the photo itself. Review your host's
  log retention if that NIDA number in logs is a concern for you.
- This endpoint does not accept a custom `targetUrl` from the caller —
  it always uses the server's own `TARGET_PORTAL_URL`/`BOT_USERNAME`/
  `BOT_PASSWORD`, so a caller can never redirect the bot to a different site.
