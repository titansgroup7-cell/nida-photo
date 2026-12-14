import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  '0.0.0.0',
]);

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidr4(ip: string, base: string, maskBits: number): boolean {
  const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

export function isRestrictedIp(address: string): boolean {
  const trimmed = address.trim().toLowerCase();
  if (!trimmed) return true;

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  if (trimmed.startsWith('::ffff:')) {
    const mappedV4 = trimmed.slice(7);
    if (net.isIPv4(mappedV4)) {
      return isRestrictedIp(mappedV4);
    }
  }

  if (net.isIPv4(trimmed)) {
    return (
      inCidr4(trimmed, '0.0.0.0', 8) ||
      inCidr4(trimmed, '10.0.0.0', 8) ||
      inCidr4(trimmed, '100.64.0.0', 10) ||
      inCidr4(trimmed, '127.0.0.0', 8) ||
      inCidr4(trimmed, '169.254.0.0', 16) ||
      inCidr4(trimmed, '172.16.0.0', 12) ||
      inCidr4(trimmed, '192.0.0.0', 24) ||
      inCidr4(trimmed, '192.0.2.0', 24) ||
      inCidr4(trimmed, '192.168.0.0', 16) ||
      inCidr4(trimmed, '198.18.0.0', 15) ||
      inCidr4(trimmed, '198.51.100.0', 24) ||
      inCidr4(trimmed, '203.0.113.0', 24) ||
      inCidr4(trimmed, '224.0.0.0', 4) ||
      inCidr4(trimmed, '240.0.0.0', 4)
    );
  }

  if (net.isIPv6(trimmed)) {
    if (trimmed === '::' || trimmed === '::1') return true;
    // fc00::/7 Unique local addresses (fc.. / fd..)
    if (trimmed.startsWith('fc') || trimmed.startsWith('fd')) return true;
    // fe80::/10 Link-local addresses
    if (/^fe[89ab][0-9a-f]:/i.test(trimmed)) return true;
    // ff00::/8 Multicast
    if (trimmed.startsWith('ff')) return true;
    return false;
  }

  return true;
}

export function getAllowedHosts(): string[] {
  const raw = process.env.ALLOWED_PORTAL_HOSTS || '';
  return raw
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
}

export async function validateExternalUrl(
  rawUrl: string,
  options: { enforceHostAllowlist?: boolean } = {}
): Promise<URL> {
  const { enforceHostAllowlist = true } = options;
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error('Target URL is required.');
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Invalid URL format. Include https:// or http://.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Only http:// and https:// URLs are permitted.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Embedded URL credentials are not permitted.');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !hostname ||
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
  ) {
    throw new Error('Local, internal, and metadata hostnames are not allowed.');
  }

  if (enforceHostAllowlist) {
    const allowedHosts = getAllowedHosts();
    if (allowedHosts.length > 0 && !allowedHosts.includes(hostname)) {
      throw new Error('Hostname is not in ALLOWED_PORTAL_HOSTS.');
    }
  }

  if (net.isIP(hostname)) {
    if (isRestrictedIp(hostname)) {
      throw new Error('Private, loopback, or link-local IP addresses are not allowed.');
    }
    return parsed;
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await Promise.race([
      dns.lookup(hostname, { all: true }),
      new Promise<never>((_resolve, reject) => {
        const t = setTimeout(() => reject(new Error('DNS lookup timeout')), 5_000);
        t.unref?.();
      }),
    ]);
  } catch {
    throw new Error(`Could not resolve domain name: ${hostname}`);
  }

  if (!records || records.length === 0) {
    throw new Error(`No DNS records found for: ${hostname}`);
  }

  for (const record of records) {
    if (isRestrictedIp(record.address)) {
      throw new Error('Resolved IP address belongs to a restricted private or loopback network.');
    }
  }

  return parsed;
}

export function hashSessionToken(token: string): Buffer {
  return crypto.createHash('sha256').update(token).digest();
}

export function verifySessionToken(providedToken: string | undefined, expectedHash: Buffer): boolean {
  if (!providedToken || typeof providedToken !== 'string') return false;
  const candidateHash = hashSessionToken(providedToken);
  if (candidateHash.length !== expectedHash.length) return false;
  return crypto.timingSafeEqual(candidateHash, expectedHash);
}

export function sanitizeText(value: unknown, maxLength = 500): string {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLength);
}
