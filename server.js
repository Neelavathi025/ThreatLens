import 'dotenv/config';
import express from 'express';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { performance } from 'node:perf_hooks';
import { domainToASCII, domainToUnicode, fileURLToPath } from 'node:url';
import multer from 'multer';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const HISTORY_MAXLEN = 500;
const MAX_URL_LENGTH = 2048;
const VIRUSTOTAL_API_KEY = process.env.VIRUSTOTAL_API_KEY || '';
const URLHAUS_AUTH_KEY = process.env.URLHAUS_AUTH_KEY || '';
const VT_TIMEOUT_MS = 3000;
const UH_TIMEOUT_MS = 3000;
const RDAP_TIMEOUT_MS = 3000;
const DNS_TIMEOUT_MS = 4000;
const CACHE_TTL_MS = 5 * 60 * 1000;
const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_MAX = 60;
const DATASET_UPLOAD_DIR = path.resolve(
  process.env.DATASET_UPLOAD_DIR || path.join(__dirname, 'data', 'uploads'),
);
const DATASET_MAX_FILE_SIZE_MB = Math.max(1, Number(process.env.DATASET_MAX_FILE_SIZE_MB) || 50);
const DATASET_MAX_BYTES = DATASET_MAX_FILE_SIZE_MB * 1024 * 1024;
const DEFAULT_CHUNK_SIZE = 1000;
const MIN_CHUNK_SIZE = 100;
const MAX_CHUNK_SIZE = 50000;
const DEFAULT_HASH_DIMENSIONS = 4096;
const ALLOWED_HASH_DIMENSIONS = [1024, 2048, 4096, 8192, 16384, 32768, 65536];
const TOKENIZER_VERSION = 'tl-url-hash-v1';
const MAX_PREVIEW_ROWS = 10;
const MAX_INVALID_SAMPLES = 10;
const MAX_DEDUP_HASHES = 500000;
const MAX_DATASET_HISTORY = 50;
const DATASET_ALLOWED_EXT = new Map([
  ['.csv', 'csv'],
  ['.jsonl', 'jsonl'],
  ['.ndjson', 'jsonl'],
  ['.txt', 'txt'],
]);
const URL_COLUMN_CANDIDATES = ['url', 'uri', 'link', 'domain', 'website', 'href', 'address'];
const LABEL_COLUMN_CANDIDATES = ['label', 'type', 'class', 'category', 'target', 'status', 'malicious', 'verdict'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SAFE_NAME_RE = /[^a-zA-Z0-9._-]+/g;
const HASH_TOKEN_SPLIT_RE = /[^a-z0-9]+/;
const COLLISION_NOTE =
  'Fixed-width signed feature hashing avoids holding a growing vocabulary in RAM. Distinct tokens can still collide into the same bucket (many-to-one mapping); alternate-sign hashing cancels expected bias while variance decreases at larger dimensions (e.g., 8192-32768).';

fs.mkdirSync(DATASET_UPLOAD_DIR, { recursive: true });

// ── Shared threat intelligence & lexical constants ────────────────────────────

const TOP_BRANDS = [
  'google', 'facebook', 'apple', 'microsoft', 'amazon',
  'paypal', 'netflix', 'twitter', 'instagram', 'linkedin',
  'youtube', 'yahoo', 'reddit', 'wikipedia', 'ebay',
  'github', 'dropbox', 'spotify', 'zoom', 'slack',
  'adobe', 'salesforce', 'shopify', 'wordpress', 'twitch',
  'tiktok', 'pinterest', 'snapchat', 'discord', 'whatsapp',
  'office', 'outlook', 'skype', 'bing', 'live',
  'bankofamerica', 'chase', 'wellsfargo', 'citibank', 'capitalone',
  'americanexpress', 'visa', 'mastercard', 'hsbc', 'barclays',
  'steam', 'roblox', 'cloudflare', 'godaddy', 'namecheap',
];

const TOP_50_BRANDS = [
  'google', 'youtube', 'facebook', 'amazon', 'microsoft', 'apple', 'netflix', 'paypal', 'ebay', 'twitter', 'linkedin',
  'instagram', 'yahoo', 'whatsapp', 'adobe', 'bankofamerica', 'chase', 'wellsfargo', 'citibank', 'hsbc', 'barclays',
  'alibaba', 'aliexpress', 'baidu', 'tencent', 'rakuten', 'steam', 'spotify', 'dropbox', 'github', 'bitly',
  'blockchain', 'coinbase', 'binance', 'discord', 'zoom', 'slack', 'trello', 'jira', 'canva', 'docusign',
  'salesforce', 'oracle', 'sap', 'ibm', 'cisco', 'intel', 'nvidia', 'uber', 'airbnb', 'booking',
];

const BASE_ML_KEYWORDS = [
  'login', 'verify', 'secure', 'update', 'confirm',
  'bank', 'account', 'password', 'signin', 'suspend',
];

const SUSPICIOUS_KEYWORDS = [
  ...BASE_ML_KEYWORDS,
  'credential', 'billing', 'wallet', 'recover', 'unlock',
];

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
  'buff.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'rebrand.ly',
]);

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'link', 'online', 'zip', 'mov',
]);

const LOGIN_KEYWORDS = ['login', 'signin', 'verify', 'secure', 'account', 'password'];
const REDIRECT_PARAMS = ['redirect', 'return', 'next', 'url='];

const COMMON_TLDS = {
  com: 1, org: 2, net: 3, edu: 4, gov: 5, info: 6, biz: 7, io: 8, me: 9, tv: 10,
  ru: 11, de: 12, br: 13, uk: 14, fr: 15, it: 16, pl: 17, in: 18, au: 19, es: 20,
};

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f\u200b-\u200f\ufeff]+/g;
const HAS_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const UNSAFE_SCHEME_RE = /^(javascript|data|file|ftp|vbscript|blob|about|mailto):/i;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const DECIMAL_IP_RE = /^(\d{7,12})$/;
const HEX_IP_RE = /^0x([0-9a-fA-F]{8})$/;
const OCTAL_IP_RE = /^0(\d+)\.0(\d+)\.0(\d+)\.0(\d+)$/;
const DOUBLE_ENC_RE = /%25[0-9A-Fa-f]{2}/;
const HEX_ENC_RE = /%[0-9A-Fa-f]{2}/;
const SAFE_DOMAIN_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

// ── In-memory ring buffer, TTL caches, and per-IP rate limiter ────────────────

const historyStore = [];
const dnsCache = new Map();
const rdapCache = new Map();
const rateLimitBuckets = new Map();

function getCached(cache, key) {
  const entry = cache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    cache.delete(key);
    return null;
  }
  return entry.value;
}

function setCached(cache, key, value) {
  if (cache.size > 1000) {
    const firstKey = cache.keys().next().value;
    if (firstKey !== undefined) cache.delete(firstKey);
  }
  cache.set(key, { value, expiresAt: Date.now() + CACHE_TTL_MS });
}

function isRateLimited(ip) {
  const now = Date.now();
  const bucket = rateLimitBuckets.get(ip);
  if (!bucket || now > bucket.resetAt) {
    if (rateLimitBuckets.size > 2000) rateLimitBuckets.clear();
    rateLimitBuckets.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return false;
  }
  bucket.count += 1;
  return bucket.count > RATE_LIMIT_MAX;
}

function pushHistory(result) {
  historyStore.unshift(result);
  if (historyStore.length > HISTORY_MAXLEN) {
    historyStore.length = HISTORY_MAXLEN;
  }
}

// ── SSRF protection: private / loopback / link-local / reserved host check ────

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateIpv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::' || lower === '::1') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // ULA
  if (/^fe[89ab]/i.test(lower)) return true; // link-local
  if (lower.startsWith('ff')) return true; // multicast
  const v4Mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Mapped) return isPrivateIpv4(v4Mapped[1]);
  return false;
}

function isPrivateOrReservedHost(host) {
  const clean = (host || '').trim().replace(/^\[|\]$/g, '').toLowerCase().replace(/\.+$/, '');
  if (!clean) return true;
  if (
    clean === 'localhost' ||
    clean === 'localhost.localdomain' ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean.endsWith('.localhost')
  ) {
    return true;
  }
  const ipVersion = net.isIP(clean);
  if (ipVersion === 4) return isPrivateIpv4(clean);
  if (ipVersion === 6) return isPrivateIpv6(clean);
  return false;
}

// ── URL validation & safe normalisation ───────────────────────────────────────

function intToIpv4(num) {
  if (!Number.isInteger(num) || num < 0 || num > 0xffffffff) return null;
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
}

function decodeIpHost(host) {
  const clean = (host || '').replace(/^\[|\]$/g, '');
  const decMatch = clean.match(DECIMAL_IP_RE);
  if (decMatch) return intToIpv4(Number(decMatch[1]));

  const hexMatch = clean.match(HEX_IP_RE);
  if (hexMatch) return intToIpv4(parseInt(hexMatch[1], 16));

  const octMatch = clean.match(OCTAL_IP_RE);
  if (octMatch) {
    const parts = octMatch.slice(1).map((g) => parseInt(g, 8));
    if (parts.every((p) => Number.isInteger(p) && p >= 0 && p <= 255)) {
      return parts.join('.');
    }
  }
  return null;
}

function validateAndNormalizeUrl(rawInput) {
  if (typeof rawInput !== 'string') {
    throw new Error('URL must be a string.');
  }

  const submitted = rawInput.replace(CONTROL_CHARS_RE, '').trim();
  if (!submitted) {
    throw new Error('URL must not be empty.');
  }
  if (submitted.length > MAX_URL_LENGTH) {
    throw new Error(`URL exceeds maximum length of ${MAX_URL_LENGTH} characters.`);
  }
  if (/\s/.test(submitted)) {
    throw new Error('URL must not contain whitespace characters.');
  }
  if (UNSAFE_SCHEME_RE.test(submitted)) {
    throw new Error('Only HTTP and HTTPS URLs are supported.');
  }

  let candidate = submitted;
  let schemeAdded = false;
  if (!HAS_SCHEME_RE.test(candidate)) {
    if (candidate.includes('://')) {
      throw new Error('Only HTTP and HTTPS URLs are supported.');
    }
    candidate = `https://${candidate}`;
    schemeAdded = true;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Malformed URL syntax.');
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Only HTTP and HTTPS URLs are supported.');
  }

  const rawHost = (parsed.hostname || '').replace(/\.+$/, '');
  if (!rawHost) {
    throw new Error('URL is missing a valid hostname.');
  }

  const unbracketed = rawHost.replace(/^\[|\]$/g, '');
  const obfIp = decodeIpHost(unbracketed);
  const ipVersion = net.isIP(unbracketed);
  const isIp = ipVersion !== 0;

  let asciiHost = unbracketed.toLowerCase();
  let unicodeHost = unbracketed.toLowerCase();
  let isIdn = false;

  if (!isIp && !obfIp) {
    asciiHost = domainToASCII(unbracketed).toLowerCase();
    if (!asciiHost) {
      throw new Error('Hostname contains invalid internationalised domain characters.');
    }
    unicodeHost = domainToUnicode(asciiHost).toLowerCase();
    isIdn = asciiHost !== unicodeHost || asciiHost.includes('xn--');

    if (!asciiHost.includes('.') && asciiHost !== 'localhost') {
      throw new Error('Hostname must include a valid domain and TLD.');
    }
    if (asciiHost.length > 253) {
      throw new Error('Hostname exceeds maximum length of 253 characters.');
    }
    const labels = asciiHost.split('.');
    if (asciiHost !== 'localhost' && labels.some((lbl) => !DOMAIN_LABEL_RE.test(lbl))) {
      throw new Error('Hostname contains invalid characters or label formatting.');
    }
    parsed.hostname = asciiHost;
  }

  // Strip fragment for canonical normalised URL; URL() already strips default ports :80 / :443
  parsed.hash = '';
  const normalizedUrl = parsed.toString();

  const effectiveIpHost = obfIp || asciiHost;
  const isPrivate = isPrivateOrReservedHost(effectiveIpHost);

  return {
    submitted_url: submitted,
    normalized_url: normalizedUrl,
    scheme: parsed.protocol.replace(':', ''),
    scheme_added: schemeAdded,
    hostname: asciiHost,
    unicode_hostname: unicodeHost,
    is_idn: isIdn,
    is_ip: isIp || Boolean(obfIp),
    port: parsed.port || null,
    is_private_or_reserved: isPrivate,
  };
}

// ── Obfuscation decoder ───────────────────────────────────────────────────────

function fullyDecodePercent(input, maxPasses = 5) {
  let current = input;
  for (let i = 0; i < maxPasses; i++) {
    let decoded = current;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      decoded = current.replace(/%([0-9A-Fa-f]{2})/g, (_, hex) => {
        try {
          return String.fromCharCode(parseInt(hex, 16));
        } catch {
          return `%${hex}`;
        }
      });
    }
    if (decoded === current) return { decoded, passes: i };
    current = decoded;
  }
  return { decoded: current, passes: maxPasses };
}

function decodeUrl(rawUrl) {
  let url = rawUrl;
  let wasObfuscated = false;
  const techniques = [];

  const hasDoubleEnc = DOUBLE_ENC_RE.test(url);
  const { decoded, passes } = fullyDecodePercent(url);
  if (decoded !== url) {
    wasObfuscated = true;
    if (hasDoubleEnc) techniques.push('double_percent_encoding');
    else if (passes > 1) techniques.push('nested_percent_encoding');
    else techniques.push('percent_encoding');
    url = decoded;
  }

  let host = '';
  try {
    host = new URL(url).hostname || '';
  } catch {
    return { decoded: url, was_obfuscated: wasObfuscated, techniques };
  }

  const decodedIp = decodeIpHost(host);
  if (decodedIp) {
    wasObfuscated = true;
    techniques.push('ip_obfuscation');
    url = url.replace(host, decodedIp);
    host = decodedIp;
  }

  try {
    const unicodeHost = domainToUnicode(host);
    if (unicodeHost && unicodeHost !== host) {
      wasObfuscated = true;
      techniques.push('punycode_idna');
      url = url.replace(host, unicodeHost);
    }
  } catch {
    // Ignore IDNA decode issues
  }

  return { decoded: url, was_obfuscated: wasObfuscated, techniques };
}

// ── String, entropy & typosquat helpers ───────────────────────────────────────

function levenshtein(a, b) {
  if (a.length < b.length) return levenshtein(b, a);
  if (b.length === 0) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 0; i < a.length; i++) {
    const curr = [i + 1];
    for (let j = 0; j < b.length; j++) {
      curr.push(Math.min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (a[i] === b[j] ? 0 : 1)));
    }
    prev = curr;
  }
  return prev[b.length];
}

function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function extractDomain(rawUrl) {
  try {
    let host = new URL(rawUrl).hostname || rawUrl;
    host = host.toLowerCase().replace(/\.+$/, '');
    if (host.startsWith('www.')) host = host.slice(4);
    return host;
  } catch {
    return rawUrl.toLowerCase();
  }
}

function domainPartOnly(domain) {
  const idx = domain.lastIndexOf('.');
  return idx > 0 ? domain.slice(0, idx) : domain;
}

function normalizeHomoglyphs(str) {
  return str
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/@/g, 'a');
}

function detectTyposquatting(domainPart) {
  const target = (domainPart || '').toLowerCase().trim();
  if (!target) return [];

  const tokens = target
    .split(/[-_.]+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 4);
  const candidates = Array.from(new Set([target, ...tokens]));
  const matches = new Set();

  for (const brand of TOP_BRANDS) {
    if (target === brand) continue;
    for (const candidate of candidates) {
      if (candidate === brand) {
        matches.add(brand);
        continue;
      }
      if (Math.abs(candidate.length - brand.length) <= 2 && levenshtein(candidate, brand) <= 2) {
        matches.add(brand);
        continue;
      }
      const normalized = normalizeHomoglyphs(candidate);
      if (
        normalized !== candidate &&
        (normalized === brand ||
          (Math.abs(normalized.length - brand.length) <= 1 && levenshtein(normalized, brand) <= 1))
      ) {
        matches.add(brand);
      }
    }
  }
  return Array.from(matches).sort();
}

// ── Feature extraction (29 exact ML features + extended lexical diagnostics) ──

function extractFeatures(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {};
  }

  const hostname = (parsed.hostname || '').toLowerCase().replace(/\.+$/, '');
  const pathname = parsed.pathname || '';
  const query = parsed.search.startsWith('?') ? parsed.search.slice(1) : parsed.search;
  const lowerUrl = rawUrl.toLowerCase();
  const lowerPath = pathname.toLowerCase();
  const lowerQuery = query.toLowerCase();

  const hasIp = net.isIP(hostname.replace(/^\[|\]$/g, '')) !== 0 ? 1.0 : 0.0;
  const hostParts = hostname && hasIp === 0 ? hostname.split('.') : [];
  const urlLength = rawUrl.length;
  const numDigits = (rawUrl.match(/\d/g) || []).length;
  const subdomainCount = Math.max(0, hostParts.length - 2);
  const entropy = shannonEntropy(rawUrl);

  const cleanHost = hostname.startsWith('www.') ? hostname.slice(4) : hostname;
  const domainPart = cleanHost ? cleanHost.split('.')[0] : '';
  let brandImpersonationScore = 0.0;
  let typosquatCandidate = 0.0;
  if (!TOP_50_BRANDS.includes(domainPart) && hasIp === 0) {
    let minDist = 999;
    for (const brand of TOP_50_BRANDS) {
      const d = levenshtein(domainPart, brand);
      if (d < minDist) minDist = d;
    }
    brandImpersonationScore = minDist / Math.max(domainPart.length, 1);
    typosquatCandidate = minDist === 1 || minDist === 2 ? 1.0 : 0.0;
  }

  const tld = hostParts.length >= 2 ? hostParts[hostParts.length - 1] : '';
  const domainOnly = hostParts.length >= 2 ? hostParts[hostParts.length - 2] : hostname;
  const subdomainStr = hostParts.length > 2 ? hostParts.slice(0, -2).join(' ') : '';

  return {
    url_length: urlLength,
    num_dots: (rawUrl.match(/\./g) || []).length,
    num_hyphens: (rawUrl.match(/-/g) || []).length,
    num_slashes: (rawUrl.match(/\//g) || []).length,
    num_at: (rawUrl.match(/@/g) || []).length,
    num_digits: numDigits,
    num_special: rawUrl.replace(/[a-zA-Z0-9.\-/@?&=+%: _]/g, '').length,
    has_ip_address: hasIp,
    has_https: parsed.protocol === 'https:' ? 1.0 : 0.0,
    has_port: parsed.port ? 1.0 : 0.0,
    subdomain_count: subdomainCount,
    domain_length: hostname.length,
    path_length: pathname.length,
    query_param_count: (query.match(/=/g) || []).length,
    has_hex_encoding: HEX_ENC_RE.test(rawUrl) ? 1.0 : 0.0,
    entropy: Number(entropy.toFixed(4)),
    digit_ratio: Number((urlLength > 0 ? numDigits / urlLength : 0).toFixed(4)),
    url_depth: (pathname.match(/\//g) || []).length,
    brand_impersonation_score: Number(brandImpersonationScore.toFixed(4)),
    typosquat_candidate: typosquatCandidate,
    suspicious_keyword_count: BASE_ML_KEYWORDS.reduce((acc, kw) => acc + (lowerUrl.includes(kw) ? 1 : 0), 0),
    tld_encoded: COMMON_TLDS[tld] || 0,
    has_suspicious_tld: SUSPICIOUS_TLDS.has(tld) ? 1.0 : 0.0,
    has_login_path: LOGIN_KEYWORDS.some((kw) => lowerPath.includes(kw)) ? 1.0 : 0.0,
    domain_digit_ratio: Number(
      (domainOnly ? (domainOnly.match(/\d/g) || []).length / domainOnly.length : 0).toFixed(4),
    ),
    path_has_brand: TOP_50_BRANDS.some((b) => lowerPath.includes(b) && !domainOnly.includes(b)) ? 1.0 : 0.0,
    subdomain_is_brand: TOP_50_BRANDS.some((b) => subdomainStr.includes(b)) ? 1.0 : 0.0,
    has_redirect_param: REDIRECT_PARAMS.some((rp) => lowerQuery.includes(rp)) ? 1.0 : 0.0,
    num_subdomains_gt3: subdomainCount > 3 ? 1.0 : 0.0,
  };
}

function extractLexicalAnalysis(rawUrl) {
  const parsed = new URL(rawUrl);
  const hostname = (parsed.hostname || '').toLowerCase().replace(/\.+$/, '');
  const pathname = parsed.pathname || '';
  const query = parsed.search.startsWith('?') ? parsed.search.slice(1) : parsed.search;
  const lowerUrl = rawUrl.toLowerCase();

  const isIp = net.isIP(hostname.replace(/^\[|\]$/g, '')) !== 0;
  const cleanHost = hostname.startsWith('www.') ? hostname.slice(4) : hostname;
  const hostParts = isIp ? [] : cleanHost.split('.').filter(Boolean);
  const apexDomain = isIp
    ? cleanHost
    : hostParts.length >= 2
      ? hostParts.slice(-2).join('.')
      : cleanHost;
  const tld = isIp || hostParts.length < 2 ? '' : hostParts[hostParts.length - 1];
  const subdomainCount = isIp ? 0 : Math.max(0, hostParts.length - 2);
  const paramCount = query ? Array.from(new URLSearchParams(query).keys()).length : 0;

  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => lowerUrl.includes(kw));
  const isShortened = URL_SHORTENERS.has(apexDomain);

  const unusualHostnameReasons = [];
  if (isIp) unusualHostnameReasons.push('Numeric IP address used as hostname');
  if (subdomainCount >= 3) unusualHostnameReasons.push(`Deep subdomain chain (${subdomainCount} subdomains)`);
  if (hostname.includes('--') && !hostname.startsWith('xn--') && !hostname.includes('.xn--')) {
    unusualHostnameReasons.push('Consecutive hyphens in hostname');
  }
  if (hostname.includes('xn--')) unusualHostnameReasons.push('Punycode/IDN encoded hostname');
  const hostDigits = (hostname.match(/\d/g) || []).length;
  if (!isIp && hostname && hostDigits / hostname.length > 0.25) {
    unusualHostnameReasons.push('High digit ratio in hostname');
  }
  if (hostname.length > 40) {
    unusualHostnameReasons.push(`Unusually long hostname (${hostname.length} chars)`);
  }

  const suspiciousCharPatterns = [];
  if (rawUrl.includes('@')) suspiciousCharPatterns.push("Contains '@' authority separator");
  if (DOUBLE_ENC_RE.test(rawUrl)) suspiciousCharPatterns.push('Double percent-encoding sequence');
  else if (HEX_ENC_RE.test(rawUrl)) suspiciousCharPatterns.push('Percent-encoded characters');
  if (pathname.includes('//')) suspiciousCharPatterns.push("Repeated '//' inside URL path");
  const hyphenCount = (rawUrl.match(/-/g) || []).length;
  if (hyphenCount >= 4) suspiciousCharPatterns.push(`Excessive hyphens (${hyphenCount})`);
  if (/[^a-zA-Z0-9.\-/@?&=+%: _#]/.test(rawUrl)) {
    suspiciousCharPatterns.push('Uncommon special characters');
  }

  return {
    url_length: rawUrl.length,
    hostname_length: hostname.length,
    domain_length: apexDomain.length,
    apex_domain: apexDomain,
    tld,
    path_length: pathname.length,
    query_length: query.length,
    num_dots: (rawUrl.match(/\./g) || []).length,
    subdomain_count: subdomainCount,
    num_hyphens: hyphenCount,
    num_digits: (rawUrl.match(/\d/g) || []).length,
    num_special: rawUrl.replace(/[a-zA-Z0-9.\-/@?&=+%: _]/g, '').length,
    query_param_count: paramCount,
    suspicious_keywords: matchedKeywords,
    suspicious_keyword_count: matchedKeywords.length,
    has_ip_address: isIp,
    has_https: parsed.protocol === 'https:',
    is_shortened_url: isShortened,
    has_suspicious_tld: SUSPICIOUS_TLDS.has(tld),
    entropy: Number(shannonEntropy(rawUrl).toFixed(4)),
    digit_ratio: Number(((rawUrl.match(/\d/g) || []).length / Math.max(rawUrl.length, 1)).toFixed(4)),
    unusual_hostname_structure: unusualHostnameReasons.length > 0,
    unusual_hostname_reasons: unusualHostnameReasons,
    suspicious_char_patterns: suspiciousCharPatterns,
  };
}

// ── Explainable indicators & evidence-only risk score ─────────────────────────

function buildIndicatorsAndReasons(lexical, obf, typosquatMatches, cti, ageDays, isPrivate, isIdn) {
  const indicators = [];
  const reasons = [];

  if (isPrivate) {
    indicators.push({
      category: 'SSRF Protection',
      signal: 'Private or reserved host',
      value: 'External DNS/RDAP/CTI lookups skipped',
      severity: 'Warning',
    });
    reasons.push('Host points to a private, loopback, or reserved address; outbound lookups were blocked to prevent SSRF.');
  }
  if (obf.was_obfuscated) {
    const tech = (obf.techniques || []).join(', ') || 'encoded URL';
    indicators.push({
      category: 'Obfuscation',
      signal: 'URL obfuscation detected',
      value: tech,
      severity: 'High',
    });
    reasons.push(`URL uses obfuscation techniques (${tech}).`);
  }
  if (typosquatMatches.length > 0) {
    const brands = typosquatMatches.join(', ');
    indicators.push({
      category: 'Brand',
      signal: 'Typosquatting / combo-squatting match',
      value: brands,
      severity: 'High',
    });
    reasons.push(`Domain resembles known brand(s): ${brands}.`);
  }
  if (lexical.has_ip_address) {
    indicators.push({
      category: 'Hostname',
      signal: 'Raw IP address hostname',
      value: 'Numeric IP literal instead of domain',
      severity: 'High',
    });
    reasons.push('Hostname is an IP address rather than a registered domain name.');
  }
  if (isIdn) {
    indicators.push({
      category: 'Hostname',
      signal: 'Internationalised domain name (IDN)',
      value: 'Contains punycode / non-ASCII labels',
      severity: 'Moderate',
    });
    reasons.push('Domain uses internationalised/punycode labels; verify against homograph impersonation.');
  }
  if (lexical.is_shortened_url) {
    indicators.push({
      category: 'Structure',
      signal: 'URL shortening service',
      value: lexical.apex_domain || 'Known shortener',
      severity: 'Moderate',
    });
    reasons.push('URL uses a shortening service that masks the true destination.');
  }
  if (lexical.has_suspicious_tld) {
    indicators.push({
      category: 'Domain',
      signal: 'High-abuse TLD',
      value: `.${lexical.tld}`,
      severity: 'Elevated',
    });
    reasons.push(`Top-level domain .${lexical.tld} is commonly abused in phishing campaigns.`);
  }
  if (!lexical.has_https) {
    indicators.push({
      category: 'Protocol',
      signal: 'Missing HTTPS',
      value: 'Unencrypted HTTP scheme',
      severity: 'Moderate',
    });
    reasons.push('URL does not use HTTPS encryption.');
  }
  if (lexical.suspicious_keywords.length > 0) {
    const kws = lexical.suspicious_keywords.join(', ');
    indicators.push({
      category: 'Lexical',
      signal: 'Suspicious keywords',
      value: kws,
      severity: lexical.suspicious_keywords.length >= 2 ? 'Elevated' : 'Moderate',
    });
    reasons.push(`URL contains credential or urgency keyword(s): ${kws}.`);
  }
  for (const reason of lexical.unusual_hostname_reasons) {
    if (!reason.includes('IP address') && !reason.includes('Punycode')) {
      indicators.push({
        category: 'Hostname',
        signal: 'Unusual hostname structure',
        value: reason,
        severity: 'Moderate',
      });
      reasons.push(`${reason}.`);
    }
  }
  for (const pattern of lexical.suspicious_char_patterns) {
    indicators.push({
      category: 'Lexical',
      signal: 'Suspicious character pattern',
      value: pattern,
      severity: pattern.includes('@') || pattern.includes('Double') ? 'Elevated' : 'Moderate',
    });
    reasons.push(`${pattern}.`);
  }
  if ((cti?.virustotal?.malicious || 0) > 0) {
    const count = cti.virustotal.malicious;
    indicators.push({
      category: 'CTI',
      signal: 'VirusTotal malicious detection',
      value: `${count} engine(s)`,
      severity: 'Critical',
    });
    reasons.push(`VirusTotal reported ${count} malicious engine detection(s).`);
  }
  if (cti?.urlhaus?.query_status === 'is_listed') {
    indicators.push({
      category: 'CTI',
      signal: 'URLHaus listing',
      value: cti.urlhaus.threat || 'Listed',
      severity: 'Critical',
    });
    reasons.push('URL is listed in abuse.ch URLHaus.');
  }
  if (typeof ageDays === 'number' && ageDays <= 90) {
    indicators.push({
      category: 'WHOIS',
      signal: 'Recently registered domain',
      value: `${ageDays} days old`,
      severity: 'Elevated',
    });
    reasons.push(`Domain was registered only ${ageDays} day(s) ago.`);
  }

  if (reasons.length === 0) {
    reasons.push('No elevated lexical, structural, or impersonation indicators were detected.');
  }

  return { indicators, reasons };
}

function computeEvidenceRiskScore(cti, ageDays, typosquatMatches) {
  let ctiHit = 0.0;
  const vtMalicious = cti?.virustotal?.malicious;
  if (typeof vtMalicious === 'number' && vtMalicious > 0) {
    ctiHit = Math.min(vtMalicious / 10.0, 1.0);
  }
  if (cti?.urlhaus?.url_status === 'online') ctiHit = Math.max(ctiHit, 0.9);
  if (cti?.urlhaus?.query_status === 'is_listed') ctiHit = Math.max(ctiHit, 0.7);

  let agePenalty = 0.0;
  if (typeof ageDays === 'number') {
    if (ageDays <= 30) agePenalty = 1.0;
    else if (ageDays <= 90) agePenalty = 0.8;
    else if (ageDays <= 180) agePenalty = 0.5;
    else if (ageDays <= 365) agePenalty = 0.2;
  }

  const typosquatHit = typosquatMatches.length > 0 ? 1.0 : 0.0;
  // ML component is strictly 0.0 when no trained model artifact is loaded (no invented probability)
  const score = ctiHit * 0.3 + agePenalty * 0.1 + typosquatHit * 0.1;
  return Number(Math.min(Math.max(score, 0.0), 1.0).toFixed(4));
}

// ── External CTI, RDAP & DNS lookups (skipped for private/reserved hosts) ─────

async function checkVirusTotal(targetUrl) {
  if (!VIRUSTOTAL_API_KEY) return { status: 'no_api_key' };
  const urlId = Buffer.from(targetUrl).toString('base64url').replace(/=+$/, '');
  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      headers: { 'x-apikey': VIRUSTOTAL_API_KEY },
      signal: AbortSignal.timeout(VT_TIMEOUT_MS),
    });
    if (res.ok) {
      const data = await res.json();
      const attrs = data?.data?.attributes || {};
      const stats = attrs.last_analysis_stats || {};
      return {
        malicious: stats.malicious || 0,
        suspicious: stats.suspicious || 0,
        harmless: stats.harmless || 0,
        undetected: stats.undetected || 0,
        reputation: attrs.reputation || 0,
        status: 'ok',
      };
    }
    return { status: `http_${res.status}` };
  } catch (err) {
    return { status: err?.name === 'TimeoutError' ? 'timeout' : 'error' };
  }
}

async function checkUrlhaus(targetUrl) {
  if (!URLHAUS_AUTH_KEY) return { status: 'no_auth_key' };
  try {
    const body = new URLSearchParams({ url: targetUrl });
    const res = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Auth-Key': URLHAUS_AUTH_KEY,
      },
      body: body.toString(),
      signal: AbortSignal.timeout(UH_TIMEOUT_MS),
    });
    if (res.ok) {
      const data = await res.json();
      return {
        query_status: data.query_status,
        threat: data.threat,
        url_status: data.url_status,
        date_added: data.date_added,
        tags: Array.isArray(data.tags) ? data.tags : [],
        status: 'ok',
      };
    }
    return { status: `http_${res.status}` };
  } catch (err) {
    return { status: err?.name === 'TimeoutError' ? 'timeout' : 'error' };
  }
}

const IANA_RDAP_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const RDAP_BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;
let rdapBootstrapCache = null;

function apexDomainFromHost(host) {
  const clean = String(host || '').trim().toLowerCase().replace(/\.$/, '');
  const stripped = clean.startsWith('www.') ? clean.slice(4) : clean;
  if (!stripped || net.isIP(stripped.replace(/^\[|\]$/g, ''))) return stripped;
  const parts = stripped.split('.');
  return parts.length >= 2 ? parts.slice(-2).join('.') : stripped;
}

function emptyWhoisResult(domain, status, error = null, source = null, elapsedMs = 0) {
  return {
    queried_domain: domain,
    status,
    source,
    error,
    registrar: null,
    creation_date: null,
    expiry_date: null,
    age_days: null,
    registrant_country: null,
    registration_status: [],
    name_servers: [],
    lookup_time_ms: Number(elapsedMs.toFixed(2)),
    cached: false,
  };
}

function emptyDnsResult(domain, status, error = null, elapsedMs = 0) {
  return {
    queried_domain: domain,
    status,
    error,
    a_records: [],
    aaaa_records: [],
    mx_records: [],
    ns_records: [],
    txt_records: [],
    has_spf: false,
    has_dmarc: false,
    dmarc_record: null,
    record_statuses: { A: status, AAAA: status, MX: status, NS: status, TXT: status, DMARC: status },
    errors: error ? { A: error, AAAA: error, MX: error, NS: error, TXT: error, DMARC: error } : {},
    lookup_time_ms: Number(elapsedMs.toFixed(2)),
    cached: false,
  };
}

async function fetchSafeRdapJson(targetUrl, timeoutMs) {
  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return { status: 0, data: null, error: 'Invalid RDAP endpoint URL.' };
  }
  if (parsed.protocol !== 'https:' || isPrivateOrReservedHost(parsed.hostname)) {
    return { status: 0, data: null, error: 'Blocked unsafe RDAP endpoint URL.' };
  }
  try {
    const res = await fetch(targetUrl, {
      headers: {
        Accept: 'application/rdap+json, application/json',
        'User-Agent': 'ThreatLens/1.0 (+domain-intelligence)',
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      return { status: res.status, data: null, error: `RDAP server returned HTTP ${res.status}.` };
    }
    const data = await res.json();
    return { status: res.status, data, error: null };
  } catch (err) {
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') {
      return { status: 0, data: null, error: `WHOIS/RDAP request timed out after ${timeoutMs}ms.`, timeout: true };
    }
    return { status: 0, data: null, error: 'RDAP network lookup failed.' };
  }
}

async function loadIanaRdapBootstrap() {
  if (rdapBootstrapCache && Date.now() < rdapBootstrapCache.expiresAt) {
    return rdapBootstrapCache.map;
  }
  const { status, data } = await fetchSafeRdapJson(IANA_RDAP_BOOTSTRAP_URL, RDAP_TIMEOUT_MS);
  const map = new Map();
  if (status === 200 && Array.isArray(data?.services)) {
    for (const entry of data.services) {
      if (!Array.isArray(entry) || entry.length < 2) continue;
      const [tlds, urls] = entry;
      if (!Array.isArray(tlds) || !Array.isArray(urls)) continue;
      const httpsUrl = urls.find((u) => typeof u === 'string' && u.startsWith('https://'));
      if (!httpsUrl) continue;
      for (const tld of tlds) {
        if (typeof tld === 'string' && tld.trim()) {
          map.set(tld.trim().toLowerCase(), httpsUrl.endsWith('/') ? httpsUrl : `${httpsUrl}/`);
        }
      }
    }
  }
  if (map.size > 0) {
    rdapBootstrapCache = { map, expiresAt: Date.now() + RDAP_BOOTSTRAP_TTL_MS };
  }
  return map;
}

async function getWhoisViaRdap(domain) {
  const apex = apexDomainFromHost(domain);
  if (!apex || net.isIP(apex.replace(/^\[|\]$/g, ''))) {
    return emptyWhoisResult(apex, 'skipped_ip_literal', 'WHOIS/RDAP domain lookup skipped for IP address literal.');
  }
  if (isPrivateOrReservedHost(apex)) {
    return emptyWhoisResult(apex, 'skipped_private_host', 'WHOIS/RDAP lookup blocked for private or reserved host.');
  }
  if (!SAFE_DOMAIN_RE.test(apex)) {
    return emptyWhoisResult(apex, 'invalid_domain', 'Domain format is not eligible for WHOIS/RDAP lookup.');
  }

  const cached = getCached(rdapCache, apex);
  if (cached) return { ...cached, cached: true };

  const startMs = performance.now();
  const tld = apex.split('.').pop()?.toLowerCase() || '';
  const bootstrap = await loadIanaRdapBootstrap();
  const baseUrl = bootstrap.get(tld);
  if (!baseUrl) {
    return emptyWhoisResult(
      apex,
      'unavailable',
      `No authoritative IANA RDAP server listed for .${tld}.`,
      'iana_rdap_bootstrap',
      performance.now() - startMs,
    );
  }

  let sourceHost = 'unknown';
  try {
    sourceHost = new URL(baseUrl).hostname;
  } catch {
    sourceHost = 'unknown';
  }
  const source = `rdap:${sourceHost}`;
  const { status, data, error, timeout } = await fetchSafeRdapJson(
    `${baseUrl}domain/${encodeURIComponent(apex)}`,
    RDAP_TIMEOUT_MS,
  );
  const elapsedMs = performance.now() - startMs;

  if (status === 404) {
    const nf = emptyWhoisResult(
      apex,
      'not_found',
      'Domain registration record not found in authoritative RDAP server.',
      source,
      elapsedMs,
    );
    setCached(rdapCache, apex, nf);
    return nf;
  }
  if (timeout) {
    return emptyWhoisResult(apex, 'timeout', error, source, elapsedMs);
  }
  if (status !== 200 || !data || typeof data !== 'object') {
    return emptyWhoisResult(
      apex,
      'unavailable',
      error || 'WHOIS/RDAP data could not be retrieved.',
      source,
      elapsedMs,
    );
  }

  const events = Array.isArray(data.events) ? data.events : [];
  const creationDate = events.find((e) => e.eventAction === 'registration')?.eventDate || null;
  const expiryDate = events.find((e) => e.eventAction === 'expiration')?.eventDate || null;

  let ageDays = null;
  if (creationDate) {
    const ts = Date.parse(creationDate);
    if (!Number.isNaN(ts)) ageDays = Math.max(0, Math.floor((Date.now() - ts) / 86400000));
  }

  let registrar = null;
  let registrantCountry = null;
  if (Array.isArray(data.entities)) {
    for (const ent of data.entities) {
      const roles = Array.isArray(ent?.roles) ? ent.roles : [];
      const vcard = ent?.vcardArray?.[1];
      if (!Array.isArray(vcard)) continue;
      if (roles.includes('registrar') && !registrar) {
        const fnField = vcard.find((f) => f?.[0] === 'fn');
        if (fnField?.[3]) registrar = String(fnField[3]).trim();
      }
      if (roles.includes('registrant') && !registrantCountry) {
        const adrField = vcard.find((f) => f?.[0] === 'adr');
        if (Array.isArray(adrField?.[3]) && adrField[3][6]) {
          registrantCountry = String(adrField[3][6]).trim() || null;
        }
      }
    }
  }

  const registrationStatus = Array.isArray(data.status)
    ? Array.from(new Set(data.status.map((s) => String(s).trim()).filter(Boolean)))
    : [];
  const nameServers = Array.isArray(data.nameservers)
    ? Array.from(
        new Set(
          data.nameservers
            .map((ns) => String(ns?.ldhName || '').trim().toLowerCase().replace(/\.$/, ''))
            .filter(Boolean),
        ),
      )
    : [];

  const result = {
    queried_domain: apex,
    status: 'ok',
    source,
    error: null,
    registrar,
    creation_date: creationDate,
    expiry_date: expiryDate,
    age_days: ageDays,
    registrant_country: registrantCountry,
    registration_status: registrationStatus,
    name_servers: nameServers,
    lookup_time_ms: Number(elapsedMs.toFixed(2)),
    cached: false,
  };
  setCached(rdapCache, apex, result);
  return result;
}

function withTimeout(promise, ms) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })), ms);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}

function classifyDnsError(err, qtype) {
  const code = err?.code || '';
  if (code === 'ETIMEDOUT' || code === 'TIMEOUT' || err?.message === 'timeout') {
    return { status: 'timeout', error: `${qtype} query timed out after ${DNS_TIMEOUT_MS}ms.` };
  }
  if (code === 'ENOTFOUND' || code === 'NXDOMAIN') {
    return { status: 'not_found', error: `Domain does not exist (${code}).` };
  }
  if (code === 'ENODATA' || code === 'ESERVFAIL') {
    return code === 'ENODATA'
      ? { status: 'no_records', error: null }
      : { status: 'error', error: `${qtype} lookup returned server failure (${code}).` };
  }
  return { status: 'error', error: `${qtype} lookup failed${code ? ` (${code})` : ''}.` };
}

async function getDns(domain) {
  const target = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
  if (!target || net.isIP(target.replace(/^\[|\]$/g, ''))) {
    return emptyDnsResult(target, 'skipped_ip_literal', 'DNS domain lookup skipped for IP address literal.');
  }
  if (isPrivateOrReservedHost(target)) {
    return emptyDnsResult(target, 'skipped_private_host', 'DNS lookup blocked for private or reserved host.');
  }
  if (!SAFE_DOMAIN_RE.test(target)) {
    return emptyDnsResult(target, 'invalid_domain', 'Domain format is not eligible for DNS lookup.');
  }

  const cached = getCached(dnsCache, target);
  if (cached) return { ...cached, cached: true };

  const startMs = performance.now();
  const recordStatuses = {};
  const errors = {};

  const query = async (key, qtype, fn) => {
    try {
      const vals = await withTimeout(fn(), DNS_TIMEOUT_MS);
      recordStatuses[key] = vals.length > 0 ? 'ok' : 'no_records';
      return vals;
    } catch (err) {
      const classified = classifyDnsError(err, qtype);
      recordStatuses[key] = classified.status;
      if (classified.error) errors[key] = classified.error;
      return [];
    }
  };

  const [aRecords, aaaaRecords, mxRaw, nsRecords, txtRaw, dmarcRaw] = await Promise.all([
    query('A', 'A', () => dns.resolve4(target)),
    query('AAAA', 'AAAA', () => dns.resolve6(target)),
    query('MX', 'MX', () => dns.resolveMx(target)),
    query('NS', 'NS', () => dns.resolveNs(target)),
    query('TXT', 'TXT', () => dns.resolveTxt(target)),
    query('DMARC', 'TXT', () => dns.resolveTxt(`_dmarc.${target}`)),
  ]);

  const mxRecords = mxRaw.map((m) => `${m.priority} ${m.exchange}`);
  const txtRecords = txtRaw.map((parts) => parts.join(''));
  const dmarcFlat = dmarcRaw.map((parts) => parts.join(''));
  const hasSpf = txtRecords.some((t) => t.toLowerCase().includes('v=spf1'));
  const dmarcRecord = dmarcFlat.find((t) => t.toLowerCase().includes('v=dmarc1')) || null;
  const hasDmarc = Boolean(dmarcRecord);

  const statuses = new Set(Object.values(recordStatuses));
  let overallStatus = 'no_records';
  if (statuses.has('ok')) {
    overallStatus = statuses.has('timeout') || statuses.has('error') ? 'partial' : 'ok';
  } else if (statuses.has('not_found')) {
    overallStatus = 'not_found';
  } else if (statuses.has('timeout')) {
    overallStatus = 'timeout';
  } else if (statuses.has('error')) {
    overallStatus = 'error';
  }

  let overallError = null;
  if (overallStatus === 'not_found') {
    overallError = `Domain ${target} did not resolve (NXDOMAIN / ENOTFOUND).`;
  } else if (overallStatus === 'timeout') {
    overallError = `DNS lookup timed out after ${DNS_TIMEOUT_MS}ms.`;
  } else if ((overallStatus === 'error' || overallStatus === 'partial') && Object.keys(errors).length > 0) {
    overallError = Object.entries(errors)
      .map(([k, v]) => `${k}: ${v}`)
      .join('; ');
  }

  const result = {
    queried_domain: target,
    status: overallStatus,
    error: overallError,
    a_records: aRecords,
    aaaa_records: aaaaRecords,
    mx_records: mxRecords,
    ns_records: nsRecords,
    txt_records: txtRecords,
    has_spf: hasSpf,
    has_dmarc: hasDmarc,
    dmarc_record: dmarcRecord,
    record_statuses: recordStatuses,
    errors,
    lookup_time_ms: Number((performance.now() - startMs).toFixed(2)),
    cached: false,
  };
  if (['ok', 'not_found', 'no_records'].includes(overallStatus)) {
    setCached(dnsCache, target, result);
  }
  return result;
}

// ── Domain validation & correlation-aware risk analysis ───────────────────────

const DOMAIN_GROUP_CAPS = {
  domain_age: 0.15,
  dns_resolution: 0.12,
  dns_mail_auth: 0.04,
  dns_config: 0.15,
  brand_structure: 0.20,
  whois_availability: 0.0,
};

function validateDomainInput(rawInput) {
  const validated = validateAndNormalizeUrl(rawInput);
  const hostname = validated.hostname;
  const isIp = Boolean(validated.is_ip);
  const parts = isIp ? [] : hostname.split('.');
  const apexDomain = isIp ? hostname : parts.length >= 2 ? parts.slice(-2).join('.') : hostname;
  const tld = isIp || parts.length < 2 ? '' : parts[parts.length - 1];
  const subdomainCount = isIp ? 0 : Math.max(0, parts.length - 2);
  return {
    submitted_input: validated.submitted_url,
    domain: hostname,
    unicode_domain: validated.unicode_hostname,
    apex_domain: apexDomain,
    tld,
    subdomain_count: subdomainCount,
    is_idn: Boolean(validated.is_idn),
    is_ip: isIp,
    is_private_or_reserved: Boolean(validated.is_private_or_reserved),
  };
}

function analyzeDomainRisk(domainMeta, dnsInfo, whoisInfo, mlLayer = null) {
  const domain = domainMeta.domain;
  const apex = domainMeta.apex_domain;
  const tld = domainMeta.tld;
  const isPrivate = Boolean(domainMeta.is_private_or_reserved);
  const isIp = Boolean(domainMeta.is_ip);
  const isIdn = Boolean(domainMeta.is_idn);

  const indicators = [];
  const groupRaw = {};
  for (const g of Object.keys(DOMAIN_GROUP_CAPS)) groupRaw[g] = 0;

  const addIndicator = (layer, category, signal, value, severity, correlationGroup, rawWeight, explanation) => {
    groupRaw[correlationGroup] = (groupRaw[correlationGroup] || 0) + rawWeight;
    indicators.push({
      layer,
      category,
      signal,
      value,
      severity,
      correlation_group: correlationGroup,
      raw_weight: Number(rawWeight.toFixed(4)),
      explanation,
    });
  };

  let typosquatMatches = [];
  if (!isIp && !isPrivate) {
    const cleanApex = apex.startsWith('www.') ? apex.slice(4) : apex;
    typosquatMatches = detectTyposquatting(domainPartOnly(cleanApex));
  }

  if (typosquatMatches.length > 0) {
    addIndicator(
      'lexical',
      'Brand Impersonation',
      'Typosquatting / combo-squatting match',
      typosquatMatches.join(', '),
      'High',
      'brand_structure',
      0.14,
      'Domain label closely resembles a known high-value brand name.',
    );
  }
  if (tld && SUSPICIOUS_TLDS.has(tld)) {
    addIndicator(
      'lexical',
      'Domain Structure',
      'High-abuse TLD',
      `.${tld}`,
      'Moderate',
      'brand_structure',
      0.06,
      'This TLD is statistically over-represented in phishing feeds; not malicious on its own.',
    );
  }
  if (isIdn) {
    addIndicator(
      'lexical',
      'Domain Structure',
      'Internationalised domain name (IDN)',
      `${domain} (${domainMeta.unicode_domain || domain})`,
      'Moderate',
      'brand_structure',
      0.05,
      'Punycode/non-ASCII labels can legitimately represent local languages or be abused for lookalike spoofing.',
    );
  }
  if (isIp) {
    addIndicator(
      'lexical',
      'Domain Structure',
      'Raw IP address literal',
      domain,
      'Elevated',
      'brand_structure',
      0.08,
      'Numeric IP hostnames bypass domain registration metadata and are unusual for standard websites.',
    );
  }
  if (domainMeta.subdomain_count >= 3) {
    addIndicator(
      'lexical',
      'Domain Structure',
      'Deep subdomain hierarchy',
      `${domainMeta.subdomain_count} subdomain level(s)`,
      'Moderate',
      'brand_structure',
      0.04,
      'Excessive subdomain nesting can obscure the true registrable apex domain.',
    );
  }

  const whoisStatus = whoisInfo?.status || 'unavailable';
  const ageDays = whoisInfo?.age_days;
  if (isPrivate) {
    addIndicator(
      'enrichment',
      'SSRF Protection',
      'Private or reserved host blocked',
      domain,
      'Info',
      'whois_availability',
      0.0,
      'External DNS and WHOIS/RDAP lookups were skipped because the host targets a private, loopback, or reserved address.',
    );
  } else if (whoisStatus === 'ok' && typeof ageDays === 'number') {
    if (ageDays <= 30) {
      addIndicator(
        'enrichment',
        'WHOIS / RDAP',
        'Newly registered domain',
        `${ageDays} day(s) old`,
        'Elevated',
        'domain_age',
        0.15,
        'Domains registered within the last 30 days carry higher uncertainty until reputation is established.',
      );
    } else if (ageDays <= 90) {
      addIndicator(
        'enrichment',
        'WHOIS / RDAP',
        'Recently registered domain',
        `${ageDays} day(s) old`,
        'Moderate',
        'domain_age',
        0.1,
        'Domain is under 90 days old; corroborate with lexical and threat-feed evidence.',
      );
    } else if (ageDays <= 365) {
      addIndicator(
        'enrichment',
        'WHOIS / RDAP',
        'Young domain (< 1 year)',
        `${ageDays} day(s) old`,
        'Low',
        'domain_age',
        0.04,
        'Domain has less than one year of registration history.',
      );
    }
  } else if (!isIp) {
    addIndicator(
      'enrichment',
      'WHOIS / RDAP',
      'Registration information unavailable',
      whoisStatus,
      'Info',
      'whois_availability',
      0.0,
      whoisInfo?.error || 'WHOIS/RDAP registration details could not be retrieved; absence of data is inconclusive and adds no penalty.',
    );
  }

  const dnsStatus = dnsInfo?.status || 'unavailable';
  const aRecords = dnsInfo?.a_records || [];
  const aaaaRecords = dnsInfo?.aaaa_records || [];
  const mxRecords = dnsInfo?.mx_records || [];
  const nsRecords = dnsInfo?.ns_records || [];
  const hasSpf = Boolean(dnsInfo?.has_spf);
  const hasDmarc = Boolean(dnsInfo?.has_dmarc);

  if (!isPrivate && !isIp) {
    if (dnsStatus === 'not_found') {
      addIndicator(
        'enrichment',
        'DNS Resolution',
        'Domain does not resolve (NXDOMAIN)',
        'No DNS zone returned',
        'Moderate',
        'dns_resolution',
        0.08,
        'The domain does not currently exist in DNS (parked, lapsed, or invalid hostname).',
      );
    } else if (['ok', 'partial', 'no_records'].includes(dnsStatus) && aRecords.length === 0 && aaaaRecords.length === 0) {
      addIndicator(
        'enrichment',
        'DNS Resolution',
        'Missing A and AAAA records',
        'No IPv4 or IPv6 host records',
        'Low',
        'dns_resolution',
        0.05,
        'No web-address records (A/AAAA) were returned; the domain may not host active web services.',
      );
    }

    const privateResolved = [...aRecords, ...aaaaRecords].filter((ip) => isPrivateOrReservedHost(String(ip)));
    if (privateResolved.length > 0) {
      addIndicator(
        'enrichment',
        'DNS Configuration',
        'Resolves to private/reserved IP',
        privateResolved.slice(0, 4).join(', '),
        'High',
        'dns_config',
        0.15,
        'Public domain resolves to a non-public address range (possible split-horizon DNS or DNS rebinding risk).',
      );
    }

    if (nsRecords.length === 1) {
      addIndicator(
        'enrichment',
        'DNS Configuration',
        'Single authoritative nameserver',
        nsRecords[0],
        'Low',
        'dns_config',
        0.03,
        'Standard resilient domains typically configure two or more authoritative nameservers.',
      );
    }
    if (aRecords.length >= 8) {
      addIndicator(
        'enrichment',
        'DNS Configuration',
        'Unusually high IPv4 record count',
        `${aRecords.length} A records`,
        'Low',
        'dns_config',
        0.03,
        'Large A-record pools occur on major CDNs as well as rotating fast-flux infrastructure.',
      );
    }

    if (dnsStatus === 'ok' || dnsStatus === 'partial') {
      if (mxRecords.length === 0) {
        addIndicator(
          'enrichment',
          'DNS Mail & Auth',
          'No MX mail records',
          'Not configured',
          'Info',
          'dns_mail_auth',
          0.01,
          'Domains without email often omit MX records; contextual only and capped inside dns_mail_auth.',
        );
      }
      if (!hasSpf) {
        addIndicator(
          'enrichment',
          'DNS Mail & Auth',
          'Missing SPF record',
          'No v=spf1 TXT record',
          'Info',
          'dns_mail_auth',
          0.015,
          'SPF helps prevent sender spoofing; correlated with DMARC/MX and capped to avoid double-counting.',
        );
      }
      if (!hasDmarc) {
        addIndicator(
          'enrichment',
          'DNS Mail & Auth',
          'Missing DMARC record',
          'No _dmarc v=DMARC1 TXT record',
          'Info',
          'dns_mail_auth',
          0.015,
          'DMARC is recommended for email authentication; correlated with SPF/MX and capped to avoid double-counting.',
        );
      }
    }
  }

  const presentGroups = new Set(indicators.map((i) => i.correlation_group));
  const contributionBreakdown = [];
  let cappedTotal = 0;
  for (const [group, cap] of Object.entries(DOMAIN_GROUP_CAPS)) {
    const raw = Number((groupRaw[group] || 0).toFixed(4));
    const applied = Number(Math.min(raw, cap).toFixed(4));
    cappedTotal += applied;
    if (raw > 0 || presentGroups.has(group) || group === 'domain_age' || group === 'dns_config') {
      contributionBreakdown.push({
        group,
        raw_sum: raw,
        cap,
        applied_contribution: applied,
        capped: raw > cap,
      });
    }
  }

  const enrichmentScore = Number(Math.min(Math.max(cappedTotal, 0), 1).toFixed(4));
  const elevated = indicators.filter((i) => ['Moderate', 'Elevated', 'High', 'Critical'].includes(i.severity));
  const distinctElevatedGroups = new Set(elevated.map((i) => i.correlation_group));

  let assessment;
  let assessmentSummary;
  if (isPrivate) {
    assessment = 'ssrf_blocked';
    assessmentSummary = 'External enrichment skipped because the host targets a private, loopback, or reserved network.';
  } else if (distinctElevatedGroups.size === 0) {
    if (whoisStatus !== 'ok' && !['ok', 'partial'].includes(dnsStatus)) {
      assessment = 'insufficient_evidence';
      assessmentSummary = 'Insufficient DNS/WHOIS telemetry to assess domain risk; no structural red flags observed.';
    } else {
      assessment = 'low_risk_signals';
      assessmentSummary = 'No elevated structural, DNS, or registration risk indicators observed.';
    }
  } else if (distinctElevatedGroups.size === 1) {
    assessment = 'single_indicator_inconclusive';
    assessmentSummary =
      'One indicator group was triggered. Per ThreatLens policy, a domain is never classified as malicious from a single indicator alone.';
  } else if (enrichmentScore >= 0.3) {
    assessment = 'elevated_risk_indicators';
    assessmentSummary = `${distinctElevatedGroups.size} independent indicator groups elevated. Corroborate with ML classification and threat feeds.`;
  } else {
    assessment = 'mixed_indicators';
    assessmentSummary = `${distinctElevatedGroups.size} independent indicator groups observed with modest combined weight.`;
  }

  return {
    assessment,
    assessment_summary: assessmentSummary,
    single_indicator_verdict_prevented: true,
    distinct_elevated_groups: distinctElevatedGroups.size,
    domain_enrichment_score: enrichmentScore,
    bayesian_status: 'not_calibrated',
    bayesian_note: 'Empirical Bayesian posterior requires calibrated priors P(Y) and likelihoods P(X|Y) from a labeled training run.',
    typosquat_matches: typosquatMatches,
    indicators,
    contribution_breakdown: contributionBreakdown,
    layers: {
      lexical_layer: {
        indicator_count: indicators.filter((i) => i.layer === 'lexical').length,
        indicators: indicators.filter((i) => i.layer === 'lexical'),
      },
      ml_layer: mlLayer || {
        prediction_available: false,
        label: 'unknown',
        confidence: null,
        status: 'No trained ML model artifact loaded; enrichment runs independently.',
      },
      enrichment_layer: {
        indicator_count: indicators.filter((i) => i.layer === 'enrichment').length,
        indicators: indicators.filter((i) => i.layer === 'enrichment'),
      },
    },
  };
}

// ── Express app ───────────────────────────────────────────────────────────────

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  next();
});

app.use(express.json({ limit: '64kb' }));

app.use((err, _req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ detail: 'Malformed JSON request body.' });
  }
  return next(err);
});

const api = express.Router();

api.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    ml_ready: false,
    mode: 'model_unavailable',
    virustotal_configured: Boolean(VIRUSTOTAL_API_KEY),
    urlhaus_configured: Boolean(URLHAUS_AUTH_KEY),
    timestamp: new Date().toISOString(),
  });
});

api.post('/analyze', async (req, res) => {
  const clientIp = req.ip || 'unknown';
  if (isRateLimited(clientIp)) {
    return res.status(429).json({ detail: 'Rate limit exceeded. Please wait before scanning again.' });
  }

  let validated;
  try {
    validated = validateAndNormalizeUrl(req.body?.url);
  } catch (err) {
    return res.status(400).json({ detail: err?.message || 'Invalid URL.' });
  }

  const normalizedUrl = validated.normalized_url;
  const isPrivate = validated.is_private_or_reserved;
  const obf = decodeUrl(normalizedUrl);
  const decodedUrl = obf.decoded;
  const domain = extractDomain(decodedUrl);
  const domainPart = domainPartOnly(domain);

  let ctiRaw;
  let whoisRaw;
  let dnsRaw;

  const apexDomain = apexDomainFromHost(domain);

  if (isPrivate) {
    ctiRaw = {
      virustotal: { status: 'skipped_private_host' },
      urlhaus: { status: 'skipped_private_host' },
    };
    whoisRaw = emptyWhoisResult(apexDomain, 'skipped_private_host', 'WHOIS/RDAP lookup blocked for private or reserved host.');
    dnsRaw = emptyDnsResult(domain, 'skipped_private_host', 'DNS lookup blocked for private or reserved host.');
  } else {
    const [virustotal, urlhaus, whois, dnsResult] = await Promise.all([
      checkVirusTotal(decodedUrl),
      checkUrlhaus(decodedUrl),
      getWhoisViaRdap(apexDomain),
      getDns(domain),
    ]);
    ctiRaw = { virustotal, urlhaus };
    whoisRaw = whois;
    dnsRaw = dnsResult;
  }

  const ageDays = typeof whoisRaw.age_days === 'number' ? whoisRaw.age_days : null;
  const typosquatMatches = validated.is_ip ? [] : detectTyposquatting(domainPart);
  const features = extractFeatures(decodedUrl);
  const lexicalFeatures = extractLexicalAnalysis(decodedUrl);

  const riskScore = computeEvidenceRiskScore(ctiRaw, ageDays, typosquatMatches);
  const { indicators, reasons } = buildIndicatorsAndReasons(
    lexicalFeatures,
    obf,
    typosquatMatches,
    ctiRaw,
    ageDays,
    isPrivate,
    validated.is_idn,
  );
  const domainMeta = validateDomainInput(decodedUrl);
  const domainIntelligence = analyzeDomainRisk(domainMeta, dnsRaw, whoisRaw, {
    prediction_available: false,
    label: 'unknown',
    confidence: null,
    status: 'No trained ML model artifact (ml/artifacts/model.pkl) is loaded in this Node.js runtime.',
  });

  const result = {
    id: crypto.randomUUID(),
    url: validated.submitted_url,
    submitted_url: validated.submitted_url,
    normalized_url: normalizedUrl,
    decoded_url: decodedUrl,
    scheme_added: validated.scheme_added,
    is_idn: validated.is_idn,
    is_private_or_reserved: isPrivate,
    label: 'unknown',
    mode: 'model_unavailable',
    prediction_available: false,
    prediction_status: 'No trained ML model artifact (ml/artifacts/model.pkl) is loaded in this Node.js runtime.',
    confidence: null,
    risk_score: riskScore,
    is_obfuscated: obf.was_obfuscated,
    obfuscation_techniques: obf.techniques,
    features,
    lexical_features: lexicalFeatures,
    indicators,
    reasons,
    cti: {
      virustotal: ctiRaw.virustotal || {},
      urlhaus: ctiRaw.urlhaus || {},
    },
    whois_info: {
      registrar: whoisRaw.registrar ?? null,
      creation_date: whoisRaw.creation_date ?? null,
      expiry_date: whoisRaw.expiry_date ?? null,
      age_days: ageDays,
      registrant_country: whoisRaw.registrant_country ?? null,
      registration_status: whoisRaw.registration_status || [],
      name_servers: whoisRaw.name_servers || [],
      source: whoisRaw.source ?? null,
      status: whoisRaw.status || 'unavailable',
      error: whoisRaw.error ?? null,
    },
    dns_info: {
      a_records: dnsRaw.a_records || [],
      aaaa_records: dnsRaw.aaaa_records || [],
      mx_records: dnsRaw.mx_records || [],
      ns_records: dnsRaw.ns_records || [],
      txt_records: dnsRaw.txt_records || [],
      has_spf: Boolean(dnsRaw.has_spf),
      has_dmarc: Boolean(dnsRaw.has_dmarc),
      dmarc_record: dnsRaw.dmarc_record ?? null,
      status: dnsRaw.status || 'unavailable',
      error: dnsRaw.error ?? null,
      record_statuses: dnsRaw.record_statuses || {},
      errors: dnsRaw.errors || {},
    },
    typosquat_matches: typosquatMatches,
    domain_intelligence: domainIntelligence,
    timestamp: new Date().toISOString(),
  };

  pushHistory(result);
  return res.json(result);
});

// ── Stage 7: Domain Intelligence Endpoints ────────────────────────────────────

async function buildDomainEnrichment(rawInput) {
  const meta = validateDomainInput(rawInput);
  const [dnsInfo, whoisInfo] = await Promise.all([
    getDns(meta.domain),
    getWhoisViaRdap(meta.apex_domain),
  ]);
  const riskAnalysis = analyzeDomainRisk(meta, dnsInfo, whoisInfo);
  return {
    domain: meta.domain,
    unicode_domain: meta.unicode_domain,
    apex_domain: meta.apex_domain,
    tld: meta.tld,
    submitted_input: meta.submitted_input,
    is_idn: meta.is_idn,
    is_ip: meta.is_ip,
    is_private_or_reserved: meta.is_private_or_reserved,
    dns_info: dnsInfo,
    whois_info: whoisInfo,
    risk_analysis: riskAnalysis,
    lookup_status: {
      dns: dnsInfo.status,
      whois: whoisInfo.status,
    },
    errors: {
      dns: dnsInfo.error,
      whois: whoisInfo.error,
    },
    timestamp: new Date().toISOString(),
  };
}

api.post('/domain/enrich', async (req, res) => {
  if (isRateLimited(req.ip || 'unknown')) {
    return res.status(429).json({ detail: 'Rate limit exceeded. Please wait before querying again.' });
  }
  try {
    return res.json(await buildDomainEnrichment(req.body?.domain));
  } catch (err) {
    return res.status(400).json({ detail: err?.message || 'Invalid domain.' });
  }
});

api.get('/domain/dns', async (req, res) => {
  if (isRateLimited(req.ip || 'unknown')) {
    return res.status(429).json({ detail: 'Rate limit exceeded. Please wait before querying again.' });
  }
  try {
    const meta = validateDomainInput(String(req.query?.domain || ''));
    return res.json(await getDns(meta.domain));
  } catch (err) {
    return res.status(400).json({ detail: err?.message || 'Invalid domain.' });
  }
});

api.get('/domain/whois', async (req, res) => {
  if (isRateLimited(req.ip || 'unknown')) {
    return res.status(429).json({ detail: 'Rate limit exceeded. Please wait before querying again.' });
  }
  try {
    const meta = validateDomainInput(String(req.query?.domain || ''));
    return res.json(await getWhoisViaRdap(meta.apex_domain));
  } catch (err) {
    return res.status(400).json({ detail: err?.message || 'Invalid domain.' });
  }
});

api.get('/domain/summary', async (req, res) => {
  if (isRateLimited(req.ip || 'unknown')) {
    return res.status(429).json({ detail: 'Rate limit exceeded. Please wait before querying again.' });
  }
  try {
    return res.json(await buildDomainEnrichment(String(req.query?.domain || '')));
  } catch (err) {
    return res.status(400).json({ detail: err?.message || 'Invalid domain.' });
  }
});

api.get('/history', (_req, res) => {
  res.json(historyStore);
});

api.get('/stats', (_req, res) => {
  const counts = {};
  const riskDistribution = { low: 0, medium: 0, high: 0, critical: 0 };

  for (const item of historyStore) {
    counts[item.label] = (counts[item.label] || 0) + 1;
    const rs = item.risk_score;
    if (rs < 0.25) riskDistribution.low += 1;
    else if (rs < 0.5) riskDistribution.medium += 1;
    else if (rs < 0.75) riskDistribution.high += 1;
    else riskDistribution.critical += 1;
  }

  res.json({
    total: historyStore.length,
    phishing_count: counts.phishing || 0,
    benign_count: counts.benign || 0,
    defacement_count: counts.defacement || 0,
    malware_count: counts.malware || 0,
    unknown_count: counts.unknown || 0,
    risk_distribution: riskDistribution,
  });
});

// ── Stage 6: Streaming Dataset Ingestion & Out-of-Core Feature Hashing ────────

const datasetStore = new Map();

function sanitizeDisplayFilename(rawName) {
  const base = path.basename(rawName || 'dataset');
  const cleaned = base.replace(SAFE_NAME_RE, '_').replace(/^[._]+|[._]+$/g, '');
  return (cleaned.slice(0, 120) || 'dataset');
}

function detectDatasetFormat(filename) {
  const ext = path.extname(filename || '').toLowerCase();
  const fmt = DATASET_ALLOWED_EXT.get(ext);
  if (!fmt) {
    throw new Error(`Unsupported dataset format '${ext || 'none'}'. Supported extensions: .csv, .jsonl, .ndjson, .txt.`);
  }
  return fmt;
}

function assertConfinedDatasetPath(filePath) {
  const resolved = path.resolve(filePath);
  if (!resolved.startsWith(DATASET_UPLOAD_DIR + path.sep)) {
    throw new Error('Resolved path escapes dataset upload directory.');
  }
  return resolved;
}

function unlinkDatasetFileSafe(filePath) {
  if (!filePath) return;
  try {
    const resolved = assertConfinedDatasetPath(filePath);
    if (fs.existsSync(resolved)) fs.unlinkSync(resolved);
  } catch {
    // Ignore cleanup errors for missing or already-removed files
  }
}

const datasetUploadStorage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    try {
      fs.mkdirSync(DATASET_UPLOAD_DIR, { recursive: true });
      cb(null, DATASET_UPLOAD_DIR);
    } catch (err) {
      cb(err);
    }
  },
  filename: (_req, file, cb) => {
    try {
      const fmt = detectDatasetFormat(file.originalname);
      const ext = fmt === 'jsonl' ? '.jsonl' : `.${fmt}`;
      cb(null, `${crypto.randomUUID()}${ext}`);
    } catch (err) {
      cb(err);
    }
  },
});

const datasetUpload = multer({
  storage: datasetUploadStorage,
  limits: { fileSize: DATASET_MAX_BYTES, files: 1 },
  fileFilter: (_req, file, cb) => {
    try {
      detectDatasetFormat(file.originalname);
      cb(null, true);
    } catch (err) {
      cb(err, false);
    }
  },
});

class OnlineStats {
  constructor() {
    this.count = 0;
    this.mean = 0;
    this.m2 = 0;
    this.min = null;
    this.max = null;
  }

  update(val) {
    this.count += 1;
    const delta = val - this.mean;
    this.mean += delta / this.count;
    const delta2 = val - this.mean;
    this.m2 += delta * delta2;
    if (this.min === null || val < this.min) this.min = val;
    if (this.max === null || val > this.max) this.max = val;
  }

  toJSON() {
    if (this.count === 0) {
      return { count: 0, min: null, mean: null, max: null, std: null };
    }
    const variance = this.m2 / this.count;
    return {
      count: this.count,
      min: Number(this.min.toFixed(3)),
      mean: Number(this.mean.toFixed(3)),
      max: Number(this.max.toFixed(3)),
      std: Number(Math.sqrt(Math.max(0, variance)).toFixed(3)),
    };
  }
}

function murmur3_32(key, seed = 0) {
  let h1 = seed >>> 0;
  const bytes = Buffer.from(key, 'utf8');
  const len = bytes.length;
  const blocks = Math.floor(len / 4);

  for (let i = 0; i < blocks; i += 1) {
    let k1 = bytes.readUInt32LE(i * 4);
    k1 = Math.imul(k1, 0xcc9e2d51);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, 0x1b873593);
    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) >>> 0;
  }

  let k1 = 0;
  const tailIdx = blocks * 4;
  switch (len & 3) {
    case 3:
      k1 ^= bytes[tailIdx + 2] << 16;
    // falls through
    case 2:
      k1 ^= bytes[tailIdx + 1] << 8;
    // falls through
    case 1:
      k1 ^= bytes[tailIdx];
      k1 = Math.imul(k1, 0xcc9e2d51);
      k1 = (k1 << 15) | (k1 >>> 17);
      k1 = Math.imul(k1, 0x1b873593);
      h1 ^= k1;
      break;
    default:
      break;
  }

  h1 ^= len;
  h1 ^= h1 >>> 16;
  h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13;
  h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;
  return h1 >>> 0;
}

function binValue(value, edges, prefix) {
  for (const edge of edges) {
    if (value <= edge) return `${prefix}<=${edge}`;
  }
  return `${prefix}>${edges[edges.length - 1]}`;
}

function extractUrlHashTokens(url, lexical) {
  const lex = lexical || extractLexicalAnalysis(url);
  let hostname = '';
  let pathStr = '';
  let queryStr = '';
  try {
    const parsed = new URL(url);
    hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
    pathStr = parsed.pathname || '';
    queryStr = parsed.search ? parsed.search.slice(1) : '';
  } catch {
    hostname = '';
  }

  const feats = new Map();
  const add = (key, weight = 1) => {
    feats.set(key, (feats.get(key) || 0) + weight);
  };

  if (lex.tld) add(`tld:${lex.tld}`);
  if (lex.has_suspicious_tld || SUSPICIOUS_TLDS.has(lex.tld)) add('flag:suspicious_tld');
  if (lex.has_ip_address) add('flag:ip_host');
  add(lex.has_https ? 'flag:https' : 'flag:http_plain');
  if (lex.is_shortened_url || URL_SHORTENERS.has(lex.apex_domain)) add('flag:shortener');
  if (hostname.includes('xn--')) add('flag:idn_punycode');
  if (lex.unusual_hostname_structure) add('flag:unusual_host');

  for (const tok of hostname.split(HASH_TOKEN_SPLIT_RE)) {
    if (tok.length >= 2) {
      add(`dom:${tok}`);
      for (const brand of TOP_50_BRANDS) {
        if (tok.includes(brand)) add(`brand_hint:${brand}`);
      }
    }
  }

  const paddedHost = `^${hostname}$`;
  if (paddedHost.length >= 3) {
    const limit = Math.min(paddedHost.length - 2, 64);
    for (let i = 0; i < limit; i += 1) {
      add(`h3:${paddedHost.slice(i, i + 3)}`);
    }
  }

  const pathQuery = `${pathStr}?${queryStr}`.toLowerCase();
  let tokCount = 0;
  for (const tok of pathQuery.split(HASH_TOKEN_SPLIT_RE)) {
    if (tok.length >= 2 && tokCount < 48) {
      add(`tok:${tok}`);
      tokCount += 1;
    }
  }

  const kws = Array.isArray(lex.suspicious_keywords)
    ? lex.suspicious_keywords
    : SUSPICIOUS_KEYWORDS.filter((kw) => url.toLowerCase().includes(kw));
  for (const kw of kws) add(`kw:${kw}`);

  if (url.includes('@')) add('sc:at');
  if (DOUBLE_ENC_RE.test(url)) add('sc:double_pct');
  else if (HEX_ENC_RE.test(url)) add('sc:pct_enc');
  if (pathStr.includes('//')) add('sc:double_slash');
  const qLower = queryStr.toLowerCase();
  if (REDIRECT_PARAMS.some((rp) => qLower.includes(rp))) add('sc:redirect_param');

  add(binValue(lex.url_length ?? url.length, [32, 64, 128, 256], 'len'));
  add(binValue(lex.hostname_length ?? hostname.length, [15, 25, 40, 64], 'hlen'));
  add(binValue(lex.subdomain_count ?? 0, [0, 1, 2, 3], 'sub'));
  add(binValue(lex.num_hyphens ?? 0, [0, 1, 3, 6], 'hyp'));
  add(binValue(lex.query_param_count ?? 0, [0, 1, 3, 6], 'qp'));
  add(binValue(lex.entropy ?? 0, [2.5, 3.5, 4.0, 4.5], 'ent'));
  add(binValue(lex.digit_ratio ?? 0, [0, 0.05, 0.15, 0.3], 'dig'));
  add(binValue(lex.num_special ?? 0, [0, 1, 3, 6], 'spc'));

  return feats;
}

function hashTokenMapCountNonZero(tokenMap, nFeatures) {
  const buckets = new Map();
  for (const [k, v] of tokenMap.entries()) {
    const h = murmur3_32(k, 0);
    const bucket = h % nFeatures;
    const sign = (murmur3_32(k, 17) & 1) === 1 ? -1 : 1;
    buckets.set(bucket, (buckets.get(bucket) || 0) + sign * v);
  }
  let nonzero = 0;
  for (const val of buckets.values()) {
    if (val !== 0) nonzero += 1;
  }
  return nonzero;
}

function parseCsvLine(line) {
  const result = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

function detectColumns(headers, sampleRows) {
  const lowerMap = new Map();
  for (const h of headers) {
    if (typeof h === 'string' && h.trim()) {
      lowerMap.set(h.trim().toLowerCase(), h);
    }
  }

  let urlCol = URL_COLUMN_CANDIDATES.map((c) => lowerMap.get(c)).find(Boolean) || null;
  const labelCol = LABEL_COLUMN_CANDIDATES.map((c) => lowerMap.get(c)).find(Boolean) || null;

  if (!urlCol && headers.length > 0 && sampleRows.length > 0) {
    for (const h of headers) {
      if (h === labelCol) continue;
      let checked = 0;
      let hits = 0;
      for (const row of sampleRows.slice(0, 20)) {
        const val = String(row[h] ?? '').trim();
        if (!val) continue;
        checked += 1;
        if (val.includes('://') || val.includes('.')) hits += 1;
      }
      if (checked > 0 && hits / checked >= 0.5) {
        urlCol = h;
        break;
      }
    }
  }
  return { urlCol, labelCol };
}

function publicDatasetStatus(rec) {
  return {
    dataset_id: rec.dataset_id,
    file_name: rec.file_name,
    format: rec.format,
    status: rec.status,
    progress_pct: rec.progress_pct,
    chunk_size: rec.chunk_size,
    chunks_processed: rec.chunks_processed,
    total_records: rec.total_records,
    valid_urls: rec.valid_urls,
    invalid_urls: rec.invalid_urls,
    duplicates: rec.duplicates,
    malformed_records: rec.malformed_records,
    processing_time_ms: rec.processing_time_ms,
    peak_memory_mb: rec.peak_memory_mb,
    feature_extraction_status: rec.feature_extraction.status,
    error: rec.error,
  };
}

function publicDatasetSummary(rec) {
  const { stored_path: _unused, ...rest } = rec;
  return rest;
}

function getValidDatasetRecord(rawId) {
  if (!UUID_RE.test(rawId || '')) {
    return { error: { code: 400, detail: 'Invalid dataset ID format.' } };
  }
  const rec = datasetStore.get(rawId);
  if (!rec) {
    return { error: { code: 404, detail: 'Dataset not found.' } };
  }
  return { rec };
}

async function runDatasetProcessing(rec, options) {
  const chunkSize = options.chunkSize;
  const hashDimensions = options.hashDimensions;
  const extractFeaturesFlag = options.extractFeatures;

  const filePath = assertConfinedDatasetPath(rec.stored_path);
  if (!fs.existsSync(filePath)) {
    rec.status = 'failed';
    rec.error = 'Dataset file is no longer available on disk.';
    rec.feature_extraction.status = 'failed';
    return;
  }

  rec.status = 'processing';
  rec.error = null;
  rec.chunk_size = chunkSize;
  rec.chunks_processed = 0;
  rec.total_records = 0;
  rec.valid_urls = 0;
  rec.invalid_urls = 0;
  rec.duplicates = 0;
  rec.unique_valid_urls = 0;
  rec.malformed_records = 0;
  rec.empty_lines = 0;
  rec.dedup_cap_reached = false;
  rec.progress_pct = 0;
  rec.started_at = new Date().toISOString();
  rec.completed_at = null;
  rec.sample_rows = [];
  rec.invalid_samples = [];
  rec.class_distribution = [];
  rec.columns = [];
  rec.url_column = null;
  rec.label_column = null;
  rec.feature_extraction.status = extractFeaturesFlag ? 'processing' : 'skipped';

  const startMs = performance.now();
  const startRss = process.memoryUsage().rss;
  let peakRss = startRss;
  let bytesReadEst = 0;
  const fileSize = Math.max(1, rec.file_size_bytes);

  const seenHashes = new Set();
  const classCounts = new Map();
  const urlLenStats = new OnlineStats();
  const entropyStats = new OnlineStats();
  const lexicalTotals = {
    https_urls: 0,
    http_urls: 0,
    ip_literal_urls: 0,
    shortened_urls: 0,
    suspicious_tld_urls: 0,
    idn_urls: 0,
    private_or_reserved_urls: 0,
    with_suspicious_keywords: 0,
  };

  let headers = null;
  const seenCols = new Set();
  let urlCol = null;
  let labelCol = null;
  let totalVectorsHashed = 0;
  let totalNonzero = 0;
  let chunkRows = [];

  const flushChunk = async () => {
    if (chunkRows.length === 0) return;

    if (!urlCol && headers && headers.length > 0) {
      const detected = detectColumns(headers, chunkRows);
      urlCol = detected.urlCol;
      labelCol = detected.labelCol;
      rec.url_column = urlCol;
      rec.label_column = labelCol;
      rec.columns = headers;
    }

    for (const row of chunkRows) {
      rec.total_records += 1;
      const rawUrl = urlCol ? String(row[urlCol] ?? '').trim() : '';
      const labelVal = labelCol ? String(row[labelCol] ?? '').trim().toLowerCase() : '';

      if (rec.sample_rows.length < MAX_PREVIEW_ROWS) {
        rec.sample_rows.push(row);
      }

      if (!rawUrl) {
        rec.invalid_urls += 1;
        if (rec.invalid_samples.length < MAX_INVALID_SAMPLES) {
          rec.invalid_samples.push({ row: rec.total_records, value: '', reason: 'Missing URL value.' });
        }
        continue;
      }

      let validated;
      try {
        validated = validateAndNormalizeUrl(rawUrl);
      } catch (err) {
        rec.invalid_urls += 1;
        if (rec.invalid_samples.length < MAX_INVALID_SAMPLES) {
          rec.invalid_samples.push({
            row: rec.total_records,
            value: rawUrl.slice(0, 160),
            reason: err?.message || 'Invalid URL.',
          });
        }
        continue;
      }

      rec.valid_urls += 1;
      const normUrl = validated.normalized_url;

      if (labelCol && labelVal) {
        classCounts.set(labelVal, (classCounts.get(labelVal) || 0) + 1);
      }

      const digest = crypto.createHash('sha256').update(normUrl).digest('hex').slice(0, 32);
      if (seenHashes.has(digest)) {
        rec.duplicates += 1;
        continue;
      }

      if (seenHashes.size < MAX_DEDUP_HASHES) {
        seenHashes.add(digest);
      } else {
        rec.dedup_cap_reached = true;
      }
      rec.unique_valid_urls += 1;

      if (validated.is_idn) lexicalTotals.idn_urls += 1;
      if (validated.is_private_or_reserved) lexicalTotals.private_or_reserved_urls += 1;

      const lex = extractLexicalAnalysis(normUrl);
      urlLenStats.update(lex.url_length);
      entropyStats.update(lex.entropy);

      if (lex.has_https) lexicalTotals.https_urls += 1;
      else lexicalTotals.http_urls += 1;
      if (lex.has_ip_address) lexicalTotals.ip_literal_urls += 1;
      if (lex.is_shortened_url) lexicalTotals.shortened_urls += 1;
      if (lex.has_suspicious_tld) lexicalTotals.suspicious_tld_urls += 1;
      if (lex.suspicious_keyword_count > 0) lexicalTotals.with_suspicious_keywords += 1;

      if (extractFeaturesFlag) {
        const tokenMap = extractUrlHashTokens(normUrl, lex);
        const nonzero = hashTokenMapCountNonZero(tokenMap, hashDimensions);
        totalVectorsHashed += 1;
        totalNonzero += nonzero;
      }
    }

    // Release chunk array before reading the next batch
    chunkRows = [];
    rec.chunks_processed += 1;
    rec.progress_pct = Math.min(99, Math.round((bytesReadEst / fileSize) * 100));
    const currentRss = process.memoryUsage().rss;
    if (currentRss > peakRss) peakRss = currentRss;

    await new Promise((resolve) => setImmediate(resolve));
  };

  try {
    const stream = fs.createReadStream(filePath, { encoding: 'utf8', highWaterMark: 64 * 1024 });
    const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });

    for await (const rawLine of rl) {
      bytesReadEst += Buffer.byteLength(rawLine, 'utf8') + 1;
      const line = rawLine.replace(/^\ufeff/, '');

      if (rec.format === 'csv') {
        if (!line.trim()) {
          rec.empty_lines += 1;
          continue;
        }
        const cells = parseCsvLine(line);
        if (!headers) {
          headers = cells.map((h, idx) => h || `column_${idx + 1}`);
          rec.columns = headers;
          continue;
        }
        if (cells.length !== headers.length) {
          rec.malformed_records += 1;
        }
        const obj = {};
        for (let i = 0; i < headers.length; i += 1) {
          obj[headers[i]] = cells[i] ?? '';
        }
        chunkRows.push(obj);
      } else if (rec.format === 'jsonl') {
        const trimmed = line.trim();
        if (!trimmed) {
          rec.empty_lines += 1;
          continue;
        }
        let parsed;
        try {
          parsed = JSON.parse(trimmed);
        } catch {
          rec.malformed_records += 1;
          continue;
        }
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          rec.malformed_records += 1;
          continue;
        }
        if (!headers) headers = [];
        for (const k of Object.keys(parsed)) {
          if (!seenCols.has(k) && seenCols.size < 64) {
            seenCols.add(k);
            headers.push(k);
          }
        }
        chunkRows.push(parsed);
      } else {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) {
          rec.empty_lines += 1;
          continue;
        }
        if (!headers) {
          headers = ['url'];
          urlCol = 'url';
          rec.columns = headers;
          rec.url_column = 'url';
        }
        chunkRows.push({ url: trimmed });
      }

      if (chunkRows.length >= chunkSize) {
        await flushChunk();
      }
    }

    await flushChunk();

    const elapsedMs = Number((performance.now() - startMs).toFixed(2));
    const endRss = process.memoryUsage().rss;
    if (endRss > peakRss) peakRss = endRss;
    const peakMb = Number((peakRss / (1024 * 1024)).toFixed(2));
    const deltaMb = Number(((peakRss - startRss) / (1024 * 1024)).toFixed(2));

    rec.progress_pct = 100;
    rec.status = 'completed';
    rec.processing_time_ms = elapsedMs;
    rec.peak_memory_mb = peakMb;
    rec.memory_delta_mb = deltaMb;
    rec.memory_metric = 'process_rss_mb';
    rec.completed_at = new Date().toISOString();
    rec.class_distribution = Array.from(classCounts.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count);

    const avgFeatures = totalVectorsHashed > 0 ? Number((totalNonzero / totalVectorsHashed).toFixed(2)) : 0;
    const sparsityPct =
      totalVectorsHashed > 0 && hashDimensions > 0
        ? Number(((1 - avgFeatures / hashDimensions) * 100).toFixed(4))
        : null;

    rec.feature_extraction = {
      status: extractFeaturesFlag ? 'completed' : 'skipped',
      engine: extractFeaturesFlag ? 'node_stream_murmur3_hasher' : null,
      sklearn_available: false,
      pandas_available: false,
      numpy_available: false,
      hash_dimensions: hashDimensions,
      hash_algorithm: extractFeaturesFlag ? 'murmur3_32_signed' : null,
      tokenizer_version: TOKENIZER_VERSION,
      total_vectors_hashed: totalVectorsHashed,
      total_nonzero_features: totalNonzero,
      avg_features_per_url: avgFeatures,
      sparsity_pct: sparsityPct,
      collision_note: COLLISION_NOTE,
      numeric_stats: {
        url_length: urlLenStats.toJSON(),
        entropy: entropyStats.toJSON(),
      },
      top_lexical_counts: lexicalTotals,
    };
  } catch (err) {
    rec.status = 'failed';
    rec.error = err?.message || 'Dataset processing failed.';
    rec.completed_at = new Date().toISOString();
    rec.feature_extraction.status = 'failed';
  }
}

api.post('/datasets/upload', (req, res) => {
  const clientIp = req.ip || 'unknown';
  if (isRateLimited(clientIp)) {
    return res.status(429).json({ detail: 'Rate limit exceeded. Please wait before uploading.' });
  }

  datasetUpload.single('file')(req, res, (err) => {
    if (err) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return res.status(400).json({ detail: `File exceeds maximum allowed size of ${DATASET_MAX_FILE_SIZE_MB} MB.` });
      }
      return res.status(400).json({ detail: err.message || 'Invalid dataset upload.' });
    }
    if (!req.file) {
      return res.status(400).json({ detail: 'Missing dataset file in form field "file".' });
    }
    if (req.file.size <= 0) {
      unlinkDatasetFileSafe(req.file.path);
      return res.status(400).json({ detail: 'Uploaded dataset file is empty.' });
    }

    let fmt;
    try {
      fmt = detectDatasetFormat(req.file.originalname);
    } catch (fmtErr) {
      unlinkDatasetFileSafe(req.file.path);
      return res.status(400).json({ detail: fmtErr.message });
    }

    const datasetId = crypto.randomUUID();
    const record = {
      dataset_id: datasetId,
      file_name: sanitizeDisplayFilename(req.file.originalname),
      format: fmt,
      file_size_bytes: req.file.size,
      stored_path: req.file.path,
      status: 'uploaded',
      progress_pct: 0,
      chunk_size: DEFAULT_CHUNK_SIZE,
      chunks_processed: 0,
      total_records: 0,
      valid_urls: 0,
      invalid_urls: 0,
      duplicates: 0,
      unique_valid_urls: 0,
      malformed_records: 0,
      empty_lines: 0,
      dedup_cap_reached: false,
      url_column: null,
      label_column: null,
      columns: [],
      class_distribution: [],
      sample_rows: [],
      invalid_samples: [],
      processing_time_ms: null,
      peak_memory_mb: null,
      memory_delta_mb: null,
      memory_metric: 'process_rss_mb',
      feature_extraction: {
        status: 'pending',
        engine: null,
        sklearn_available: false,
        pandas_available: false,
        numpy_available: false,
        hash_dimensions: DEFAULT_HASH_DIMENSIONS,
        hash_algorithm: null,
        tokenizer_version: TOKENIZER_VERSION,
        total_vectors_hashed: 0,
        total_nonzero_features: 0,
        avg_features_per_url: 0,
        sparsity_pct: null,
        collision_note: COLLISION_NOTE,
        numeric_stats: {},
        top_lexical_counts: {},
      },
      created_at: new Date().toISOString(),
      started_at: null,
      completed_at: null,
      error: null,
    };

    datasetStore.set(datasetId, record);
    if (datasetStore.size > MAX_DATASET_HISTORY) {
      const oldestKey = datasetStore.keys().next().value;
      const oldest = datasetStore.get(oldestKey);
      if (oldest) unlinkDatasetFileSafe(oldest.stored_path);
      datasetStore.delete(oldestKey);
    }

    return res.json(publicDatasetSummary(record));
  });
});

api.post('/datasets/:datasetId/process', async (req, res) => {
  const { rec, error } = getValidDatasetRecord(req.params.datasetId);
  if (error) return res.status(error.code).json({ detail: error.detail });
  if (rec.status === 'processing') {
    return res.status(409).json({ detail: 'Dataset is already processing.' });
  }

  const chunkSize = Number(req.body?.chunk_size ?? DEFAULT_CHUNK_SIZE);
  const hashDimensions = Number(req.body?.hash_dimensions ?? DEFAULT_HASH_DIMENSIONS);
  const extractFeaturesFlag = req.body?.extract_features !== false;
  const runAsync = req.body?.run_async !== false;

  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    return res.status(400).json({ detail: `chunk_size must be an integer between ${MIN_CHUNK_SIZE} and ${MAX_CHUNK_SIZE}.` });
  }
  if (!ALLOWED_HASH_DIMENSIONS.includes(hashDimensions)) {
    return res.status(400).json({ detail: `hash_dimensions must be one of ${ALLOWED_HASH_DIMENSIONS.join(', ')}.` });
  }

  if (runAsync) {
    rec.status = 'queued';
    rec.chunk_size = chunkSize;
    setImmediate(() => {
      runDatasetProcessing(rec, { chunkSize, hashDimensions, extractFeatures: extractFeaturesFlag });
    });
    return res.json({ dataset_id: rec.dataset_id, status: 'queued', chunk_size: chunkSize, hash_dimensions: hashDimensions });
  }

  await runDatasetProcessing(rec, { chunkSize, hashDimensions, extractFeatures: extractFeaturesFlag });
  if (rec.status === 'failed') {
    return res.status(500).json({ detail: rec.error || 'Dataset processing failed.' });
  }
  return res.json(publicDatasetSummary(rec));
});

api.get('/datasets/:datasetId/status', (req, res) => {
  const { rec, error } = getValidDatasetRecord(req.params.datasetId);
  if (error) return res.status(error.code).json({ detail: error.detail });
  return res.json(publicDatasetStatus(rec));
});

api.get('/datasets/:datasetId/summary', (req, res) => {
  const { rec, error } = getValidDatasetRecord(req.params.datasetId);
  if (error) return res.status(error.code).json({ detail: error.detail });
  return res.json(publicDatasetSummary(rec));
});

api.get('/datasets', (_req, res) => {
  const list = Array.from(datasetStore.values()).reverse().map(publicDatasetSummary);
  return res.json(list);
});

api.delete('/datasets/:datasetId', (req, res) => {
  const { rec, error } = getValidDatasetRecord(req.params.datasetId);
  if (error) return res.status(error.code).json({ detail: error.detail });
  unlinkDatasetFileSafe(rec.stored_path);
  datasetStore.delete(rec.dataset_id);
  return res.json({ deleted: true, dataset_id: rec.dataset_id });
});

// ── Stage 8: Statistical Feature Profiling & Visual Analytics ─────────────────

const ANALYTICS_SAMPLE_LIMIT = Math.max(100, Number(process.env.ANALYTICS_SAMPLE_LIMIT) || 10000);
const ANALYTICS_NUMERIC_FEATURES = [
  { key: 'url_length', label: 'URL length (chars)' },
  { key: 'domain_length', label: 'Domain length (chars)' },
  { key: 'subdomain_count', label: 'Subdomain count' },
  { key: 'num_special', label: 'Special characters' },
  { key: 'num_digits', label: 'Digits count' },
  { key: 'query_param_count', label: 'Query parameters' },
  { key: 'suspicious_keyword_count', label: 'Suspicious keywords' },
  { key: 'entropy', label: 'Shannon entropy (bits)' },
];
const ANALYTICS_CORR_FEATURES = [
  ...ANALYTICS_NUMERIC_FEATURES,
  { key: 'has_https', label: 'HTTPS flag (0/1)' },
];
const ANALYTICS_SAFE_LABELS = new Set(['safe', 'benign', 'legitimate', 'clean', 'good', 'normal', '0', 'false']);
const ANALYTICS_SUSPICIOUS_LABELS = new Set(['suspicious', 'warning', 'uncertain', 'gray', 'grey', 'review']);
const ANALYTICS_MALICIOUS_LABELS = new Set([
  'malicious', 'phishing', 'malware', 'defacement', 'bad', 'spam', 'evil', 'scam', '1', 'true',
]);
const ANALYTICS_CHART_CATALOG = [
  { type: 'feature_histogram', title: 'Feature Distribution Histogram', category: 'distribution' },
  { type: 'feature_boxplot', title: 'Feature Distribution Box Plot', category: 'distribution' },
  { type: 'feature_comparison', title: 'Class Feature Comparison', category: 'distribution' },
  { type: 'correlation_heatmap', title: 'Pearson Correlation Heatmap', category: 'correlation' },
  { type: 'protocol_distribution', title: 'HTTPS vs HTTP Distribution', category: 'distribution' },
  { type: 'keyword_frequency', title: 'Suspicious Keyword Frequency', category: 'distribution' },
  { type: 'threat_distribution', title: 'Threat Class Distribution', category: 'threat' },
  { type: 'roc_curve', title: 'ROC Curve', category: 'evaluation' },
  { type: 'confusion_matrix', title: 'Confusion Matrix', category: 'evaluation' },
  { type: 'pr_curve', title: 'Precision-Recall Curve', category: 'evaluation' },
  { type: 'feature_importance', title: 'Feature Importance', category: 'evaluation' },
];
const ALLOWED_CHART_TYPES = new Set(ANALYTICS_CHART_CATALOG.map((c) => c.type));

function normalizeThreatClass(rawLabel) {
  if (rawLabel === null || rawLabel === undefined) return 'unclassified';
  const clean = String(rawLabel).trim().toLowerCase();
  if (!clean || ['unknown', 'none', 'null', 'nan', 'n/a'].includes(clean)) return 'unclassified';
  if (ANALYTICS_SAFE_LABELS.has(clean)) return 'safe';
  if (ANALYTICS_SUSPICIOUS_LABELS.has(clean)) return 'suspicious';
  if (ANALYTICS_MALICIOUS_LABELS.has(clean)) return 'malicious';
  return 'unclassified';
}

function cleanNumericValues(values) {
  const clean = [];
  let missing = 0;
  for (const val of values) {
    if (val === null || val === undefined || val === '') {
      missing += 1;
      continue;
    }
    const num = typeof val === 'boolean' ? (val ? 1 : 0) : Number(val);
    if (!Number.isFinite(num)) {
      missing += 1;
      continue;
    }
    clean.push(num);
  }
  return { clean, missing };
}

function percentileLinear(sortedVals, pct) {
  const n = sortedVals.length;
  if (n === 0) return null;
  if (n === 1) return sortedVals[0];
  const rank = (pct / 100) * (n - 1);
  const lo = Math.floor(rank);
  const hi = Math.ceil(rank);
  if (lo === hi) return sortedVals[lo];
  const w = rank - lo;
  return sortedVals[lo] * (1 - w) + sortedVals[hi] * w;
}

function roundStat(val) {
  return val === null || val === undefined || !Number.isFinite(val) ? null : Number(val.toFixed(4));
}

function computeSummaryStats(values, missingExtra = 0) {
  const { clean, missing } = cleanNumericValues(values);
  const totalMissing = missing + Math.max(0, Number(missingExtra) || 0);
  const count = clean.length;
  if (count === 0) {
    return {
      count: 0,
      missing_count: totalMissing,
      min: null,
      q1: null,
      median: null,
      q3: null,
      p95: null,
      max: null,
      iqr: null,
      mean: null,
      std: null,
      sample_std: null,
      outlier_count: 0,
      outlier_lower_bound: null,
      outlier_upper_bound: null,
    };
  }
  const sorted = [...clean].sort((a, b) => a - b);
  const minVal = sorted[0];
  const maxVal = sorted[sorted.length - 1];
  const meanVal = sorted.reduce((acc, v) => acc + v, 0) / count;
  const varPop = sorted.reduce((acc, v) => acc + (v - meanVal) ** 2, 0) / count;
  const stdVal = Math.sqrt(Math.max(0, varPop));
  const sampleStd = count > 1 ? Math.sqrt(Math.max(0, (varPop * count) / (count - 1))) : 0;
  const q1 = percentileLinear(sorted, 25);
  const med = percentileLinear(sorted, 50);
  const q3 = percentileLinear(sorted, 75);
  const p95 = percentileLinear(sorted, 95);
  const iqr = q3 - q1;
  const lower = q1 - 1.5 * iqr;
  const upper = q3 + 1.5 * iqr;
  const outlierCount = sorted.reduce((acc, v) => acc + (v < lower || v > upper ? 1 : 0), 0);

  return {
    count,
    missing_count: totalMissing,
    min: roundStat(minVal),
    q1: roundStat(q1),
    median: roundStat(med),
    q3: roundStat(q3),
    p95: roundStat(p95),
    max: roundStat(maxVal),
    iqr: roundStat(iqr),
    mean: roundStat(meanVal),
    std: roundStat(stdVal),
    sample_std: roundStat(sampleStd),
    outlier_count: outlierCount,
    outlier_lower_bound: roundStat(lower),
    outlier_upper_bound: roundStat(upper),
  };
}

function fmtEdge(val) {
  return Math.abs(val - Math.round(val)) < 1e-6 ? String(Math.round(val)) : val.toFixed(2);
}

function computeHistogram(values, targetBins = 12) {
  const { clean } = cleanNumericValues(values);
  if (clean.length === 0) return [];
  const minVal = Math.min(...clean);
  const maxVal = Math.max(...clean);
  if (Math.abs(maxVal - minVal) < 1e-12) {
    return [{ label: fmtEdge(minVal), start: roundStat(minVal), end: roundStat(maxVal), count: clean.length }];
  }
  const bins = Math.max(4, Math.min(targetBins, 20));
  const unique = Array.from(new Set(clean)).sort((a, b) => a - b);
  const allInt = unique.every((v) => Math.abs(v - Math.round(v)) < 1e-9);
  if (allInt && unique.length <= bins) {
    return unique.map((u) => ({
      label: fmtEdge(u),
      start: u,
      end: u,
      count: clean.reduce((acc, v) => acc + (Math.abs(v - u) < 1e-9 ? 1 : 0), 0),
    }));
  }
  const step = (maxVal - minVal) / bins;
  const counts = Array(bins).fill(0);
  for (const x of clean) {
    let idx = Math.floor((x - minVal) / step);
    if (idx >= bins) idx = bins - 1;
    counts[idx] += 1;
  }
  return counts.map((count, idx) => {
    const start = minVal + idx * step;
    const end = idx < bins - 1 ? minVal + (idx + 1) * step : maxVal;
    return { label: `${fmtEdge(start)}–${fmtEdge(end)}`, start: roundStat(start), end: roundStat(end), count };
  });
}

function computeBoxplot(values, missingExtra = 0) {
  const stats = computeSummaryStats(values, missingExtra);
  if (stats.count === 0) {
    return { ...stats, whisker_low: null, whisker_high: null, outlier_values: [] };
  }
  const { clean } = cleanNumericValues(values);
  const inliers = clean.filter((x) => x >= stats.outlier_lower_bound && x <= stats.outlier_upper_bound);
  const outliers = clean
    .filter((x) => x < stats.outlier_lower_bound || x > stats.outlier_upper_bound)
    .slice(0, 50)
    .map(roundStat);
  return {
    ...stats,
    whisker_low: inliers.length > 0 ? roundStat(Math.min(...inliers)) : stats.min,
    whisker_high: inliers.length > 0 ? roundStat(Math.max(...inliers)) : stats.max,
    outlier_values: outliers,
  };
}

function computePearson(xs, ys) {
  const n = Math.min(xs.length, ys.length);
  if (n < 2) return null;
  let sx = 0;
  let sy = 0;
  for (let i = 0; i < n; i += 1) {
    sx += xs[i];
    sy += ys[i];
  }
  const mx = sx / n;
  const my = sy / n;
  let num = 0;
  let dx2 = 0;
  let dy2 = 0;
  for (let i = 0; i < n; i += 1) {
    const dx = xs[i] - mx;
    const dy = ys[i] - my;
    num += dx * dy;
    dx2 += dx * dx;
    dy2 += dy * dy;
  }
  if (dx2 <= 1e-12 || dy2 <= 1e-12) return null;
  const r = num / Math.sqrt(dx2 * dy2);
  if (!Number.isFinite(r)) return null;
  return roundStat(Math.max(-1, Math.min(1, r)));
}

function computeCorrelationMatrix(columns, featureMeta = ANALYTICS_CORR_FEATURES) {
  const features = featureMeta.filter((m) => Array.isArray(columns[m.key]));
  const sampleSize = features.length > 0 ? columns[features[0].key].length : 0;
  if (features.length === 0 || sampleSize < 2) {
    return { features, matrix: [], strongest_pairs: [], sample_size: sampleSize, method: 'pearson' };
  }
  const matrix = features.map((f1) =>
    features.map((f2) => {
      if (f1.key === f2.key) {
        const s = computeSummaryStats(columns[f1.key]);
        return s.std !== null && s.std > 1e-12 ? 1.0 : null;
      }
      return computePearson(columns[f1.key], columns[f2.key]);
    }),
  );
  const pairs = [];
  for (let i = 0; i < features.length; i += 1) {
    for (let j = i + 1; j < features.length; j += 1) {
      const r = matrix[i][j];
      if (r !== null) {
        pairs.push({
          feature_a: features[i].key,
          label_a: features[i].label,
          feature_b: features[j].key,
          label_b: features[j].label,
          correlation: r,
          abs_correlation: roundStat(Math.abs(r)),
          direction: r >= 0 ? 'positive' : 'negative',
        });
      }
    }
  }
  pairs.sort((a, b) => b.abs_correlation - a.abs_correlation);
  return { features, matrix, strongest_pairs: pairs.slice(0, 12), sample_size: sampleSize, method: 'pearson' };
}

function buildAnalyticsCapabilities() {
  return {
    pandas_available: false,
    numpy_available: false,
    matplotlib_available: false,
    sklearn_available: false,
  };
}

function buildChartCatalog() {
  return {
    matplotlib_available: false,
    charts: ANALYTICS_CHART_CATALOG.map((meta) => ({
      ...meta,
      available: false,
      reason:
        meta.category === 'evaluation'
          ? 'Requires Python backend with trained ML model (model.pkl), labeled evaluation run, and Matplotlib.'
          : 'Matplotlib PNG rendering runs in the Python backend; interactive Recharts views below use real backend statistics.',
      endpoint: `/api/analytics/charts/${meta.type}`,
    })),
  };
}

function buildUnavailableEvaluation() {
  return {
    available: false,
    status: 'model_unavailable',
    reason:
      'No trained ML model artifact (ml/artifacts/model.pkl) is loaded in this Node.js runtime. Train and evaluate a Scikit-learn model via the Python backend to produce real ROC, confusion matrix, PR curve, and feature importance artifacts.',
    metrics: null,
    confusion_matrix: null,
    roc_curve: null,
    pr_curve: null,
    feature_importance: null,
    engine: buildAnalyticsCapabilities(),
  };
}

function rowFromLexical(lex, rawLabel) {
  return {
    url_length: Number(lex.url_length || 0),
    domain_length: Number(lex.domain_length || 0),
    subdomain_count: Number(lex.subdomain_count || 0),
    num_special: Number(lex.num_special || 0),
    num_digits: Number(lex.num_digits || 0),
    query_param_count: Number(lex.query_param_count || 0),
    suspicious_keyword_count: Number(lex.suspicious_keyword_count || 0),
    entropy: Number(lex.entropy || 0),
    has_https: lex.has_https ? 1 : 0,
    threat_class: normalizeThreatClass(rawLabel),
  };
}

function createDeterministicRng(seed = 42) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 4294967296;
  };
}

function buildProfilePayload(sampledRows, meta) {
  const featureVectors = {};
  for (const m of ANALYTICS_CORR_FEATURES) featureVectors[m.key] = [];
  const perClassVectors = {};

  for (const row of sampledRows) {
    for (const m of ANALYTICS_CORR_FEATURES) featureVectors[m.key].push(row[m.key]);
    if (row.threat_class !== 'unclassified') {
      if (!perClassVectors[row.threat_class]) {
        perClassVectors[row.threat_class] = {};
        for (const m of ANALYTICS_NUMERIC_FEATURES) perClassVectors[row.threat_class][m.key] = [];
      }
      for (const m of ANALYTICS_NUMERIC_FEATURES) {
        perClassVectors[row.threat_class][m.key].push(row[m.key]);
      }
    }
  }

  const activeClasses = ['safe', 'suspicious', 'malicious'].filter((c) => (meta.threatCounts[c] || 0) > 0);
  const hasLabels = activeClasses.length > 0;
  const missingExtra = meta.missingUrlRecords + meta.invalidRecords;

  const featureStats = [];
  const distributions = {};
  const classComparisons = {};

  for (const m of ANALYTICS_NUMERIC_FEATURES) {
    const vals = featureVectors[m.key];
    const stats = computeSummaryStats(vals, missingExtra);
    const histogram = computeHistogram(vals);
    const boxplot = computeBoxplot(vals, missingExtra);
    featureStats.push({ key: m.key, label: m.label, ...stats });

    const byClass = {};
    const comp = {};
    for (const cls of activeClasses) {
      const clsVals = perClassVectors[cls]?.[m.key] || [];
      if (clsVals.length > 0) {
        const clsBox = computeBoxplot(clsVals);
        byClass[cls] = clsBox;
        comp[cls] = {
          count: clsBox.count,
          mean: clsBox.mean,
          median: clsBox.median,
          std: clsBox.std,
          q1: clsBox.q1,
          q3: clsBox.q3,
        };
      }
    }
    distributions[m.key] = { key: m.key, label: m.label, histogram, boxplot, by_class: byClass };
    if (Object.keys(comp).length > 0) classComparisons[m.key] = comp;
  }

  const totalProto = (meta.protocolCounts.https || 0) + (meta.protocolCounts.http || 0);
  const protocolDistribution = [
    {
      protocol: 'HTTPS',
      count: meta.protocolCounts.https || 0,
      pct: totalProto > 0 ? Number((((meta.protocolCounts.https || 0) / totalProto) * 100).toFixed(2)) : 0,
    },
    {
      protocol: 'HTTP',
      count: meta.protocolCounts.http || 0,
      pct: totalProto > 0 ? Number((((meta.protocolCounts.http || 0) / totalProto) * 100).toFixed(2)) : 0,
    },
  ];

  const totalThreat = Object.values(meta.threatCounts).reduce((a, b) => a + b, 0);
  const threatDistribution = ['safe', 'suspicious', 'malicious', 'unclassified'].map((category) => ({
    category,
    count: meta.threatCounts[category] || 0,
    pct: totalThreat > 0 ? Number((((meta.threatCounts[category] || 0) / totalThreat) * 100).toFixed(2)) : 0,
  }));

  const keywordFrequency = Array.from(meta.keywordCounts.entries())
    .filter(([, count]) => count > 0)
    .map(([keyword, count]) => ({ keyword, count }))
    .sort((a, b) => b.count - a.count || a.keyword.localeCompare(b.keyword));

  const rawClassCounts = Array.from(meta.rawClassCounts.entries())
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

  return {
    source: meta.source,
    source_name: meta.sourceName,
    dataset_id: meta.datasetId,
    total_records: meta.totalRecords,
    valid_records: meta.validRecords,
    invalid_records: meta.invalidRecords,
    missing_url_records: meta.missingUrlRecords,
    sample_size: sampledRows.length,
    sample_limit: ANALYTICS_SAMPLE_LIMIT,
    is_sampled: meta.validRecords > ANALYTICS_SAMPLE_LIMIT,
    has_labels: hasLabels,
    label_column: meta.labelColumn,
    label_basis:
      meta.source === 'dataset' && hasLabels
        ? 'actual_dataset_labels'
        : meta.source === 'history' && hasLabels
          ? 'verified_model_predictions'
          : 'none',
    raw_class_counts: rawClassCounts,
    threat_distribution: threatDistribution,
    protocol_distribution: protocolDistribution,
    suspicious_keyword_frequency: keywordFrequency,
    feature_stats: featureStats,
    distributions,
    class_comparisons: classComparisons,
    active_classes: activeClasses,
    correlations: computeCorrelationMatrix(featureVectors, ANALYTICS_CORR_FEATURES),
    engine: {
      stats_backend: 'node_exact_streaming',
      ...buildAnalyticsCapabilities(),
    },
  };
}

function profileScanHistoryNode() {
  const rng = createDeterministicRng(42);
  const sampled = [];
  const protocolCounts = { https: 0, http: 0 };
  const keywordCounts = new Map();
  const rawClassCounts = new Map();
  const threatCounts = { safe: 0, suspicious: 0, malicious: 0, unclassified: 0 };
  let valid = 0;
  let invalid = 0;
  let missing = 0;

  for (const item of historyStore) {
    if (!item || typeof item !== 'object') {
      invalid += 1;
      continue;
    }
    let lex = item.lexical_features;
    if (!lex || typeof lex !== 'object') {
      const rawUrl = item.normalized_url || item.url;
      if (!rawUrl) {
        missing += 1;
        continue;
      }
      try {
        lex = extractLexicalAnalysis(validateAndNormalizeUrl(String(rawUrl)).normalized_url);
      } catch {
        invalid += 1;
        continue;
      }
    }
    valid += 1;
    if (lex.has_https) protocolCounts.https += 1;
    else protocolCounts.http += 1;
    for (const kw of lex.suspicious_keywords || []) {
      keywordCounts.set(kw, (keywordCounts.get(kw) || 0) + 1);
    }

    const predLabel = item.prediction_available ? item.label : null;
    const tcls = normalizeThreatClass(predLabel);
    threatCounts[tcls] += 1;
    if (predLabel) {
      const lk = String(predLabel).trim().toLowerCase();
      rawClassCounts.set(lk, (rawClassCounts.get(lk) || 0) + 1);
    }

    const row = rowFromLexical(lex, predLabel);
    if (sampled.length < ANALYTICS_SAMPLE_LIMIT) {
      sampled.push(row);
    } else {
      const idx = Math.floor(rng() * valid);
      if (idx < ANALYTICS_SAMPLE_LIMIT) sampled[idx] = row;
    }
  }

  return buildProfilePayload(sampled, {
    source: 'history',
    sourceName: 'Live Scan History',
    datasetId: null,
    totalRecords: historyStore.length,
    validRecords: valid,
    invalidRecords: invalid,
    missingUrlRecords: missing,
    protocolCounts,
    keywordCounts,
    rawClassCounts,
    threatCounts,
    labelColumn: rawClassCounts.size > 0 ? 'prediction_label' : null,
  });
}

async function profileDatasetNode(datasetId) {
  const { rec, error } = getValidDatasetRecord(datasetId);
  if (error) {
    const err = new Error(error.detail);
    err.statusCode = error.code;
    throw err;
  }
  const filePath = assertConfinedDatasetPath(rec.stored_path);
  if (!fs.existsSync(filePath)) {
    const err = new Error('Dataset file is no longer available on disk.');
    err.statusCode = 404;
    throw err;
  }

  const rng = createDeterministicRng(42);
  const sampled = [];
  const protocolCounts = { https: 0, http: 0 };
  const keywordCounts = new Map();
  const rawClassCounts = new Map();
  const threatCounts = { safe: 0, suspicious: 0, malicious: 0, unclassified: 0 };
  let total = 0;
  let valid = 0;
  let invalid = 0;
  let missing = 0;
  let headers = null;
  const seenCols = new Set();
  let urlCol = null;
  let labelCol = null;
  const pendingSample = [];

  const handleRow = (row) => {
    total += 1;
    const rawUrl = urlCol ? String(row[urlCol] ?? '').trim() : '';
    const rawLabel = labelCol ? String(row[labelCol] ?? '').trim() : '';
    if (!rawUrl) {
      missing += 1;
      return;
    }
    let normUrl;
    try {
      normUrl = validateAndNormalizeUrl(rawUrl).normalized_url;
    } catch {
      invalid += 1;
      return;
    }
    valid += 1;
    const lex = extractLexicalAnalysis(normUrl);
    if (lex.has_https) protocolCounts.https += 1;
    else protocolCounts.http += 1;
    for (const kw of lex.suspicious_keywords || []) {
      keywordCounts.set(kw, (keywordCounts.get(kw) || 0) + 1);
    }
    const tcls = normalizeThreatClass(labelCol ? rawLabel : null);
    threatCounts[tcls] += 1;
    if (labelCol && rawLabel) {
      const lk = rawLabel.toLowerCase();
      rawClassCounts.set(lk, (rawClassCounts.get(lk) || 0) + 1);
    }
    const featRow = rowFromLexical(lex, labelCol ? rawLabel : null);
    if (sampled.length < ANALYTICS_SAMPLE_LIMIT) {
      sampled.push(featRow);
    } else {
      const idx = Math.floor(rng() * valid);
      if (idx < ANALYTICS_SAMPLE_LIMIT) sampled[idx] = featRow;
    }
  };

  const stream = fs.createReadStream(filePath, { encoding: 'utf8', highWaterMark: 64 * 1024 });
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });

  for await (const rawLine of rl) {
    const line = rawLine.replace(/^\ufeff/, '');
    let obj = null;
    if (rec.format === 'csv') {
      if (!line.trim()) continue;
      const cells = parseCsvLine(line);
      if (!headers) {
        headers = cells.map((h, idx) => h || `column_${idx + 1}`);
        continue;
      }
      obj = {};
      for (let i = 0; i < headers.length; i += 1) obj[headers[i]] = cells[i] ?? '';
    } else if (rec.format === 'jsonl') {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        invalid += 1;
        continue;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        invalid += 1;
        continue;
      }
      if (!headers) headers = [];
      for (const k of Object.keys(parsed)) {
        if (!seenCols.has(k) && seenCols.size < 64) {
          seenCols.add(k);
          headers.push(k);
        }
      }
      obj = parsed;
    } else {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      if (!headers) {
        headers = ['url'];
        urlCol = 'url';
      }
      obj = { url: trimmed };
    }

    if (!urlCol && headers && headers.length > 0) {
      pendingSample.push(obj);
      if (pendingSample.length < 20) continue;
      const detected = detectColumns(headers, pendingSample);
      urlCol = detected.urlCol;
      labelCol = detected.labelCol;
      for (const sRow of pendingSample) handleRow(sRow);
      pendingSample.length = 0;
      continue;
    }
    handleRow(obj);
  }

  if (pendingSample.length > 0) {
    if (!urlCol && headers) {
      const detected = detectColumns(headers, pendingSample);
      urlCol = detected.urlCol;
      labelCol = detected.labelCol;
    }
    for (const sRow of pendingSample) handleRow(sRow);
  }

  return buildProfilePayload(sampled, {
    source: 'dataset',
    sourceName: rec.file_name,
    datasetId: rec.dataset_id,
    totalRecords: total,
    validRecords: valid,
    invalidRecords: invalid,
    missingUrlRecords: missing,
    protocolCounts,
    keywordCounts,
    rawClassCounts,
    threatCounts,
    labelColumn: labelCol,
  });
}

async function resolveAnalyticsProfile(datasetId) {
  if (datasetId && String(datasetId).trim()) {
    return profileDatasetNode(String(datasetId).trim());
  }
  return profileScanHistoryNode();
}

api.get('/analytics/overview', (_req, res) => {
  const datasets = Array.from(datasetStore.values())
    .reverse()
    .filter((d) => d.status === 'completed')
    .map((d) => ({
      dataset_id: d.dataset_id,
      file_name: d.file_name,
      format: d.format,
      status: d.status,
      total_records: d.total_records,
      valid_urls: d.valid_urls,
      label_column: d.label_column,
    }));
  res.json({
    capabilities: buildAnalyticsCapabilities(),
    ml_ready: false,
    scan_history_count: historyStore.length,
    datasets,
    chart_catalog: buildChartCatalog(),
  });
});

api.get('/analytics/profile', async (req, res) => {
  if (isRateLimited(req.ip || 'unknown')) {
    return res.status(429).json({ detail: 'Rate limit exceeded. Please wait before querying again.' });
  }
  try {
    return res.json(await resolveAnalyticsProfile(req.query?.dataset_id));
  } catch (err) {
    return res.status(err.statusCode || 400).json({ detail: err?.message || 'Failed to profile dataset.' });
  }
});

api.get('/analytics/distributions', async (req, res) => {
  if (isRateLimited(req.ip || 'unknown')) {
    return res.status(429).json({ detail: 'Rate limit exceeded. Please wait before querying again.' });
  }
  try {
    const prof = await resolveAnalyticsProfile(req.query?.dataset_id);
    return res.json({
      source: prof.source,
      source_name: prof.source_name,
      sample_size: prof.sample_size,
      has_labels: prof.has_labels,
      active_classes: prof.active_classes,
      distributions: prof.distributions,
      class_comparisons: prof.class_comparisons,
      protocol_distribution: prof.protocol_distribution,
      suspicious_keyword_frequency: prof.suspicious_keyword_frequency,
      threat_distribution: prof.threat_distribution,
    });
  } catch (err) {
    return res.status(err.statusCode || 400).json({ detail: err?.message || 'Failed to compute distributions.' });
  }
});

api.get('/analytics/correlations', async (req, res) => {
  if (isRateLimited(req.ip || 'unknown')) {
    return res.status(429).json({ detail: 'Rate limit exceeded. Please wait before querying again.' });
  }
  try {
    const prof = await resolveAnalyticsProfile(req.query?.dataset_id);
    return res.json({
      source: prof.source,
      source_name: prof.source_name,
      sample_size: prof.sample_size,
      ...prof.correlations,
    });
  } catch (err) {
    return res.status(err.statusCode || 400).json({ detail: err?.message || 'Failed to compute correlations.' });
  }
});

api.get('/analytics/evaluation', (_req, res) => {
  return res.json(buildUnavailableEvaluation());
});

api.post('/analytics/evaluate', (_req, res) => {
  return res.status(503).json(buildUnavailableEvaluation());
});

api.get('/analytics/charts', (_req, res) => {
  return res.json(buildChartCatalog());
});

api.get('/analytics/charts/:chartType', (req, res) => {
  const chartType = String(req.params.chartType || '');
  if (!ALLOWED_CHART_TYPES.has(chartType)) {
    return res.status(400).json({ detail: `Unsupported chart type '${chartType}'.` });
  }
  return res.status(503).json({
    detail:
      'Matplotlib PNG chart generation requires the Python backend with matplotlib installed. Real statistical data is served directly via /api/analytics/profile and /api/analytics/correlations.',
    chart_type: chartType,
    matplotlib_available: false,
  });
});

app.use('/api', api);

async function start() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    const indexPath = path.join(distDir, 'index.html');
    app.use(express.static(distDir));
    app.use((_req, res) => {
      if (fs.existsSync(indexPath)) {
        res.sendFile(indexPath);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`ThreatLens server listening on http://${HOST}:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start ThreatLens server:', err);
  process.exit(1);
});
