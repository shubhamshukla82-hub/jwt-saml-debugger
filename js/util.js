// Small shared helpers. No network, no dependencies.

const B64URL_RE = /^[A-Za-z0-9_-]*$/;
const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/** Decode base64url (JWT style, no padding) into bytes. Throws on bad input. */
export function b64urlToBytes(str) {
  if (!B64URL_RE.test(str)) {
    throw new Error('contains characters that are not valid base64url');
  }
  if (str.length % 4 === 1) throw new Error('has an impossible base64url length');
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  return b64ToBytes(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
}

/** Decode standard base64 (whitespace tolerated, url-safe letters tolerated). */
export function b64ToBytes(str) {
  let s = str.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (s.length % 4 !== 0) s += '='.repeat((4 - (s.length % 4)) % 4);
  if (!B64_RE.test(s)) throw new Error('is not valid base64');
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function bytesToB64url(bytes) {
  return bytesToB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function utf8Decode(bytes) {
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

export function utf8Encode(str) {
  return new TextEncoder().encode(str);
}

export function bytesToHex(bytes, sep = '') {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(sep);
}

export function hexToBytes(hex) {
  const clean = hex.replace(/[\s:]/g, '');
  if (!/^([0-9a-fA-F]{2})*$/.test(clean)) throw new Error('is not valid hex');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

export async function sha(algo, bytes) {
  return new Uint8Array(await crypto.subtle.digest(algo, bytes));
}

/** "AB:CD:..." upper-case colon fingerprint. */
export function fingerprint(bytes) {
  return bytesToHex(bytes, ':').toUpperCase();
}

/** Normalise a pasted fingerprint so "ab cd", "AB:CD" and "abcd" compare equal. */
export function normaliseFingerprint(fp) {
  return (fp || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase();
}

export function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Human "3 hours ago" / "in 5 minutes" relative to now (ms). */
export function relativeTime(targetMs, nowMs) {
  const diff = targetMs - nowMs;
  const abs = Math.abs(diff);
  const units = [
    ['year', 365 * 24 * 3600e3],
    ['month', 30 * 24 * 3600e3],
    ['day', 24 * 3600e3],
    ['hour', 3600e3],
    ['minute', 60e3],
    ['second', 1e3],
  ];
  if (abs < 1000) return 'just now';
  for (const [name, size] of units) {
    if (abs >= size || name === 'second') {
      const n = Math.floor(abs / size);
      const label = `${n} ${name}${n === 1 ? '' : 's'}`;
      return diff < 0 ? `${label} ago` : `in ${label}`;
    }
  }
  return '';
}

/** Duration in words, e.g. "1 hour 30 minutes". */
export function duration(ms) {
  const abs = Math.abs(ms);
  const parts = [];
  const d = Math.floor(abs / 86400e3);
  const h = Math.floor((abs % 86400e3) / 3600e3);
  const m = Math.floor((abs % 3600e3) / 60e3);
  const s = Math.floor((abs % 60e3) / 1e3);
  if (d) parts.push(`${d} day${d === 1 ? '' : 's'}`);
  if (h) parts.push(`${h} hour${h === 1 ? '' : 's'}`);
  if (m && parts.length < 2) parts.push(`${m} minute${m === 1 ? '' : 's'}`);
  if (!parts.length) parts.push(`${s} second${s === 1 ? '' : 's'}`);
  return parts.slice(0, 2).join(' ');
}

export function formatDate(ms) {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return 'invalid date';
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZoneName: 'short',
  });
}

export function isoUtc(ms) {
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? 'invalid' : d.toISOString().replace('.000Z', 'Z');
}

/** Compare two URLs/identifiers and explain near misses. Returns null when equal. */
export function explainMismatch(actual, expected) {
  if (actual === expected) return null;
  const a = String(actual ?? '');
  const e = String(expected ?? '');
  if (a.replace(/\/+$/, '') === e.replace(/\/+$/, '')) return 'They differ only by a trailing slash, which is enough to fail an exact match.';
  if (a.toLowerCase() === e.toLowerCase()) return 'They differ only in upper and lower case. Most libraries compare these exactly.';
  if (a.replace(/^http:/, 'https:') === e.replace(/^http:/, 'https:')) return 'One uses http and the other https.';
  if (a.trim() === e.trim()) return 'They differ only by spaces at the start or end.';
  return null;
}

export const LEVEL_ORDER = { error: 0, warn: 1, info: 2, ok: 3 };

export function sortFindings(list) {
  return [...list].sort((x, y) => LEVEL_ORDER[x.level] - LEVEL_ORDER[y.level]);
}
