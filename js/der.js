// Minimal DER / ASN.1 reader, enough to read X.509 certificates and public keys.

import { b64ToBytes, bytesToHex, sha, fingerprint } from './util.js';

export function readTlv(bytes, offset = 0) {
  if (offset + 2 > bytes.length) throw new Error('truncated DER');
  const tag = bytes[offset];
  let len = bytes[offset + 1];
  let headerLen = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('unsupported DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | bytes[offset + 2 + i];
    headerLen += n;
  }
  const start = offset + headerLen;
  const end = start + len;
  if (end > bytes.length) throw new Error('truncated DER');
  return { tag, start, end, offset, headerLen, constructed: (tag & 0x20) !== 0 };
}

export function children(bytes, node) {
  const out = [];
  let p = node.start;
  while (p < node.end) {
    const c = readTlv(bytes, p);
    out.push(c);
    p = c.end;
  }
  return out;
}

export function slice(bytes, node) {
  return bytes.subarray(node.offset, node.end);
}

export function content(bytes, node) {
  return bytes.subarray(node.start, node.end);
}

export function decodeOid(b) {
  const parts = [];
  let v = 0;
  for (let i = 0; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) {
      if (parts.length === 0) {
        const first = v < 80 ? Math.floor(v / 40) : 2;
        parts.push(first, v - first * 40);
      } else parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

export const OIDS = {
  '1.2.840.113549.1.1.1': 'RSA',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.2.1': 'EC',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
  '1.3.101.112': 'Ed25519',
  '2.5.4.3': 'CN',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '1.2.840.113549.1.9.1': 'emailAddress',
  '0.9.2342.19200300.100.1.25': 'DC',
};

function readString(bytes, node) {
  const c = content(bytes, node);
  if (node.tag === 0x1e) {
    // BMPString (UTF-16BE)
    let s = '';
    for (let i = 0; i + 1 < c.length; i += 2) s += String.fromCharCode((c[i] << 8) | c[i + 1]);
    return s;
  }
  return new TextDecoder().decode(c);
}

function readName(bytes, node) {
  const parts = [];
  for (const rdnSet of children(bytes, node)) {
    for (const atv of children(bytes, rdnSet)) {
      const [oidNode, valNode] = children(bytes, atv);
      const oid = decodeOid(content(bytes, oidNode));
      parts.push(`${OIDS[oid] || oid}=${readString(bytes, valNode)}`);
    }
  }
  return parts.join(', ');
}

function readTime(bytes, node) {
  const s = new TextDecoder().decode(content(bytes, node));
  let y, rest;
  if (node.tag === 0x17) {
    const yy = parseInt(s.slice(0, 2), 10);
    y = yy >= 50 ? 1900 + yy : 2000 + yy;
    rest = s.slice(2);
  } else {
    y = parseInt(s.slice(0, 4), 10);
    rest = s.slice(4);
  }
  const mo = parseInt(rest.slice(0, 2), 10) - 1;
  const d = parseInt(rest.slice(2, 4), 10);
  const h = parseInt(rest.slice(4, 6), 10);
  const mi = parseInt(rest.slice(6, 8), 10);
  const se = parseInt(rest.slice(8, 10) || '0', 10);
  return Date.UTC(y, mo, d, h, mi, se);
}

/** Describe a SubjectPublicKeyInfo node. */
function describeSpki(bytes, spkiNode) {
  const [algSeq, bitStr] = children(bytes, spkiNode);
  const algKids = children(bytes, algSeq);
  const algOid = decodeOid(content(bytes, algKids[0]));
  const info = { algorithm: OIDS[algOid] || algOid, algorithmOid: algOid };
  if (info.algorithm === 'EC' && algKids[1] && algKids[1].tag === 0x06) {
    const curveOid = decodeOid(content(bytes, algKids[1]));
    info.curve = OIDS[curveOid] || curveOid;
  }
  if (info.algorithm === 'RSA') {
    try {
      // BIT STRING: first byte = unused bits, then RSAPublicKey SEQUENCE
      const inner = readTlv(bytes, bitStr.start + 1);
      const [mod] = children(bytes, inner);
      let m = content(bytes, mod);
      while (m.length && m[0] === 0) m = m.subarray(1);
      info.bits = m.length * 8;
    } catch {
      /* ignore */
    }
  }
  return info;
}

/** Parse a DER X.509 certificate into readable fields. */
export async function parseCertificate(der) {
  const cert = readTlv(der, 0);
  const [tbs, sigAlg] = children(der, cert);
  const t = children(der, tbs);
  let i = 0;
  let version = 1;
  if (t[0].tag === 0xa0) {
    const v = children(der, t[0])[0];
    version = content(der, v)[0] + 1;
    i = 1;
  }
  const serial = bytesToHex(content(der, t[i])).replace(/^00/, '').toUpperCase();
  const issuer = readName(der, t[i + 2]);
  const [nb, na] = children(der, t[i + 3]);
  const subject = readName(der, t[i + 4]);
  const spkiNode = t[i + 5];
  const sigOid = decodeOid(content(der, children(der, sigAlg)[0]));
  return {
    version,
    serial,
    issuer,
    subject,
    notBefore: readTime(der, nb),
    notAfter: readTime(der, na),
    selfSigned: issuer === subject,
    signatureAlgorithm: OIDS[sigOid] || sigOid,
    publicKey: describeSpki(der, spkiNode),
    spki: slice(der, spkiNode),
    sha256: fingerprint(await sha('SHA-256', der)),
    sha1: fingerprint(await sha('SHA-1', der)),
  };
}

export function describeSpkiBytes(spki) {
  return describeSpki(spki, readTlv(spki, 0));
}

/** Strip PEM armour (if any) and return DER bytes. */
export function pemToDer(text) {
  const body = text
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  return b64ToBytes(body);
}

export function pemLabel(text) {
  const m = /-----BEGIN ([^-]+)-----/.exec(text);
  return m ? m[1].trim() : null;
}

function encodeLength(n) {
  if (n < 0x80) return [n];
  const b = [];
  while (n > 0) {
    b.unshift(n & 0xff);
    n >>= 8;
  }
  return [0x80 | b.length, ...b];
}

function tlv(tag, body) {
  return Uint8Array.from([tag, ...encodeLength(body.length), ...body]);
}

/** Wrap a PKCS#1 RSAPublicKey in a SubjectPublicKeyInfo so WebCrypto can import it. */
export function pkcs1ToSpki(pkcs1) {
  const algId = Uint8Array.from([
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
  ]);
  const bitString = tlv(0x03, Uint8Array.from([0x00, ...pkcs1]));
  return tlv(0x30, Uint8Array.from([...algId, ...bitString]));
}
