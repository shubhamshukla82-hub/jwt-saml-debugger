// JWT decoding, diagnosis and signature verification. Runs fully in the browser.

import {
  b64urlToBytes,
  b64ToBytes,
  utf8Decode,
  utf8Encode,
  hexToBytes,
  relativeTime,
  duration,
  explainMismatch,
  sortFindings,
} from './util.js';
import { pemToDer, pemLabel, parseCertificate, pkcs1ToSpki, describeSpkiBytes } from './der.js';

export const HEADER_DOCS = {
  alg: 'Signing algorithm. Decides how the signature is checked.',
  typ: 'Token type, usually JWT. "at+jwt" marks an OAuth access token (RFC 9068).',
  kid: 'Key ID. Tells the receiver which key in the issuer\'s key set (JWKS) to verify with.',
  cty: 'Content type of the payload, used for nested tokens.',
  jku: 'URL of a key set. Receivers must never trust this without an allow-list.',
  jwk: 'A public key embedded in the token itself. Trusting it lets anyone sign tokens.',
  x5u: 'URL of an X.509 certificate chain.',
  x5c: 'X.509 certificate chain embedded in the header.',
  x5t: 'SHA-1 thumbprint of the signing certificate.',
  'x5t#S256': 'SHA-256 thumbprint of the signing certificate.',
  crit: 'Header fields the receiver must understand, or reject the token.',
  enc: 'Content encryption algorithm (encrypted tokens only).',
  zip: 'Compression applied before encryption.',
};

export const CLAIM_DOCS = {
  iss: 'Issuer: who created and signed the token.',
  sub: 'Subject: the user or client the token is about.',
  aud: 'Audience: who the token is meant for. Receivers should reject tokens not addressed to them.',
  exp: 'Expiry time. The token must be rejected after this.',
  nbf: 'Not before. The token must be rejected before this.',
  iat: 'Issued at: when the token was created.',
  jti: 'Unique token ID, useful for blocking replays.',
  azp: 'Authorized party: the client the token was issued to.',
  nonce: 'Value from the login request, used to stop replayed ID tokens.',
  auth_time: 'When the user actually authenticated.',
  acr: 'Authentication context class: how strong the login was.',
  amr: 'Authentication methods used, for example pwd, otp or mfa.',
  scope: 'OAuth scopes granted to this token.',
  scp: 'Scopes granted (Microsoft style).',
  roles: 'Roles assigned to the user or app.',
  groups: 'Groups the user belongs to.',
  permissions: 'Permissions granted to the token.',
  email: 'User\'s email address.',
  email_verified: 'Whether the identity provider verified the email.',
  name: 'User\'s display name.',
  given_name: 'First name.',
  family_name: 'Last name.',
  preferred_username: 'Username the user prefers to be shown.',
  sid: 'Session ID at the identity provider.',
  tid: 'Tenant ID (Microsoft Entra ID).',
  oid: 'Object ID of the user (Microsoft Entra ID).',
  upn: 'User principal name (Microsoft).',
  client_id: 'OAuth client the token was issued to.',
  cnf: 'Confirmation key: the token is bound to this key (proof of possession).',
  at_hash: 'Hash of the access token issued alongside this ID token.',
  c_hash: 'Hash of the authorization code.',
  act: 'Actor: who is acting on behalf of the subject (token exchange).',
  org_id: 'Organisation the user belongs to.',
  tenant: 'Tenant the token belongs to.',
  locale: 'User\'s locale.',
  picture: 'URL of the user\'s profile picture.',
  ver: 'Token format version.',
  idp: 'Upstream identity provider that authenticated the user.',
  appid: 'Application ID (Microsoft v1 tokens).',
};

export const TIME_CLAIMS = ['exp', 'nbf', 'iat', 'auth_time', 'updated_at'];

const ALGS = {
  HS256: { kind: 'hmac', hash: 'SHA-256' },
  HS384: { kind: 'hmac', hash: 'SHA-384' },
  HS512: { kind: 'hmac', hash: 'SHA-512' },
  RS256: { kind: 'rsa', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
  RS384: { kind: 'rsa', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' },
  RS512: { kind: 'rsa', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
  PS256: { kind: 'rsa', name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 },
  PS384: { kind: 'rsa', name: 'RSA-PSS', hash: 'SHA-384', saltLength: 48 },
  PS512: { kind: 'rsa', name: 'RSA-PSS', hash: 'SHA-512', saltLength: 64 },
  ES256: { kind: 'ec', hash: 'SHA-256', curve: 'P-256' },
  ES384: { kind: 'ec', hash: 'SHA-384', curve: 'P-384' },
  ES512: { kind: 'ec', hash: 'SHA-512', curve: 'P-521' },
  EdDSA: { kind: 'okp', curve: 'Ed25519' },
  Ed25519: { kind: 'okp', curve: 'Ed25519' },
};

export function algInfo(alg) {
  return ALGS[alg] || null;
}

/** Pull a token out of common wrappers: "Bearer x", quotes, an Authorization header line. */
export function cleanTokenInput(raw) {
  let s = (raw || '').trim();
  s = s.replace(/^authorization\s*:\s*/i, '');
  s = s.replace(/^bearer\s+/i, '');
  s = s.replace(/^["'`]+|["'`]+$/g, '');
  return s.replace(/\s+/g, '');
}

function decodeJsonPart(segment, label) {
  let bytes;
  try {
    bytes = b64urlToBytes(segment);
  } catch (e) {
    throw new Error(`The ${label} ${e.message}.`);
  }
  let text;
  try {
    text = utf8Decode(bytes);
  } catch {
    throw new Error(`The ${label} is not valid UTF-8 text.`);
  }
  try {
    return { json: JSON.parse(text), text };
  } catch {
    return { json: null, text };
  }
}

/** Decode without verifying. Returns { ok, error, ... }. */
export function parseJwt(raw) {
  const token = cleanTokenInput(raw);
  if (!token) return { ok: false, empty: true };
  const parts = token.split('.');
  if (parts.length === 5) {
    try {
      const h = decodeJsonPart(parts[0], 'header');
      if (!h.json) throw new Error('The header is not valid JSON.');
      return { ok: true, kind: 'JWE', token, parts, header: h.json, headerText: h.text };
    } catch (e) {
      return { ok: false, error: e.message, token };
    }
  }
  if (parts.length !== 3) {
    const hint = parts.length === 1
      ? 'A JWT has three parts separated by dots. This looks like an opaque token (a random string the server looks up), which cannot be decoded.'
      : `A JWT has three parts separated by dots, but this has ${parts.length}.`;
    return { ok: false, error: hint, token };
  }
  try {
    const h = decodeJsonPart(parts[0], 'header');
    if (!h.json || typeof h.json !== 'object' || Array.isArray(h.json)) {
      throw new Error('The header is not a JSON object, so this is not a JWT.');
    }
    const p = decodeJsonPart(parts[1], 'payload');
    let signature;
    try {
      signature = b64urlToBytes(parts[2]);
    } catch (e) {
      throw new Error(`The signature ${e.message}.`);
    }
    return {
      ok: true,
      kind: h.json.alg === 'none' ? 'unsecured' : 'JWS',
      token,
      parts,
      header: h.json,
      headerText: h.text,
      payload: p.json,
      payloadText: p.text,
      signature,
      size: token.length,
    };
  } catch (e) {
    return { ok: false, error: e.message, token };
  }
}

function asList(aud) {
  if (aud == null) return [];
  return Array.isArray(aud) ? aud.map(String) : [String(aud)];
}

/**
 * Diagnose a decoded token.
 * opts: { now (ms), skew (seconds), expectedIss, expectedAud }
 */
export function analyzeJwt(t, opts = {}) {
  const now = opts.now ?? Date.now();
  const skew = (opts.skew ?? 0) * 1000;
  const f = [];
  const add = (level, title, detail) => f.push({ level, title, detail });

  if (t.kind === 'JWE') {
    add('info', 'This is an encrypted token (JWE)',
      `Only the header can be read. The payload is encrypted with ${t.header.enc || 'an unknown method'} and needs the recipient's private key, which should never be pasted into a web page.`);
    return sortFindings(f);
  }

  const h = t.header;
  const p = t.payload;
  const alg = h.alg;

  // ---- header checks
  if (alg === undefined) add('error', 'No "alg" in the header', 'Every JWT must say which algorithm signed it. Libraries will reject this.');
  else if (String(alg).toLowerCase() === 'none') {
    add('error', 'The token is not signed (alg "none")',
      'Anyone can create or change this token. A receiver must reject it unless it was explicitly built to accept unsigned tokens, which is almost never safe.');
  } else if (!ALGS[alg]) add('warn', `Unusual algorithm "${alg}"`, 'Most libraries will not accept this algorithm. Check what the receiver allows.');

  if (alg && String(alg).toLowerCase() !== 'none' && t.signature && t.signature.length === 0) {
    add('error', 'The signature is empty', 'The header says the token is signed, but the third part is blank. It will fail verification.');
  }
  if (h.jku || h.x5u) add('warn', `Header points to a key URL (${h.jku ? 'jku' : 'x5u'})`,
    'If the receiver fetches keys from a URL inside the token, an attacker can point it at their own key. Only use keys from a fixed, trusted location.');
  if (h.jwk) add('warn', 'A public key is embedded in the header (jwk)',
    'Verifying with a key the token carries proves nothing: anyone can sign with their own key. The receiver must use the issuer\'s published keys.');
  if (h.crit) add('warn', 'Header has "crit" fields', `The receiver must understand ${asList(h.crit).join(', ')} or reject the token.`);
  if (ALGS[alg] && ALGS[alg].kind !== 'hmac' && !h.kid && !h.x5c && !h.x5t) {
    add('info', 'No key ID (kid)', 'Receivers that use a key set (JWKS) with several keys will not know which one to pick and may fail after a key rotation.');
  }
  if (h.typ && String(h.typ).toLowerCase() === 'at+jwt') add('info', 'This is an OAuth access token (typ at+jwt)', 'It is meant for an API, not for the app to read user details from.');

  if (!p) {
    add('warn', 'The payload is not JSON', 'Standard claims like exp and aud cannot be checked. The raw text is shown below.');
    return sortFindings(f);
  }

  // ---- time checks
  const timeCheck = (name) => {
    const v = p[name];
    if (v === undefined) return null;
    if (typeof v !== 'number' || !Number.isFinite(v)) {
      add('error', `"${name}" is not a number`, `${name} must be seconds since 1 Jan 1970 (a NumericDate), but it is ${JSON.stringify(v)}. Most libraries will reject the token.`);
      return null;
    }
    if (v > 1e11) {
      add('error', `"${name}" looks like milliseconds, not seconds`,
        `The value ${v} is about the year ${new Date(v).getUTCFullYear()} if read as milliseconds, but JWT times are in seconds. Read as seconds it is far in the future. Divide by 1000 where the token is created.`);
      return null;
    }
    return v * 1000;
  };
  const exp = timeCheck('exp');
  const nbf = timeCheck('nbf');
  const iat = timeCheck('iat');

  if (p.exp === undefined) add('warn', 'The token never expires (no exp)', 'If it leaks it can be used forever. Access tokens should be short lived.');
  if (exp !== null) {
    if (exp + skew <= now) add('error', `Expired ${relativeTime(exp, now)}`, `exp was ${new Date(exp).toISOString()}. Get a fresh token, or check the clock on the machine that rejected it.`);
    else if (exp - now < 5 * 60e3) add('info', `Expires ${relativeTime(exp, now)}`, 'It is still valid but will expire very soon.');
  }
  if (nbf !== null && nbf - skew > now) {
    add('error', `Not valid yet (starts ${relativeTime(nbf, now)})`,
      'nbf is in the future. This usually means the server that issued it and the one checking it have clocks that disagree. Allowing 30 to 60 seconds of clock skew usually fixes it.');
  }
  if (iat !== null && iat - skew > now + 60e3) add('warn', `Issued in the future (${relativeTime(iat, now)})`, 'The issuer\'s clock is ahead of yours. Some libraries reject tokens issued in the future.');
  if (exp !== null && iat !== null) {
    if (exp <= iat) add('error', 'Expiry is before the issue time', 'exp is earlier than iat, so the token was never valid.');
    else if (exp - iat > 24 * 3600e3) add('warn', `Long lifetime (${duration(exp - iat)})`, 'Access tokens usually live minutes to an hour. A long-lived token does more damage if it leaks.');
  }

  // ---- issuer / audience
  if (p.iss === undefined) add('warn', 'No issuer (iss)', 'Receivers cannot tell who issued it, and many will reject it.');
  if (opts.expectedIss) {
    if (p.iss === opts.expectedIss) add('ok', 'Issuer matches', String(p.iss));
    else {
      const why = explainMismatch(p.iss, opts.expectedIss);
      add('error', 'Issuer does not match', `Token says ${JSON.stringify(p.iss ?? null)} but you expect ${JSON.stringify(opts.expectedIss)}.${why ? ' ' + why : ''}`);
    }
  }
  const auds = asList(p.aud);
  if (!auds.length) add('warn', 'No audience (aud)', 'Without aud, a token meant for one app could be replayed against another.');
  if (opts.expectedAud) {
    if (auds.includes(opts.expectedAud)) add('ok', 'Audience matches', opts.expectedAud);
    else {
      const near = auds.map((a) => explainMismatch(a, opts.expectedAud)).find(Boolean);
      add('error', 'Audience does not match',
        `Token is for ${auds.length ? auds.map((a) => JSON.stringify(a)).join(', ') : 'no one'} but you expect ${JSON.stringify(opts.expectedAud)}. This is one of the most common reasons an API returns 401.${near ? ' ' + near : ''}`);
    }
  }
  if (p.sub === undefined) add('info', 'No subject (sub)', 'There is no stable ID for the user or client.');

  // ---- payload hygiene
  const sensitive = Object.keys(p).filter((k) => /pass(word)?|secret|ssn|card_?number|cvv|private_?key/i.test(k));
  if (sensitive.length) add('warn', 'Payload may contain secrets', `Claims named ${sensitive.join(', ')} are readable by anyone holding the token. A JWT is signed, not encrypted.`);
  if (t.size > 8000) add('warn', `Large token (${(t.size / 1024).toFixed(1)} KB)`, 'Many servers and proxies cap header size at 8 KB, which causes 431 or 400 errors. Users in many groups often hit this.');
  if (p.nonce !== undefined || p.at_hash !== undefined) add('info', 'Looks like an OpenID Connect ID token', 'ID tokens tell the app who logged in. They should not be sent to APIs as access tokens.');

  if (!f.some((x) => x.level === 'error' || x.level === 'warn')) {
    add('ok', 'No structural problems found', 'The token decodes cleanly and its times are valid. Verify the signature to be sure it has not been tampered with.');
  }
  return sortFindings(f);
}

// ---------------------------------------------------------------- verification

function decodeSecret(secret, encoding) {
  if (encoding === 'base64') return b64ToBytes(secret.trim());
  if (encoding === 'hex') return hexToBytes(secret.trim());
  return utf8Encode(secret);
}

function cleanJwk(k) {
  const out = { kty: k.kty, ext: true };
  for (const f of ['n', 'e', 'crv', 'x', 'y', 'k']) if (k[f] !== undefined) out[f] = k[f];
  return out;
}

/** Work out what kind of key text was pasted. */
export async function describeKeyInput(text, header = {}) {
  const s = (text || '').trim();
  if (!s) return { type: 'empty' };
  if (/PRIVATE KEY/.test(s)) return { type: 'private' };
  if (s.startsWith('{')) {
    let j;
    try {
      j = JSON.parse(s);
    } catch {
      return { type: 'bad', message: 'This looks like JSON but does not parse.' };
    }
    if (Array.isArray(j.keys)) {
      if (!j.keys.length) return { type: 'bad', message: 'The key set (JWKS) is empty.' };
      let key = header.kid ? j.keys.find((k) => k.kid === header.kid) : null;
      let note;
      if (!key && header.kid) {
        return { type: 'bad', message: `None of the ${j.keys.length} keys in this set has kid "${header.kid}". The issuer may have rotated keys, or this is the wrong key set.` };
      }
      if (!key) {
        if (j.keys.length > 1) note = `The token has no kid, so the first of ${j.keys.length} keys was used.`;
        key = j.keys[0];
      } else note = `Using the key with kid "${header.kid}" from the set.`;
      if (key.d) return { type: 'private' };
      return { type: 'jwk', jwk: key, note };
    }
    if (j.kty) {
      if (j.d) return { type: 'private' };
      if (j.kty === 'oct') return { type: 'secret-jwk', jwk: j };
      return { type: 'jwk', jwk: j };
    }
    return { type: 'bad', message: 'JSON was pasted, but it is not a JWK or a JWKS.' };
  }
  const label = pemLabel(s);
  if (label === 'PUBLIC KEY') {
    const spki = pemToDer(s);
    return { type: 'spki', spki, info: describeSpkiBytes(spki) };
  }
  if (label === 'RSA PUBLIC KEY') {
    const spki = pkcs1ToSpki(pemToDer(s));
    return { type: 'spki', spki, info: describeSpkiBytes(spki) };
  }
  if (label === 'CERTIFICATE' || (!label && /^MII[A-Za-z0-9+/=\s]{200,}$/.test(s))) {
    try {
      const cert = await parseCertificate(pemToDer(s));
      return { type: 'spki', spki: cert.spki, info: cert.publicKey, cert };
    } catch {
      return { type: 'bad', message: 'This looks like a certificate but could not be read.' };
    }
  }
  if (label) return { type: 'bad', message: `"${label}" keys are not supported here. Paste a PUBLIC KEY, CERTIFICATE or JWK.` };
  return { type: 'secret' };
}

function importParamsFor(info, spec) {
  if (info.kind === 'rsa') return { name: info.name, hash: info.hash };
  if (info.kind === 'ec') return { name: 'ECDSA', namedCurve: spec.curve || info.curve };
  if (info.kind === 'okp') return { name: 'Ed25519' };
  return null;
}

function verifyParamsFor(info) {
  if (info.kind === 'rsa') return info.name === 'RSA-PSS' ? { name: 'RSA-PSS', saltLength: info.saltLength } : { name: info.name };
  if (info.kind === 'ec') return { name: 'ECDSA', hash: info.hash };
  if (info.kind === 'okp') return { name: 'Ed25519' };
  return null;
}

/**
 * Verify the signature with whatever the user pasted.
 * Returns { status: 'valid'|'invalid'|'error', message, notes: [] }
 */
export async function verifyJwt(t, keyText, opts = {}) {
  const notes = [];
  if (!t.ok || t.kind === 'JWE') return { status: 'error', message: 'Only signed tokens (JWS) can be verified here.' };
  const alg = t.header.alg;
  if (!alg || String(alg).toLowerCase() === 'none') return { status: 'error', message: 'This token is unsigned, so there is nothing to verify. Treat it as untrusted.' };
  const info = ALGS[alg];
  if (!info) return { status: 'error', message: `The algorithm "${alg}" is not supported by this tool.` };

  let keyDesc;
  let usingX5c = false;
  if (!(keyText || '').trim() && Array.isArray(t.header.x5c) && t.header.x5c[0] && opts.allowX5c) {
    keyDesc = await describeKeyInput(`-----BEGIN CERTIFICATE-----\n${t.header.x5c[0]}\n-----END CERTIFICATE-----`, t.header);
    usingX5c = true;
  } else {
    keyDesc = await describeKeyInput(keyText, t.header);
  }

  if (keyDesc.type === 'empty') {
    return { status: 'error', message: info.kind === 'hmac' ? 'Paste the shared secret to check the signature.' : 'Paste the issuer\'s public key, certificate or JWKS to check the signature.' };
  }
  if (keyDesc.type === 'private') {
    return { status: 'error', message: 'That is a private key. Verification only needs the public key, and private keys should never be pasted into any website, including this one. Consider rotating it if it was shared.' };
  }
  if (keyDesc.type === 'bad') return { status: 'error', message: keyDesc.message };
  if (keyDesc.note) notes.push(keyDesc.note);

  const data = utf8Encode(`${t.parts[0]}.${t.parts[1]}`);
  const sig = t.signature;

  try {
    if (info.kind === 'hmac') {
      if (keyDesc.type === 'spki' || keyDesc.type === 'jwk') {
        return {
          status: 'error',
          message: `This token uses ${alg}, which is checked with a shared secret, but you pasted a public key. If a server ever verifies an HMAC token using its public key as the secret, attackers can forge tokens (the "algorithm confusion" attack). Make sure the receiver pins the expected algorithm.`,
        };
      }
      let keyBytes;
      if (keyDesc.type === 'secret-jwk') keyBytes = b64urlToBytes(keyDesc.jwk.k);
      else keyBytes = decodeSecret(keyText, opts.secretEncoding || 'utf8');
      if (keyBytes.length === 0) return { status: 'error', message: 'The secret is empty.' };
      const minBytes = { 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 }[info.hash];
      if (keyBytes.length < minBytes) notes.push(`The secret is ${keyBytes.length} bytes. ${alg} should use at least ${minBytes} random bytes; short secrets can be guessed offline.`);
      const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: info.hash }, false, ['verify']);
      const ok = await crypto.subtle.verify('HMAC', key, sig, data);
      if (!ok && (opts.secretEncoding || 'utf8') === 'utf8' && /^[A-Za-z0-9+/_-]{20,}={0,2}$/.test(keyText.trim())) {
        notes.push('The secret looks base64 encoded. Some providers (Auth0, Azure) give secrets as base64. Try switching the secret format to Base64.');
      }
      return ok
        ? { status: 'valid', message: 'Signature verified with the shared secret.', notes }
        : { status: 'invalid', message: 'Signature does not match this secret. Either the secret is wrong, its format is wrong, or the token was changed after it was signed.', notes };
    }

    if (keyDesc.type === 'secret' || keyDesc.type === 'secret-jwk') {
      return { status: 'error', message: `This token uses ${alg}, which is checked with a public key, not a password-style secret. Paste the issuer's public key (PEM), certificate, or JWKS. Providers publish these at a URL like /.well-known/jwks.json.` };
    }

    const spec = {};
    let key;
    if (keyDesc.type === 'jwk') {
      const jwk = cleanJwk(keyDesc.jwk);
      const kindOk = { rsa: 'RSA', ec: 'EC', okp: 'OKP' }[info.kind] === jwk.kty;
      if (!kindOk) return { status: 'error', message: `The token uses ${alg} but this is a ${jwk.kty} key. The key type and algorithm must match.` };
      if (info.kind === 'ec' && jwk.crv !== info.curve) return { status: 'error', message: `${alg} needs a ${info.curve} key, but this key is ${jwk.crv}.` };
      if (keyDesc.jwk.alg && keyDesc.jwk.alg !== alg) notes.push(`The key is labelled for ${keyDesc.jwk.alg} but the token uses ${alg}. Strict libraries will refuse this.`);
      key = await crypto.subtle.importKey('jwk', jwk, importParamsFor(info, spec), false, ['verify']);
    } else {
      const ki = keyDesc.info || {};
      const expectedAlg = { rsa: 'RSA', ec: 'EC', okp: 'Ed25519' }[info.kind];
      if (ki.algorithm && ki.algorithm !== expectedAlg && !(info.kind === 'rsa' && ki.algorithm === 'RSASSA-PSS')) {
        return { status: 'error', message: `The token uses ${alg} but this is ${ki.algorithm === 'EC' ? 'an EC' : 'a ' + ki.algorithm} key. The key type and algorithm must match.` };
      }
      if (info.kind === 'ec' && ki.curve && ki.curve !== info.curve) return { status: 'error', message: `${alg} needs a ${info.curve} key, but this key is ${ki.curve}.` };
      if (info.kind === 'rsa' && ki.bits && ki.bits < 2048) notes.push(`The RSA key is only ${ki.bits} bits. 2048 bits is the minimum considered safe.`);
      if (keyDesc.cert) {
        const now = opts.now ?? Date.now();
        if (keyDesc.cert.notAfter < now) notes.push(`The certificate expired on ${new Date(keyDesc.cert.notAfter).toDateString()}. The signature can still match, but many receivers reject expired certificates.`);
      }
      key = await crypto.subtle.importKey('spki', keyDesc.spki, importParamsFor(info, spec), false, ['verify']);
    }
    if (info.kind === 'ec') {
      const size = { 'P-256': 64, 'P-384': 96, 'P-521': 132 }[info.curve];
      if (sig.length !== size) {
        return { status: 'invalid', message: `An ${alg} signature should be ${size} bytes but this one is ${sig.length}. It may be DER encoded, which JWT does not allow (JWT uses raw r and s values).`, notes };
      }
    }
    const ok = await crypto.subtle.verify(verifyParamsFor(info), key, sig, data);
    if (usingX5c) notes.push('Checked against the certificate inside the token. That only proves the token matches the certificate it carries. It does not prove the certificate belongs to the issuer you trust.');
    return ok
      ? { status: 'valid', message: 'Signature verified with the public key.', notes }
      : { status: 'invalid', message: 'Signature does not match this key. Check that this is the issuer\'s current key (keys rotate), that the kid matches, and that the token was not edited.', notes };
  } catch (e) {
    if (/Ed25519/.test(String(e?.message || e)) || e?.name === 'NotSupportedError') {
      return { status: 'error', message: `Your browser could not run ${alg} verification. Try a recent version of Chrome, Edge, Firefox or Safari.`, notes };
    }
    return { status: 'error', message: `The key could not be used: ${e?.message || e}`, notes };
  }
}
