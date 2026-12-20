// Run with: node --test test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createSign, sign as edSign, createHmac, X509Certificate } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseJwt, analyzeJwt, verifyJwt, describeKeyInput } from '../js/jwt.js';

const b64u = (b) => Buffer.from(b).toString('base64url');
const enc = (o) => b64u(JSON.stringify(o));
const now = Math.floor(Date.now() / 1000);
const basePayload = { iss: 'https://auth.example.com', sub: 'u1', aud: 'api', iat: now, exp: now + 600 };

function make(alg, header, payload, signer) {
  const input = `${enc({ alg, ...header })}.${enc(payload)}`;
  return `${input}.${b64u(signer(input))}`;
}

const titles = (f) => f.map((x) => `${x.level}:${x.title}`);

test('decodes and cleans Bearer prefix', () => {
  const tok = make('HS256', {}, basePayload, (i) => createHmac('sha256', 's'.repeat(32)).update(i).digest());
  const t = parseJwt(`Authorization: Bearer ${tok}`);
  assert.equal(t.ok, true);
  assert.equal(t.payload.sub, 'u1');
});

test('rejects garbage with a helpful message', () => {
  assert.match(parseJwt('abc123').error, /opaque/);
  assert.match(parseJwt('a.b').error, /three parts/);
  assert.match(parseJwt('!!.e30.x').error, /base64url/);
});

test('HS256 valid, wrong secret, base64 secret', async () => {
  const secret = 'x'.repeat(40);
  const tok = make('HS256', {}, basePayload, (i) => createHmac('sha256', secret).update(i).digest());
  const t = parseJwt(tok);
  assert.equal((await verifyJwt(t, secret)).status, 'valid');
  assert.equal((await verifyJwt(t, 'wrong-secret')).status, 'invalid');
  const raw = Buffer.from('k'.repeat(48));
  const tok2 = make('HS384', {}, basePayload, (i) => createHmac('sha384', raw).update(i).digest());
  assert.equal((await verifyJwt(parseJwt(tok2), raw.toString('base64'), { secretEncoding: 'base64' })).status, 'valid');
  const r = await verifyJwt(parseJwt(tok2), raw.toString('base64'));
  assert.equal(r.status, 'invalid');
  assert.ok(r.notes.some((n) => /base64/i.test(n)));
});

test('tampered payload fails', async () => {
  const secret = 'y'.repeat(40);
  const tok = make('HS256', {}, basePayload, (i) => createHmac('sha256', secret).update(i).digest());
  const [h, , s] = tok.split('.');
  const forged = `${h}.${enc({ ...basePayload, sub: 'admin' })}.${s}`;
  assert.equal((await verifyJwt(parseJwt(forged), secret)).status, 'invalid');
});

for (const [alg, opts, hash, pad] of [
  ['RS256', { modulusLength: 2048 }, 'sha256'],
  ['RS512', { modulusLength: 2048 }, 'sha512'],
  ['PS256', { modulusLength: 2048 }, 'sha256', 'pss'],
]) {
  test(`${alg} verifies with PEM, JWK, JWKS, and catches wrong key`, async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', opts);
    const signer = (i) => {
      const s = createSign(hash);
      s.update(i);
      return pad === 'pss'
        ? s.sign({ key: privateKey, padding: 6, saltLength: hash === 'sha256' ? 32 : 64 })
        : s.sign(privateKey);
    };
    const t = parseJwt(make(alg, { kid: 'k2' }, basePayload, signer));
    const pem = publicKey.export({ type: 'spki', format: 'pem' });
    assert.equal((await verifyJwt(t, pem)).status, 'valid', 'spki pem');
    const pkcs1 = publicKey.export({ type: 'pkcs1', format: 'pem' });
    assert.equal((await verifyJwt(t, pkcs1)).status, 'valid', 'pkcs1 pem');
    const jwk = publicKey.export({ format: 'jwk' });
    assert.equal((await verifyJwt(t, JSON.stringify({ ...jwk, alg, kid: 'k2' }))).status, 'valid', 'jwk');
    const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
    const jwks = JSON.stringify({ keys: [{ ...other, kid: 'k1' }, { ...jwk, kid: 'k2' }] });
    const r = await verifyJwt(t, jwks);
    assert.equal(r.status, 'valid', 'jwks picks kid');
    const miss = await verifyJwt(t, JSON.stringify({ keys: [{ ...other, kid: 'k1' }] }));
    assert.equal(miss.status, 'error');
    assert.match(miss.message, /kid "k2"/);
    assert.equal((await verifyJwt(t, JSON.stringify(other))).status, 'invalid', 'wrong key');
  });
}

for (const [alg, curve, hash] of [['ES256', 'P-256', 'sha256'], ['ES384', 'P-384', 'sha384'], ['ES512', 'P-521', 'sha512']]) {
  test(`${alg} verifies (raw r||s signature)`, async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: curve });
    const signer = (i) => {
      const s = createSign(hash);
      s.update(i);
      return s.sign({ key: privateKey, dsaEncoding: 'ieee-p1363' });
    };
    const t = parseJwt(make(alg, {}, basePayload, signer));
    assert.equal((await verifyJwt(t, publicKey.export({ type: 'spki', format: 'pem' }))).status, 'valid');
    assert.equal((await verifyJwt(t, JSON.stringify(publicKey.export({ format: 'jwk' })))).status, 'valid');
  });
}

test('ES256 with wrong curve key and DER signature are explained', async () => {
  const k = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const signer = (i) => {
    const s = createSign('sha256');
    s.update(i);
    return s.sign(k.privateKey); // DER, which JWT does not allow
  };
  const t = parseJwt(make('ES256', {}, basePayload, signer));
  const r = await verifyJwt(t, k.publicKey.export({ type: 'spki', format: 'pem' }));
  assert.equal(r.status, 'invalid');
  assert.match(r.message, /DER/);
  const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey.export({ type: 'spki', format: 'pem' });
  assert.match((await verifyJwt(t, p384)).message, /P-256/);
});

test('EdDSA verifies', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const t = parseJwt(make('EdDSA', {}, basePayload, (i) => edSign(null, Buffer.from(i), privateKey)));
  assert.equal((await verifyJwt(t, publicKey.export({ type: 'spki', format: 'pem' }))).status, 'valid');
});

test('algorithm confusion, private keys and secrets for RS are caught', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = publicKey.export({ type: 'spki', format: 'pem' });
  const hsTok = parseJwt(make('HS256', {}, basePayload, (i) => createHmac('sha256', pem).update(i).digest()));
  const r = await verifyJwt(hsTok, pem);
  assert.equal(r.status, 'error');
  assert.match(r.message, /algorithm confusion/);
  const rsTok = parseJwt(make('RS256', {}, basePayload, (i) => createSign('sha256').update(i).sign(privateKey)));
  assert.match((await verifyJwt(rsTok, privateKey.export({ type: 'pkcs8', format: 'pem' }))).message, /private key/);
  assert.match((await verifyJwt(rsTok, 'mysecret')).message, /public key/);
  assert.equal((await describeKeyInput(JSON.stringify(privateKey.export({ format: 'jwk' })))).type, 'private');
});

test('verifies with an X.509 certificate and with x5c header', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'jwt-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'), '-days', '2', '-subj', '/CN=test'], { stdio: 'ignore' });
  const key = readFileSync(join(dir, 'k.pem'), 'utf8');
  const cert = readFileSync(join(dir, 'c.pem'), 'utf8');
  const x5c = new X509Certificate(cert).raw.toString('base64');
  const t = parseJwt(make('RS256', { x5c: [x5c] }, basePayload, (i) => createSign('sha256').update(i).sign(key)));
  assert.equal((await verifyJwt(t, cert)).status, 'valid', 'pem cert');
  const r = await verifyJwt(t, '', { allowX5c: true });
  assert.equal(r.status, 'valid', 'x5c');
  assert.ok(r.notes.some((n) => /certificate inside the token/.test(n)));
});

test('diagnosis: expired, nbf, ms timestamps, alg none, audience, issuer', () => {
  const mk = (h, p) => parseJwt(`${enc(h)}.${enc(p)}.${b64u('sig')}`);
  const nowMs = Date.now();
  let f = titles(analyzeJwt(mk({ alg: 'HS256' }, { ...basePayload, exp: now - 120 }), { now: nowMs }));
  assert.ok(f.some((x) => x.startsWith('error:Expired')), f.join('|'));
  f = titles(analyzeJwt(mk({ alg: 'HS256' }, { ...basePayload, exp: now - 20 }), { now: nowMs, skew: 60 }));
  assert.ok(!f.some((x) => x.startsWith('error:Expired')), 'skew tolerates');
  f = titles(analyzeJwt(mk({ alg: 'HS256' }, { ...basePayload, nbf: now + 600 }), { now: nowMs }));
  assert.ok(f.some((x) => x.startsWith('error:Not valid yet')));
  f = titles(analyzeJwt(mk({ alg: 'HS256' }, { ...basePayload, exp: (now + 600) * 1000 }), { now: nowMs }));
  assert.ok(f.some((x) => /milliseconds/.test(x)));
  f = titles(analyzeJwt(parseJwt(`${enc({ alg: 'none' })}.${enc(basePayload)}.`), { now: nowMs }));
  assert.ok(f.some((x) => /not signed/.test(x)));
  const af = analyzeJwt(mk({ alg: 'HS256' }, basePayload), { now: nowMs, expectedAud: 'api2', expectedIss: 'https://auth.example.com/' });
  assert.ok(af.some((x) => x.title === 'Audience does not match'));
  const iss = af.find((x) => x.title === 'Issuer does not match');
  assert.match(iss.detail, /trailing slash/);
  f = titles(analyzeJwt(mk({ alg: 'HS256' }, basePayload), { now: nowMs, expectedAud: 'api' }));
  assert.ok(f.includes('ok:Audience matches'));
  f = titles(analyzeJwt(mk({ alg: 'RS256', jku: 'https://evil' }, { sub: 'x' }), { now: nowMs }));
  assert.ok(f.some((x) => /key URL/.test(x)) && f.some((x) => /never expires/.test(x)));
});

test('JWE header is read', () => {
  const t = parseJwt(`${enc({ alg: 'RSA-OAEP', enc: 'A256GCM' })}.aaa.bbb.ccc.ddd`);
  assert.equal(t.kind, 'JWE');
  assert.match(analyzeJwt(t)[0].title, /encrypted/);
});
