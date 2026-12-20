// UI wiring. All rendering uses DOM nodes and textContent, never innerHTML with user data
// (the one exception is prettyXml output, which escapes every value itself).

import { parseJwt, analyzeJwt, verifyJwt, describeKeyInput, algInfo, HEADER_DOCS, CLAIM_DOCS, TIME_CLAIMS } from './jwt.js';
import { decodeSamlInput, parseSaml, analyzeSaml, readCertificates, prettyXml, algName, nameIdFormatName } from './saml.js';
import { JWT_SAMPLES, SAML_SAMPLES } from './samples.js';
import { relativeTime, formatDate, isoUtc } from './util.js';

const $ = (id) => document.getElementById(id);

/** Tiny element builder. */
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/** On narrow screens the results sit below the inputs, so bring them into view. */
function revealOnMobile(id) {
  if (window.matchMedia('(max-width: 900px)').matches) {
    $(id).scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  }
}

function debounce(fn, ms) {
  let t;
  return (...a) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...a), ms);
  };
}

function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toast.t);
  toast.t = setTimeout(() => t.classList.remove('show'), 1600);
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('Copied');
  } catch {
    toast('Copy is blocked in this browser');
  }
}

const copyBtn = (getText, label = 'Copy') => h('button', { type: 'button', class: 'copy-btn', onclick: () => copy(getText()) }, label);

const ICON = { error: '!', warn: '!', info: 'i', ok: '✓' };

function findingsCard(findings) {
  return h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-a' }), 'Diagnosis')),
    h('ul', { class: 'findings' },
      findings.map((f) => h('li', { class: `finding f-${f.level}` },
        h('span', { class: 'ic', 'aria-hidden': 'true' }, ICON[f.level]),
        h('div', {}, h('h3', {}, f.title), f.detail ? h('p', {}, f.detail) : null),
      )),
    ),
  );
}

function summaryCard(findings, title, subtitle, tags = []) {
  const errors = findings.filter((f) => f.level === 'error').length;
  const warns = findings.filter((f) => f.level === 'warn').length;
  let cls = 's-ok';
  let badge = '✓';
  let headline = title;
  if (errors) {
    cls = 's-error';
    badge = String(errors);
    headline = `${errors} problem${errors === 1 ? '' : 's'} will make this fail`;
  } else if (warns) {
    cls = 's-warn';
    badge = String(warns);
    headline = `${warns} thing${warns === 1 ? '' : 's'} worth a look`;
  }
  return h('div', { class: `card summary ${cls}` },
    h('div', { class: 'badge', 'aria-hidden': 'true' }, badge),
    h('div', {},
      h('h2', {}, headline),
      subtitle ? h('p', {}, subtitle) : null,
      tags.length ? h('div', { class: 'tags' }, tags.filter(Boolean).map((t) => h('span', { class: 'tag' }, t))) : null,
    ),
  );
}

function emptyState(title, text) {
  return h('div', { class: 'card empty' },
    (() => {
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '1.5');
      const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      p.setAttribute('d', 'M15.75 5.25a3 3 0 0 1 3 3m3 0a6 6 0 0 1-7.03 5.91c-.57-.1-1.17.03-1.58.44L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.82c0-.6.24-1.17.66-1.6l6.07-6.06c.4-.41.54-1.01.44-1.58A6 6 0 1 1 21.75 8.25Z');
      svg.append(p);
      return svg;
    })(),
    h('h2', {}, title),
    h('p', {}, text),
  );
}

function errorCard(title, text) {
  return h('div', { class: 'card' }, h('div', { class: 'error-box' }, h('strong', {}, title), text));
}

function valueNode(v) {
  if (Array.isArray(v) && v.every((x) => typeof x !== 'object' || x === null)) {
    return h('div', { class: 'chips' }, v.map((x) => h('span', {}, String(x))));
  }
  if (typeof v === 'object' && v !== null) return h('span', { class: 'val' }, JSON.stringify(v));
  return h('span', { class: 'val' }, JSON.stringify(v));
}

function claimsTable(obj, docs, now, timeKeys = []) {
  const rows = Object.entries(obj).map(([k, v]) => {
    const td = h('td', {});
    if (k === 'scope' && typeof v === 'string' && v.includes(' ')) td.append(valueNode(v.split(/\s+/)));
    else td.append(valueNode(v));
    if (timeKeys.includes(k) && typeof v === 'number' && v < 1e11) {
      td.append(h('span', { class: 'sub' }, `${formatDate(v * 1000)} (${relativeTime(v * 1000, now)})`));
    }
    if (docs[k]) td.append(h('span', { class: 'doc' }, docs[k]));
    return h('tr', {}, h('th', { scope: 'row' }, k), td);
  });
  return h('table', { class: 'kv' }, h('tbody', {}, rows));
}

function rawBlock(label, text) {
  return h('details', { class: 'raw-wrap' },
    h('summary', {}, label),
    h('div', { class: 'section-title' }, h('span'), copyBtn(() => text)),
    h('pre', { class: 'raw' }, text),
  );
}

function timelineCard(points, now, title = 'Timeline') {
  const items = points.filter((p) => p.t != null && !Number.isNaN(p.t));
  if (!items.length) return null;
  items.push({ label: 'Now (your device clock)', t: now, now: true });
  items.sort((a, b) => a.t - b.t);
  return h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-a' }), title)),
    h('ul', { class: 'timeline' },
      items.map((p) => h('li', { class: p.now ? 'now' : p.bad ? 'bad' : p.t < now ? 'past' : '' },
        h('strong', {}, p.label),
        p.now ? h('span', { class: 'when' }, formatDate(p.t)) : h('span', { class: 'when' }, `${formatDate(p.t)} · ${relativeTime(p.t, now)}`),
      )),
    ),
  );
}

// ============================================================ theme + tabs

function setupTheme() {
  $('theme-toggle').addEventListener('click', () => {
    const root = document.documentElement;
    const current = root.getAttribute('data-theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const next = current === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    try {
      localStorage.setItem('theme', next);
    } catch {
      /* ignore */
    }
  });
}

function setupTabs() {
  const tabs = [$('tab-jwt'), $('tab-saml')];
  const select = (tab, focus) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      $(t.getAttribute('aria-controls')).hidden = !on;
    }
    if (focus) tab.focus();
    history.replaceState(null, '', tab.id === 'tab-saml' ? '#saml' : '#jwt');
  };
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => select(t));
    t.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        select(tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length], true);
      }
    });
  });
  if (location.hash === '#saml') select($('tab-saml'));
}

// ============================================================ JWT

let jwtState = null;

function renderColoredToken(t) {
  const box = $('jwt-colored');
  box.replaceChildren();
  if (!t || !t.ok || t.kind === 'JWE') {
    box.classList.remove('show');
    return;
  }
  box.append(
    h('span', { class: 't-h' }, t.parts[0]), h('span', { class: 't-dot' }, '.'),
    h('span', { class: 't-p' }, t.parts[1]), h('span', { class: 't-dot' }, '.'),
    h('span', { class: 't-s' }, t.parts[2]),
  );
  box.classList.add('show');
}

function tokenKindLabel(t) {
  const p = t.payload || {};
  if (String(t.header.typ || '').toLowerCase() === 'at+jwt') return 'OAuth access token';
  if (p.nonce !== undefined || p.at_hash !== undefined) return 'OpenID Connect ID token';
  if (p.scope !== undefined || p.scp !== undefined) return 'Access token';
  return 'JWT';
}

function renderJwt() {
  const out = $('jwt-output');
  const t = parseJwt($('jwt-input').value);
  jwtState = t;
  renderColoredToken(t);
  $('jwt-use-x5c').hidden = !(t.ok && Array.isArray(t.header?.x5c) && t.header.x5c.length);
  updateKeyUi();
  if (t.empty) {
    out.replaceChildren(emptyState('Paste a token to start', 'You will see what is inside it, whether it is still valid, and the most likely reason it is being rejected.'));
    $('jwt-verify-result').replaceChildren();
    return;
  }
  if (!t.ok) {
    out.replaceChildren(errorCard('This could not be decoded', t.error));
    $('jwt-verify-result').replaceChildren();
    return;
  }
  const now = Date.now();
  const findings = analyzeJwt(t, {
    now,
    skew: Number($('jwt-skew').value) || 0,
    expectedIss: $('jwt-iss').value.trim(),
    expectedAud: $('jwt-aud').value.trim(),
  });

  const cards = [];
  if (t.kind === 'JWE') {
    cards.push(summaryCard(findings, 'Encrypted token', 'Only the header can be read.', ['JWE', t.header.alg, t.header.enc]));
    cards.push(findingsCard(findings));
    cards.push(h('div', { class: 'card' },
      h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-h' }), 'Header')),
      claimsTable(t.header, HEADER_DOCS, now),
    ));
    out.replaceChildren(...cards);
    return;
  }

  const p = t.payload || {};
  const expMs = typeof p.exp === 'number' && p.exp < 1e11 ? p.exp * 1000 : null;
  const sub = expMs ? (expMs > now ? `Expires ${relativeTime(expMs, now)}.` : `Expired ${relativeTime(expMs, now)}.`) : t.payload ? 'No expiry set.' : '';
  cards.push(summaryCard(findings, 'This token looks healthy', sub, [tokenKindLabel(t), t.header.alg ? `alg ${t.header.alg}` : null, t.header.kid ? `kid ${t.header.kid}` : null, `${t.size.toLocaleString()} characters`]));
  cards.push(findingsCard(findings));

  const tl = timelineCard([
    { label: 'Issued (iat)', t: typeof p.iat === 'number' && p.iat < 1e11 ? p.iat * 1000 : null },
    { label: 'Valid from (nbf)', t: typeof p.nbf === 'number' && p.nbf < 1e11 ? p.nbf * 1000 : null },
    { label: 'Logged in (auth_time)', t: typeof p.auth_time === 'number' && p.auth_time < 1e11 ? p.auth_time * 1000 : null },
    { label: 'Expires (exp)', t: expMs, bad: expMs !== null && expMs <= now },
  ], now);
  if (tl) cards.push(tl);

  cards.push(h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-h' }), 'Header'), copyBtn(() => JSON.stringify(t.header, null, 2), 'Copy JSON')),
    claimsTable(t.header, HEADER_DOCS, now),
  ));

  const payloadCard = h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-p' }), 'Payload (claims)'), copyBtn(() => (t.payload ? JSON.stringify(t.payload, null, 2) : t.payloadText), 'Copy JSON')),
  );
  if (t.payload && typeof t.payload === 'object' && !Array.isArray(t.payload)) {
    payloadCard.append(claimsTable(t.payload, CLAIM_DOCS, now, TIME_CLAIMS));
    payloadCard.append(rawBlock('Show raw JSON', JSON.stringify(t.payload, null, 2)));
  } else {
    payloadCard.append(h('pre', { class: 'raw' }, t.payloadText));
  }
  cards.push(payloadCard);

  cards.push(h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-s' }), 'Signature')),
    h('p', { class: 'hint' },
      t.signature.length
        ? `${t.signature.length} bytes. Decoding a JWT does not prove it is genuine. Use "Verify signature" on the left with the issuer's key.`
        : 'There is no signature.'),
  ));
  out.replaceChildren(...cards);
}

async function updateKeyUi() {
  const t = jwtState;
  const info = t && t.ok ? algInfo(t.header?.alg) : null;
  $('jwt-secret-enc-wrap').hidden = !(info && info.kind === 'hmac');
  const keyText = $('jwt-key').value;
  const kindEl = $('jwt-key-kind');
  if (!keyText.trim()) {
    kindEl.textContent = info ? (info.kind === 'hmac' ? 'needs the shared secret' : 'needs the public key') : '';
    return;
  }
  const d = await describeKeyInput(keyText, t?.header || {});
  kindEl.textContent = {
    spki: d.cert ? 'certificate' : `public key${d.info?.algorithm ? ` (${d.info.algorithm}${d.info.bits ? ` ${d.info.bits}-bit` : ''}${d.info.curve ? ` ${d.info.curve}` : ''})` : ''}`,
    jwk: `JWK (${d.jwk?.kty})`,
    'secret-jwk': 'JWK secret',
    secret: 'shared secret',
    private: 'private key!',
    bad: 'not recognised',
  }[d.type] || '';
}

let verifySeq = 0;
async function runVerify(allowX5c = false) {
  const box = $('jwt-verify-result');
  const t = jwtState;
  const keyText = $('jwt-key').value;
  if (!t || !t.ok || (!keyText.trim() && !allowX5c)) {
    box.replaceChildren();
    box.className = 'verify-result';
    return;
  }
  const seq = ++verifySeq;
  const r = await verifyJwt(t, keyText, { secretEncoding: $('jwt-secret-enc').value, allowX5c });
  if (seq !== verifySeq) return;
  box.className = `verify-result ${r.status}`;
  const title = { valid: 'Signature is valid', invalid: 'Signature is NOT valid', error: 'Could not verify' }[r.status];
  box.replaceChildren(h('strong', {}, title), r.message);
  if (r.notes && r.notes.length) box.append(h('ul', {}, r.notes.map((n) => h('li', {}, n))));
}

function setupJwt() {
  const rerender = debounce(() => {
    renderJwt();
    runVerify();
  }, 120);
  $('jwt-input').addEventListener('input', rerender);
  for (const id of ['jwt-iss', 'jwt-aud', 'jwt-skew']) $(id).addEventListener('input', debounce(renderJwt, 150));
  const reverify = debounce(() => {
    updateKeyUi();
    runVerify();
  }, 200);
  $('jwt-key').addEventListener('input', reverify);
  $('jwt-secret-enc').addEventListener('change', () => runVerify());
  $('jwt-use-x5c').addEventListener('click', () => {
    $('jwt-key').value = '';
    updateKeyUi();
    runVerify(true);
  });
  document.querySelectorAll('[data-jwt-sample]').forEach((b) => b.addEventListener('click', async () => {
    const s = await JWT_SAMPLES[b.dataset.jwtSample]();
    $('jwt-input').value = s.token;
    $('jwt-key').value = s.key || '';
    $('jwt-secret-enc').value = 'utf8';
    $('jwt-iss').value = s.expectedIss || '';
    $('jwt-aud').value = s.expectedAud || '';
    if (s.expectedIss || s.expectedAud) $('jwt-expect').open = true;
    renderJwt();
    await runVerify();
    revealOnMobile('jwt-output');
  }));
  document.querySelector('[data-clear="jwt"]').addEventListener('click', () => {
    for (const id of ['jwt-input', 'jwt-key', 'jwt-iss', 'jwt-aud']) $(id).value = '';
    renderJwt();
    runVerify();
    $('jwt-input').focus();
  });
  renderJwt();
}

// ============================================================ SAML

function samlRow(label, value, extra) {
  if (value == null || value === '') return null;
  const td = h('td', {}, h('span', { class: 'val' }, value));
  if (extra) td.append(h('span', { class: 'sub' }, extra));
  return h('tr', {}, h('th', { scope: 'row' }, label), td);
}

function timeExtra(v, now) {
  const t = Date.parse(v);
  return Number.isNaN(t) ? 'not a valid time' : `${formatDate(t)} (${relativeTime(t, now)})`;
}

function table(rows) {
  const r = rows.filter(Boolean);
  return r.length ? h('table', { class: 'kv' }, h('tbody', {}, r)) : null;
}

function samlOverview(m, now) {
  return h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-h' }), m.type === 'AuthnRequest' ? 'Request' : 'Message')),
    table([
      samlRow('Type', m.type),
      samlRow('Issuer', m.issuer),
      samlRow('Destination', m.destination),
      samlRow('InResponseTo', m.inResponseTo),
      samlRow('IssueInstant', m.issueInstant, m.issueInstant ? timeExtra(m.issueInstant, now) : null),
      samlRow('ID', m.id),
      m.status ? samlRow('Status', m.status.subCode ? `${m.status.code} / ${m.status.subCode}` : m.status.code, m.status.message) : null,
      m.request?.acsUrl ? samlRow('ACS URL', m.request.acsUrl) : null,
      m.request?.protocolBinding ? samlRow('Reply binding', m.request.protocolBinding) : null,
      m.request?.nameIdFormat ? samlRow('NameID format asked', nameIdFormatName(m.request.nameIdFormat)) : null,
      m.request?.forceAuthn ? samlRow('ForceAuthn', m.request.forceAuthn) : null,
      m.request?.isPassive ? samlRow('IsPassive', m.request.isPassive) : null,
      m.request?.requestedContext?.length ? samlRow('Requested login strength', m.request.requestedContext.map((c) => c.split(':').pop()).join(', '), m.request.comparison ? `comparison: ${m.request.comparison}` : null) : null,
    ]),
  );
}

function assertionCards(a, idx, total, now) {
  const label = total > 1 ? ` ${idx + 1}` : '';
  const cards = [];
  const conf = a.confirmations[0];
  cards.push(h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-p' }), `Assertion${label}: who logged in`)),
    table([
      samlRow('NameID', a.subject.nameId || (a.subject.encrypted ? '(encrypted)' : '(missing)'), a.subject.format ? nameIdFormatName(a.subject.format) : null),
      samlRow('Issuer', a.issuer),
      samlRow('Audience', a.conditions?.audiences?.join(', ')),
      samlRow('Recipient', conf?.recipient),
      samlRow('Confirmation', conf?.method),
      samlRow('InResponseTo', conf?.inResponseTo),
      samlRow('Login method', a.authn?.classRef ? a.authn.classRef.split(':').pop() : null),
      samlRow('SessionIndex', a.authn?.sessionIndex),
      samlRow('Assertion ID', a.id),
    ]),
  ));
  const tl = timelineCard([
    { label: 'User authenticated (AuthnInstant)', t: Date.parse(a.authn?.instant) },
    { label: 'Assertion issued', t: Date.parse(a.issueInstant) },
    { label: 'Valid from (NotBefore)', t: Date.parse(a.conditions?.notBefore) },
    { label: 'Valid until (NotOnOrAfter)', t: Date.parse(a.conditions?.notOnOrAfter), bad: Date.parse(a.conditions?.notOnOrAfter) <= now },
    { label: 'Must be used by (SubjectConfirmation)', t: Date.parse(conf?.notOnOrAfter), bad: Date.parse(conf?.notOnOrAfter) <= now },
    { label: 'IdP session ends', t: Date.parse(a.authn?.sessionNotOnOrAfter) },
  ], now, `Assertion${label}: timeline`);
  if (tl) cards.push(tl);
  const attrCard = h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-p' }), `Attributes${label}`), a.attributes.length ? h('span', { class: 'muted small' }, `${a.attributes.length}`) : null),
  );
  if (a.attributes.length) {
    attrCard.append(h('table', { class: 'kv' }, h('tbody', {},
      a.attributes.map((at) => {
        const td = h('td', {}, at.values.length > 1 ? h('div', { class: 'chips' }, at.values.map((v) => h('span', {}, v ?? ''))) : h('span', { class: 'val' }, at.values[0] ?? '(empty)'));
        if (at.friendlyName) td.append(h('span', { class: 'doc' }, `Friendly name: ${at.friendlyName}`));
        return h('tr', {}, h('th', { scope: 'row' }, at.name || '(no name)'), td);
      }),
    )));
  } else attrCard.append(h('p', { class: 'hint' }, 'No attributes. Only the NameID identifies the user.'));
  cards.push(attrCard);
  return cards;
}

function signatureCard(m, certs, now) {
  const sigs = [];
  if (m.signature) sigs.push(['Response', m.signature]);
  m.assertions.forEach((a, i) => a.signature && sigs.push([m.assertions.length > 1 ? `Assertion ${i + 1}` : 'Assertion', a.signature]));
  const card = h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-s' }), 'Signature and certificate')),
  );
  if (!sigs.length) card.append(h('p', { class: 'hint' }, 'No signature found.'));
  for (const [where, s] of sigs) {
    card.append(table([
      samlRow(`${where} signed with`, algName(s.signatureMethod)),
      samlRow('Digest', algName(s.digestMethod)),
      samlRow('Signs element', s.referenceUri || '(whole document)'),
    ]));
  }
  for (const c of certs) {
    if (c.error) {
      card.append(h('div', { class: 'cert' }, h('h3', {}, c.where), h('p', { class: 'hint' }, c.error)));
      continue;
    }
    const exp = c.notAfter < now;
    card.append(h('div', { class: 'cert' },
      h('h3', {}, `Certificate in ${c.where.toLowerCase()}`),
      table([
        samlRow('Subject', c.subject),
        samlRow('Issued by', c.selfSigned ? 'Self-signed (normal for SAML)' : c.issuer),
        samlRow('Valid from', formatDate(c.notBefore)),
        samlRow('Valid until', formatDate(c.notAfter), exp ? `Expired ${relativeTime(c.notAfter, now)}` : relativeTime(c.notAfter, now)),
        samlRow('Key', `${c.publicKey.algorithm}${c.publicKey.bits ? ` ${c.publicKey.bits}-bit` : ''}${c.publicKey.curve ? ` ${c.publicKey.curve}` : ''}`),
        samlRow('Signed with', c.signatureAlgorithm),
      ]),
      h('div', { class: 'fp' }, h('span', { class: 'small muted' }, 'SHA-256'), h('code', {}, c.sha256), copyBtn(() => c.sha256)),
      h('div', { class: 'fp' }, h('span', { class: 'small muted' }, 'SHA-1'), h('code', {}, c.sha1), copyBtn(() => c.sha1)),
    ));
  }
  if (sigs.length) {
    card.append(h('p', { class: 'hint small' }, 'Compare a fingerprint with the one in your app\'s SAML settings. This page does not check the signature value itself, so a matching certificate does not prove the message was not altered.'));
  }
  return card;
}

let samlSeq = 0;
async function renderSaml() {
  const seq = ++samlSeq;
  const out = $('saml-output');
  const stepsEl = $('saml-steps');
  const decoded = await decodeSamlInput($('saml-input').value);
  if (seq !== samlSeq) return;
  stepsEl.replaceChildren();
  if (decoded.empty) {
    out.replaceChildren(emptyState('Paste a SAML message to start', 'Grab the SAMLResponse from your browser\'s network tab (the POST to your app\'s ACS URL) or from a SAML tracer extension.'));
    return;
  }
  if (decoded.error) {
    out.replaceChildren(errorCard('This could not be decoded', decoded.error));
    return;
  }
  stepsEl.append(...decoded.steps.map((s) => h('span', {}, s)));
  const m = parseSaml(decoded.xml);
  if (!m.ok) {
    out.replaceChildren(errorCard(m.doctype ? 'Unsafe XML' : 'This is not a SAML 2.0 message', m.error));
    return;
  }
  const certs = await readCertificates(m);
  if (seq !== samlSeq) return;
  const now = Date.now();
  const findings = analyzeSaml(m, {
    now,
    skew: Number($('saml-skew').value) || 0,
    expectedAudience: $('saml-aud').value.trim(),
    expectedAcs: $('saml-acs').value.trim(),
    expectedIssuer: $('saml-iss').value.trim(),
    expectedRequestId: $('saml-rid').value.trim(),
    expectedFingerprint: $('saml-fp').value.trim(),
    certs,
  });
  const a0 = m.assertions[0];
  const statusText = m.status ? (m.status.code === 'Success' ? 'IdP status: Success' : `IdP status: ${m.status.subCode || m.status.code}`) : null;
  const subtitle = m.type === 'Response'
    ? (a0?.subject?.nameId ? `Login for ${a0.subject.nameId}.` : m.encryptedAssertions ? 'The assertion is encrypted.' : '')
    : '';
  const cards = [
    summaryCard(findings, m.type === 'Response' ? 'This response looks healthy' : `Decoded ${m.type}`, subtitle, [m.type, statusText, m.issuer ? `from ${m.issuer}` : null]),
    findingsCard(findings),
    samlOverview(m, now),
  ];
  m.assertions.forEach((a, i) => cards.push(...assertionCards(a, i, m.assertions.length, now)));
  if (m.type !== 'AuthnRequest' || m.signature) cards.push(signatureCard(m, certs, now));
  const xmlCard = h('div', { class: 'card' },
    h('div', { class: 'section-title' }, h('h2', {}, h('span', { class: 'dot dot-a' }), 'XML'), copyBtn(() => decoded.xml, 'Copy XML')),
  );
  const details = h('details', { class: 'raw-wrap' }, h('summary', {}, 'Show formatted XML'));
  const pre = h('pre', { class: 'raw' });
  pre.innerHTML = prettyXml(m.doc); // prettyXml escapes all text and attribute values
  details.append(pre);
  xmlCard.append(details);
  cards.push(xmlCard);
  out.replaceChildren(...cards);
}

function setupSaml() {
  const rerender = debounce(renderSaml, 150);
  $('saml-input').addEventListener('input', rerender);
  for (const id of ['saml-aud', 'saml-acs', 'saml-iss', 'saml-fp', 'saml-rid', 'saml-skew']) $(id).addEventListener('input', rerender);
  document.querySelectorAll('[data-saml-sample]').forEach((b) => b.addEventListener('click', async () => {
    const s = await SAML_SAMPLES[b.dataset.samlSample]();
    $('saml-input').value = s.input;
    $('saml-aud').value = s.expectedAudience || '';
    $('saml-acs').value = s.expectedAcs || '';
    $('saml-iss').value = s.expectedIssuer || '';
    $('saml-fp').value = s.expectedFingerprint || '';
    $('saml-rid').value = '';
    if (s.expectedAudience || s.expectedAcs) $('saml-expect').open = true;
    await renderSaml();
    revealOnMobile('saml-output');
  }));
  document.querySelector('[data-clear="saml"]').addEventListener('click', () => {
    for (const id of ['saml-input', 'saml-aud', 'saml-acs', 'saml-iss', 'saml-fp', 'saml-rid']) $(id).value = '';
    renderSaml();
    $('saml-input').focus();
  });
  renderSaml();
}

// Expose a read-only hook for the automated browser tests.
window.__debugger = { parseJwt, analyzeJwt, verifyJwt, decodeSamlInput, parseSaml, analyzeSaml, readCertificates, isoUtc };

setupTheme();
setupTabs();
setupJwt();
setupSaml();
