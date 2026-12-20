// SAML 2.0 decoding and diagnosis. Everything runs in the browser.

import { b64ToBytes, utf8Decode, relativeTime, explainMismatch, normaliseFingerprint, sortFindings } from './util.js';
import { parseCertificate, pemToDer } from './der.js';

export const NS = {
  p: 'urn:oasis:names:tc:SAML:2.0:protocol',
  a: 'urn:oasis:names:tc:SAML:2.0:assertion',
  ds: 'http://www.w3.org/2000/09/xmldsig#',
  xenc: 'http://www.w3.org/2001/04/xmlenc#',
};

const STATUS_HELP = {
  Success: 'The identity provider says the login worked.',
  Requester: 'The identity provider rejected the request from your app (the service provider). Look at the second-level code and message for the reason.',
  Responder: 'The identity provider hit a problem on its side, often a missing user, a policy block or a misconfigured app.',
  VersionMismatch: 'The SAML versions do not match.',
  AuthnFailed: 'The user could not be authenticated (wrong password, cancelled login, failed MFA).',
  InvalidNameIDPolicy: 'Your app asked for a NameID format the identity provider will not send. Change the NameID format in the app or the IdP so they agree.',
  NoPassive: 'Your app asked for a silent login (IsPassive) but the user needs to sign in interactively.',
  RequestDenied: 'The identity provider refused the request, often because the user is not assigned to this app.',
  UnknownPrincipal: 'The identity provider does not know this user.',
  NoAuthnContext: 'The identity provider cannot meet the authentication strength your app asked for (RequestedAuthnContext).',
  RequestUnsupported: 'The identity provider does not support something in the request.',
  NoAvailableIDP: 'No identity provider was available for this request.',
  PartialLogout: 'Logout did not complete at every app.',
  InvalidAttrNameOrValue: 'An attribute in the request was not understood.',
  UnsupportedBinding: 'The identity provider cannot reply using the requested binding.',
};

const ALG_NAMES = {
  'http://www.w3.org/2000/09/xmldsig#rsa-sha1': 'RSA-SHA1',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256': 'RSA-SHA256',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384': 'RSA-SHA384',
  'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512': 'RSA-SHA512',
  'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256': 'ECDSA-SHA256',
  'http://www.w3.org/2000/09/xmldsig#sha1': 'SHA-1',
  'http://www.w3.org/2001/04/xmlenc#sha256': 'SHA-256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384': 'SHA-384',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'SHA-512',
};

const NAMEID_FORMATS = {
  'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress': 'Email address',
  'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified': 'Unspecified',
  'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent': 'Persistent (stable, opaque ID)',
  'urn:oasis:names:tc:SAML:2.0:nameid-format:transient': 'Transient (changes every login)',
  'urn:oasis:names:tc:SAML:2.0:nameid-format:entity': 'Entity',
  'urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName': 'X.509 subject name',
  'urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName': 'Windows domain name',
};

export function algName(uri) {
  return ALG_NAMES[uri] || uri || null;
}

export function nameIdFormatName(uri) {
  return NAMEID_FORMATS[uri] || uri || null;
}

function shortCode(uri) {
  return uri ? uri.split(':').pop() : null;
}

async function inflate(bytes, format) {
  const ds = new DecompressionStream(format);
  const stream = new Blob([bytes]).stream().pipeThrough(ds);
  const buf = await new Response(stream).arrayBuffer();
  return new Uint8Array(buf);
}

function looksLikeXml(text) {
  return /^\s*(\uFEFF)?\s*</.test(text);
}

/**
 * Turn whatever was pasted into XML. Handles raw XML, base64 (POST binding),
 * base64 + deflate (Redirect binding), URL encoding, and full URLs / form bodies.
 */
export async function decodeSamlInput(raw) {
  const steps = [];
  let s = (raw || '').trim();
  if (!s) return { empty: true };
  if (looksLikeXml(s)) return { xml: s, steps: ['Pasted as XML'] };

  // A full redirect URL, query string or form body containing SAMLResponse / SAMLRequest
  const m = /(?:^|[?&\s])(SAMLResponse|SAMLRequest)=([^&\s]+)/.exec(s);
  if (m) {
    steps.push(`Found the ${m[1]} parameter`);
    s = m[2];
  }
  if (/%[0-9A-Fa-f]{2}/.test(s)) {
    try {
      s = decodeURIComponent(s.replace(/\+/g, '%20'));
      steps.push('URL-decoded');
    } catch {
      /* leave as is */
    }
  }
  if (looksLikeXml(s)) return { xml: s, steps };

  let bytes;
  try {
    bytes = b64ToBytes(s);
  } catch {
    return { error: 'This is not XML and not valid base64. Paste the SAMLResponse value from the browser\'s network tab or a SAML tracer, or the decoded XML.' };
  }
  steps.push('Base64-decoded');

  try {
    const text = utf8Decode(bytes);
    if (looksLikeXml(text)) return { xml: text, steps };
  } catch {
    /* probably compressed */
  }
  for (const fmt of ['deflate-raw', 'deflate']) {
    try {
      const text = utf8Decode(await inflate(bytes, fmt));
      if (looksLikeXml(text)) {
        steps.push('Inflated (HTTP-Redirect binding)');
        return { xml: text, steps };
      }
    } catch {
      /* try next */
    }
  }
  return { error: 'The base64 decoded, but the result is not XML. It may be encrypted, truncated, or not a SAML message.' };
}

// ----------------------------------------------------------------- DOM helpers

const kids = (el, ns, name) => Array.from(el?.children || []).filter((c) => c.namespaceURI === ns && c.localName === name);
const kid = (el, ns, name) => kids(el, ns, name)[0] || null;
const text = (el) => (el ? el.textContent.trim() : null);
const attr = (el, name) => (el && el.hasAttribute(name) ? el.getAttribute(name) : null);

function readSignature(sigEl) {
  if (!sigEl) return null;
  const si = kid(sigEl, NS.ds, 'SignedInfo');
  const ref = kid(si, NS.ds, 'Reference');
  const certs = Array.from(sigEl.getElementsByTagNameNS(NS.ds, 'X509Certificate')).map((c) => c.textContent.replace(/\s+/g, ''));
  return {
    signatureMethod: attr(kid(si, NS.ds, 'SignatureMethod'), 'Algorithm'),
    digestMethod: attr(kid(ref, NS.ds, 'DigestMethod'), 'Algorithm'),
    referenceUri: attr(ref, 'URI'),
    certs,
  };
}

function readAssertion(el) {
  const subjectEl = kid(el, NS.a, 'Subject');
  const nameIdEl = kid(subjectEl, NS.a, 'NameID');
  const confirmations = kids(subjectEl, NS.a, 'SubjectConfirmation').map((sc) => {
    const d = kid(sc, NS.a, 'SubjectConfirmationData');
    return {
      method: shortCode(attr(sc, 'Method')),
      recipient: attr(d, 'Recipient'),
      notOnOrAfter: attr(d, 'NotOnOrAfter'),
      notBefore: attr(d, 'NotBefore'),
      inResponseTo: attr(d, 'InResponseTo'),
      address: attr(d, 'Address'),
    };
  });
  const condEl = kid(el, NS.a, 'Conditions');
  const audiences = condEl
    ? kids(condEl, NS.a, 'AudienceRestriction').flatMap((ar) => kids(ar, NS.a, 'Audience').map(text))
    : [];
  const authnEl = kid(el, NS.a, 'AuthnStatement');
  const ctx = kid(kid(authnEl, NS.a, 'AuthnContext'), NS.a, 'AuthnContextClassRef');
  const attributes = kids(el, NS.a, 'AttributeStatement').flatMap((st) =>
    kids(st, NS.a, 'Attribute').map((at) => ({
      name: attr(at, 'Name'),
      friendlyName: attr(at, 'FriendlyName'),
      nameFormat: shortCode(attr(at, 'NameFormat')),
      values: kids(at, NS.a, 'AttributeValue').map(text),
    })),
  );
  return {
    id: attr(el, 'ID'),
    issueInstant: attr(el, 'IssueInstant'),
    issuer: text(kid(el, NS.a, 'Issuer')),
    signature: readSignature(kid(el, NS.ds, 'Signature')),
    subject: nameIdEl
      ? {
          nameId: text(nameIdEl),
          format: attr(nameIdEl, 'Format'),
          spNameQualifier: attr(nameIdEl, 'SPNameQualifier'),
          encrypted: false,
        }
      : { nameId: null, encrypted: !!kid(subjectEl, NS.a, 'EncryptedID') },
    confirmations,
    conditions: condEl
      ? {
          notBefore: attr(condEl, 'NotBefore'),
          notOnOrAfter: attr(condEl, 'NotOnOrAfter'),
          audiences,
          oneTimeUse: !!kid(condEl, NS.a, 'OneTimeUse'),
        }
      : null,
    authn: authnEl
      ? {
          instant: attr(authnEl, 'AuthnInstant'),
          sessionIndex: attr(authnEl, 'SessionIndex'),
          sessionNotOnOrAfter: attr(authnEl, 'SessionNotOnOrAfter'),
          classRef: text(ctx),
        }
      : null,
    attributes,
  };
}

/** Parse SAML XML into a plain object. Needs a browser DOMParser. */
export function parseSaml(xml) {
  const hasDoctype = /<!DOCTYPE/i.test(xml);
  if (hasDoctype) {
    return {
      ok: false,
      doctype: true,
      error: 'This XML contains a DOCTYPE. Real SAML messages never do, and DOCTYPEs are how XML entity (XXE) attacks work. It was not parsed. A service provider should reject this message.',
    };
  }
  const doc = new DOMParser().parseFromString(xml, 'application/xml');
  const err = doc.getElementsByTagName('parsererror')[0];
  if (err) return { ok: false, error: `The XML is not well formed: ${err.textContent.split('\n')[0].slice(0, 200)}` };
  const root = doc.documentElement;
  const model = {
    ok: true,
    doc,
    type: root.localName,
    namespace: root.namespaceURI,
    id: attr(root, 'ID'),
    version: attr(root, 'Version'),
    issueInstant: attr(root, 'IssueInstant'),
    destination: attr(root, 'Destination'),
    inResponseTo: attr(root, 'InResponseTo'),
    issuer: text(kid(root, NS.a, 'Issuer')),
    signature: null,
    status: null,
    assertions: [],
    encryptedAssertions: 0,
    request: null,
    totalSignatures: doc.getElementsByTagNameNS(NS.ds, 'Signature').length,
  };
  if (root.namespaceURI !== NS.p && root.namespaceURI !== NS.a) {
    model.ok = false;
    model.error = root.namespaceURI && /SAML:1\./.test(root.namespaceURI)
      ? 'This is a SAML 1.x message. This tool reads SAML 2.0 only.'
      : `The root element <${root.localName}> is not a SAML 2.0 message.`;
    return model;
  }
  if (root.namespaceURI === NS.a && root.localName === 'Assertion') {
    model.type = 'Assertion';
    model.assertions.push(readAssertion(root));
    return model;
  }
  model.signature = readSignature(kid(root, NS.ds, 'Signature'));
  const statusEl = kid(root, NS.p, 'Status');
  if (statusEl) {
    const top = kid(statusEl, NS.p, 'StatusCode');
    const sub = kid(top, NS.p, 'StatusCode');
    model.status = {
      code: shortCode(attr(top, 'Value')),
      subCode: shortCode(attr(sub, 'Value')),
      message: text(kid(statusEl, NS.p, 'StatusMessage')),
      detail: text(kid(statusEl, NS.p, 'StatusDetail')),
    };
  }
  model.assertions = kids(root, NS.a, 'Assertion').map(readAssertion);
  model.encryptedAssertions = kids(root, NS.a, 'EncryptedAssertion').length;
  // Assertions anywhere else (for example tucked inside Extensions) are a wrapping-attack sign
  model.strayAssertions = doc.getElementsByTagNameNS(NS.a, 'Assertion').length - model.assertions.length;
  if (root.localName === 'AuthnRequest') {
    const pol = kid(root, NS.p, 'NameIDPolicy');
    const rac = kid(root, NS.p, 'RequestedAuthnContext');
    model.request = {
      acsUrl: attr(root, 'AssertionConsumerServiceURL'),
      acsIndex: attr(root, 'AssertionConsumerServiceIndex'),
      protocolBinding: shortCode(attr(root, 'ProtocolBinding')),
      forceAuthn: attr(root, 'ForceAuthn'),
      isPassive: attr(root, 'IsPassive'),
      nameIdFormat: attr(pol, 'Format'),
      allowCreate: attr(pol, 'AllowCreate'),
      requestedContext: rac ? kids(rac, NS.a, 'AuthnContextClassRef').map(text) : [],
      comparison: attr(rac, 'Comparison'),
    };
  }
  if (root.localName === 'LogoutRequest') {
    const n = kid(root, NS.a, 'NameID');
    model.request = { nameId: text(n), nameIdFormat: attr(n, 'Format'), sessionIndex: text(kid(root, NS.p, 'SessionIndex')), reason: attr(root, 'Reason') };
  }
  return model;
}

/** Read every embedded certificate. */
export async function readCertificates(model) {
  const seen = new Map();
  const collect = (sig, where) => {
    if (!sig) return;
    for (const c of sig.certs) if (!seen.has(c)) seen.set(c, where);
  };
  collect(model.signature, 'Response signature');
  model.assertions.forEach((a, i) => collect(a.signature, model.assertions.length > 1 ? `Assertion ${i + 1} signature` : 'Assertion signature'));
  const out = [];
  for (const [b64, where] of seen) {
    try {
      out.push({ where, ...(await parseCertificate(pemToDer(b64))) });
    } catch {
      out.push({ where, error: 'Could not read this certificate.' });
    }
  }
  return out;
}

function ts(v) {
  if (!v) return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : t;
}

/**
 * Diagnose a parsed SAML message.
 * opts: { now, skew (s), expectedAudience, expectedAcs, expectedIssuer, expectedRequestId, expectedFingerprint, certs }
 */
export function analyzeSaml(m, opts = {}) {
  const now = opts.now ?? Date.now();
  const skew = (opts.skew ?? 0) * 1000;
  const f = [];
  const add = (level, title, detail) => f.push({ level, title, detail });

  if (m.type === 'AuthnRequest') {
    add('info', 'This is a login request (AuthnRequest), not a response',
      'It is what the app sends to the identity provider. Paste the SAMLResponse that comes back to see why a login fails.');
    if (m.request?.isPassive === 'true') add('warn', 'Silent login requested (IsPassive)', 'If the user is not already signed in at the IdP, the login fails with NoPassive.');
    if (m.request?.requestedContext?.length) add('info', 'A specific login strength is requested', `The IdP must satisfy ${m.request.requestedContext.join(', ')}${m.request.comparison ? ` (comparison: ${m.request.comparison})` : ''}, or it replies with NoAuthnContext. Removing RequestedAuthnContext is a common fix.`);
    if (opts.expectedAcs && m.request?.acsUrl && m.request.acsUrl !== opts.expectedAcs) {
      add('error', 'ACS URL differs from the one you expect', `Request asks for ${m.request.acsUrl}. ${explainMismatch(m.request.acsUrl, opts.expectedAcs) || ''} The IdP rejects ACS URLs that are not registered for the app.`);
    }
    if (!m.signature) add('info', 'Request is not signed', 'That is fine unless the IdP is set to require signed requests.');
    return sortFindings(f);
  }
  if (m.type === 'LogoutRequest' || m.type === 'LogoutResponse') {
    add('info', `This is a ${m.type}`, 'It ends a session rather than starting one.');
    if (m.status && m.status.code !== 'Success') add('error', `Logout status: ${m.status.subCode || m.status.code}`, STATUS_HELP[m.status.subCode] || STATUS_HELP[m.status.code] || '');
    return sortFindings(f);
  }

  // ---- status
  if (m.status) {
    if (m.status.code !== 'Success') {
      const code = m.status.subCode || m.status.code;
      add('error', `The identity provider returned an error: ${code}`,
        `${STATUS_HELP[m.status.subCode] || ''} ${STATUS_HELP[m.status.code] || ''}${m.status.message ? ` IdP message: "${m.status.message}".` : ''}`.trim());
    }
  } else if (m.type === 'Response') add('warn', 'No Status element', 'Every SAML Response should have a status. Many service providers will reject it.');

  const success = !m.status || m.status.code === 'Success';
  if (m.type === 'Response' && success && !m.assertions.length && !m.encryptedAssertions) {
    add('error', 'Success, but no assertion', 'The response says the login worked but carries no user information. The service provider cannot log anyone in.');
  }
  if (m.encryptedAssertions) {
    add('info', `The assertion is encrypted (${m.encryptedAssertions})`,
      'Only the service provider\'s private key can open it, and that key should never be pasted into a website. You can still check the status, issuer, destination and signature here. To read the claims, temporarily turn off assertion encryption in a test setup, or decrypt it on the server.');
  }
  if (m.assertions.length > 1) add('warn', `${m.assertions.length} assertions in one response`, 'This is unusual and is a sign of an XML signature wrapping attack. Service providers should accept exactly one.');
  if (m.strayAssertions > 0) add('error', 'An assertion is hidden somewhere unexpected', 'There is an Assertion element outside its normal place. This is the shape of a signature wrapping attack.');

  // ---- signatures
  const sigs = [m.signature, ...m.assertions.map((a) => a.signature)].filter(Boolean);
  const responseSigned = !!m.signature;
  const assertionSigned = m.assertions.some((a) => a.signature);
  if (!sigs.length && !m.encryptedAssertions) {
    add('error', 'Nothing is signed', 'Neither the response nor the assertion carries a signature. A service provider must reject this, otherwise anyone can log in as anyone.');
  } else if (sigs.length) {
    const where = responseSigned && assertionSigned ? 'the response and the assertion' : responseSigned ? 'the response only' : 'the assertion only';
    add('info', `Signed: ${where}`,
      responseSigned && !assertionSigned
        ? 'Some service providers require the assertion itself to be signed and will reject this. If so, change the IdP to sign the assertion (or both).'
        : 'This tool shows the signature details. It cannot prove the signature is valid, because that needs XML canonicalisation. Compare the certificate fingerprint with the one in your app settings.');
  }
  for (const s of sigs) {
    if (/sha1/i.test(s.signatureMethod || '') || /sha1/i.test(s.digestMethod || '')) {
      add('warn', 'Uses SHA-1', 'SHA-1 is deprecated. Many service providers reject it. Switch the IdP to SHA-256.');
      break;
    }
  }
  const checkRef = (sig, id, what) => {
    if (sig && sig.referenceUri !== null && sig.referenceUri !== '' && sig.referenceUri !== `#${id}`) {
      add('error', `${what} signature points at a different element`, `The signature references ${sig.referenceUri} but the ${what.toLowerCase()} ID is ${id}. This is a signature wrapping red flag.`);
    }
  };
  checkRef(m.signature, m.id, 'Response');
  m.assertions.forEach((a) => checkRef(a.signature, a.id, 'Assertion'));

  // ---- certificates
  for (const c of opts.certs || []) {
    if (c.error) continue;
    if (c.notAfter < now) add('warn', `Signing certificate expired ${relativeTime(c.notAfter, now)}`, `${c.subject}. Many service providers reject logins signed with an expired certificate. Rotate it at the IdP and upload the new one to the app.`);
    else if (c.notAfter - now < 30 * 86400e3) add('warn', `Signing certificate expires ${relativeTime(c.notAfter, now)}`, 'Plan the rotation now so logins do not break.');
    if (c.notBefore > now + skew) add('warn', 'Signing certificate is not valid yet', 'Its start date is in the future.');
  }
  if (opts.expectedFingerprint) {
    const want = normaliseFingerprint(opts.expectedFingerprint);
    const certs = (opts.certs || []).filter((c) => !c.error);
    if (!certs.length) add('warn', 'No certificate to compare', 'The message does not include the signing certificate, so the fingerprint cannot be compared here.');
    else {
      const hit = certs.find((c) => [c.sha256, c.sha1].some((fp) => normaliseFingerprint(fp) === want));
      if (hit) add('ok', 'Certificate fingerprint matches', `The certificate in the message matches the fingerprint you entered (${hit.where}).`);
      else add('error', 'Certificate fingerprint does not match', 'The IdP signed with a different certificate than the one your app trusts. This is the classic error after an IdP certificate rotation. Upload the new certificate to the app.');
    }
  }

  // ---- issuer and destination
  if (opts.expectedIssuer) {
    const issuers = [m.issuer, ...m.assertions.map((a) => a.issuer)].filter(Boolean);
    const bad = issuers.find((i) => i !== opts.expectedIssuer);
    if (!issuers.length) add('warn', 'No issuer found', 'The service provider cannot tell which IdP sent this.');
    else if (bad) add('error', 'Issuer does not match', `Message says ${bad}, you expect ${opts.expectedIssuer}. ${explainMismatch(bad, opts.expectedIssuer) || 'The IdP entity ID in your app settings is probably wrong.'}`);
    else add('ok', 'Issuer matches', opts.expectedIssuer);
  }
  if (m.issuer && m.assertions[0]?.issuer && m.issuer !== m.assertions[0].issuer) add('warn', 'Response and assertion issuers differ', `${m.issuer} vs ${m.assertions[0].issuer}.`);

  if (opts.expectedAcs) {
    if (m.destination && m.destination !== opts.expectedAcs) {
      add('error', 'Destination does not match your ACS URL', `Response is addressed to ${m.destination}. ${explainMismatch(m.destination, opts.expectedAcs) || 'Check the ACS (reply) URL configured at the IdP.'}`);
    } else if (m.destination) add('ok', 'Destination matches your ACS URL', m.destination);
  }

  // ---- request correlation
  if (m.type === 'Response') {
    if (!m.inResponseTo) {
      add('info', 'IdP-initiated login (no InResponseTo)', 'The login started at the identity provider, not your app. Some service providers block these unsolicited responses by default. Allow IdP-initiated SSO if you need it.');
    } else if (opts.expectedRequestId && m.inResponseTo !== opts.expectedRequestId) {
      add('error', 'InResponseTo does not match your request ID', 'The response answers a different login attempt. This happens when users open two login tabs, use the back button, or when the app lost its session cookie (often a SameSite cookie problem).');
    }
  }

  const issue = ts(m.issueInstant);
  if (issue !== null && Math.abs(issue - now) > 5 * 60e3 + skew) {
    add('warn', `Issued ${relativeTime(issue, now)}`, 'Responses are normally used within seconds. An old response may be a replay, a saved test message, or the two servers\' clocks may disagree.');
  }

  // ---- per assertion
  m.assertions.forEach((a, idx) => {
    const label = m.assertions.length > 1 ? ` (assertion ${idx + 1})` : '';
    if (!a.subject.nameId) {
      if (a.subject.encrypted) add('info', `NameID is encrypted${label}`, 'The user ID can only be read with the service provider\'s private key.');
      else add('error', `No NameID${label}`, 'The service provider has no user ID to log in with.');
    } else {
      if (/transient/.test(a.subject.format || '')) add('info', `Transient NameID${label}`, 'The ID changes on every login, so it cannot be used to recognise a returning user. Use email or persistent if the app needs a stable ID.');
      if (/emailAddress/.test(a.subject.format || '') && !a.subject.nameId.includes('@')) add('warn', `NameID is not an email${label}`, `The format says email address, but the value is "${a.subject.nameId}". Apps that look users up by email will not find this user.`);
    }
    const c = a.conditions;
    if (c) {
      const nb = ts(c.notBefore);
      const na = ts(c.notOnOrAfter);
      if (nb !== null && nb - skew > now) add('error', `Assertion not valid yet${label}`, `It starts ${relativeTime(nb, now)}. The IdP's clock is ahead of the server checking it. Allow a little clock skew or fix NTP.`);
      if (na !== null && na + skew <= now) add('error', `Assertion expired ${relativeTime(na, now)}${label}`, 'Its NotOnOrAfter time has passed. Start a fresh login. If this happens on every login, the servers\' clocks disagree.');
      if (!c.audiences.length) add('warn', `No audience restriction${label}`, 'The assertion is not tied to a specific app, so it could be replayed against another one.');
      if (opts.expectedAudience) {
        if (c.audiences.includes(opts.expectedAudience)) add('ok', `Audience matches${label}`, opts.expectedAudience);
        else {
          const near = c.audiences.map((x) => explainMismatch(x, opts.expectedAudience)).find(Boolean);
          add('error', `Audience does not match${label}`,
            `Assertion is for ${c.audiences.join(', ') || 'no one'}, but your app's entity ID is ${opts.expectedAudience}. This is one of the most common SAML errors. Fix the Audience URI or SP Entity ID at the IdP.${near ? ' ' + near : ''}`);
        }
      }
    } else add('warn', `No Conditions${label}`, 'There is no validity window or audience, so the assertion could be replayed.');

    const bearer = a.confirmations.find((x) => x.method === 'bearer');
    if (!a.confirmations.length) add('warn', `No SubjectConfirmation${label}`, 'Web SSO requires a bearer confirmation. Most service providers reject the assertion.');
    for (const sc of a.confirmations) {
      const na = ts(sc.notOnOrAfter);
      if (na !== null && na + skew <= now) add('error', `Subject confirmation expired ${relativeTime(na, now)}${label}`, 'The window to use this response has closed. This often means the response was posted late, replayed, or clocks disagree.');
      if (opts.expectedAcs && sc.recipient && sc.recipient !== opts.expectedAcs) {
        add('error', `Recipient does not match your ACS URL${label}`, `Recipient is ${sc.recipient}. ${explainMismatch(sc.recipient, opts.expectedAcs) || 'The ACS URL at the IdP and in your app must be identical.'}`);
      }
      if (opts.expectedRequestId && sc.inResponseTo && sc.inResponseTo !== opts.expectedRequestId) {
        add('error', `Confirmation answers a different request${label}`, 'SubjectConfirmationData InResponseTo does not match your request ID.');
      }
    }
    if (a.confirmations.length && !bearer) add('info', `No bearer confirmation${label}`, 'Browser SSO normally uses the bearer method.');
    const sess = ts(a.authn?.sessionNotOnOrAfter);
    if (sess !== null && sess <= now) add('warn', `IdP session already ended${label}`, 'SessionNotOnOrAfter has passed, so the app should not create a session from this.');
    if (!a.attributes.length) add('info', `No attributes${label}`, 'Only the NameID is sent. If the app needs email, name or groups, add attribute mappings at the IdP.');
  });

  if (!f.some((x) => x.level === 'error' || x.level === 'warn') && m.type === 'Response') {
    add('ok', 'No problems found in the structure and times', 'If the login still fails, compare the certificate fingerprint and fill in your app\'s entity ID and ACS URL above.');
  }
  return sortFindings(f);
}

/** Pretty-print XML into HTML with simple syntax highlighting. */
export function prettyXml(doc) {
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const out = [];
  const walk = (node, depth) => {
    const pad = '  '.repeat(depth);
    if (node.nodeType === 1) {
      const attrs = Array.from(node.attributes)
        .map((a) => ` <span class="x-attr">${esc(a.name)}</span>=<span class="x-val">"${esc(a.value).replace(/"/g, '&quot;')}"</span>`)
        .join('');
      const childNodes = Array.from(node.childNodes).filter((c) => !(c.nodeType === 3 && !c.nodeValue.trim()));
      const open = `<span class="x-tag">&lt;${esc(node.nodeName)}</span>${attrs}`;
      if (!childNodes.length) out.push(`${pad}${open}<span class="x-tag">/&gt;</span>`);
      else if (childNodes.length === 1 && childNodes[0].nodeType === 3) {
        out.push(`${pad}${open}<span class="x-tag">&gt;</span><span class="x-text">${esc(childNodes[0].nodeValue.trim())}</span><span class="x-tag">&lt;/${esc(node.nodeName)}&gt;</span>`);
      } else {
        out.push(`${pad}${open}<span class="x-tag">&gt;</span>`);
        childNodes.forEach((c) => walk(c, depth + 1));
        out.push(`${pad}<span class="x-tag">&lt;/${esc(node.nodeName)}&gt;</span>`);
      }
    } else if (node.nodeType === 3) {
      out.push(`${pad}<span class="x-text">${esc(node.nodeValue.trim())}</span>`);
    } else if (node.nodeType === 8) {
      out.push(`${pad}<span class="x-comment">&lt;!--${esc(node.nodeValue)}--&gt;</span>`);
    }
  };
  walk(doc.documentElement, 0);
  return out.join('\n');
}
