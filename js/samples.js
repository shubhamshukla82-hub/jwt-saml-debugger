// Sample tokens and SAML messages. Built at runtime so times stay current.
// Everything here is fake demo data for example.com.

import { bytesToB64url, bytesToB64, utf8Encode } from './util.js';

export const DEMO_SECRET = 'demo-secret-for-this-debugger-only-32b+';
export const DEMO_CERT = 'MIIDWzCCAkOgAwIBAgIUJUuJrzhQ4QmQvGY3r8WABz6vBTkwDQYJKoZIhvcNAQELBQAwPTELMAkGA1UEBhMCVVMxFDASBgNVBAoMC0V4YW1wbGUgSWRQMRgwFgYDVQQDDA9pZHAuZXhhbXBsZS5jb20wHhcNMjYxMjIwMDUzMjIwWhcNMzYxMjE3MDUzMjIwWjA9MQswCQYDVQQGEwJVUzEUMBIGA1UECgwLRXhhbXBsZSBJZFAxGDAWBgNVBAMMD2lkcC5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAOMXitJWF3mA0Xj4w7zmurZhxFHimIo9grXG2WVxI21hoJkgjEJGjM25ptdb9VFkB5kdJrY8aFVqEWgp4vyhpXtYaeAOV5fShZX8UON1JHUUlovbrQK6h2jrxs3khdW0WyfZImA18TJWGzOIzNbTlLo+iepuL4oZfdu0qpYbKB3H5S6lV1wgTv+OF5BgtsP7Q9jHjPn5Q0VlCmJk2/2iXCpDUH4cXXGUCnFLVRkpiaNCAfvFOpBp3N79aD0AR8wOvxjbYm32vG5RQz6hYwnGZE6NiOpdgUf82/H1LCEVxpkSRxihsMxAucGir3DrN5fCgyajQHbHfMYmgIIBXEgeC1UCAwEAAaNTMFEwHQYDVR0OBBYEFPQanPCbpx9CX5d8uTmhlEToITM8MB8GA1UdIwQYMBaAFPQanPCbpx9CX5d8uTmhlEToITM8MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAA20i/CWBmub0F6BvGbwmlqEkqa0Ptz/9348f9IddcTO/U0g9pxc421wQ0Y7w0JvyAVZpWhgCrCDwCHFRUgc96Fl2aga4Tz+K41UFH52RSrnVNHc4Gnjyye7Q4TQUEdboHCjgHXUTAb4rRcn3TjRqzVRHjD0tDLhBmu7cUTlT80zRIH+YRPklKmfVyklHLqEcGftxcstphAWSGhdAJokONayJqYrWZGFRN+bYUV+yiy07ynj5zfK399E33yW8aPUrrLSfSJXPVRdBv7UWncA1+URDizvB5/g2hKWf46FAarNGbeXMt39J6Xwayg7COkMJn9xaLGq95nFYvmbCEVBdGc=';
export const DEMO_CERT_SHA256 = '97:B9:6B:8D:0B:6F:45:AE:C6:D1:13:A5:76:9C:00:0E:CC:9F:F1:4B:EF:7E:9F:AD:DE:42:DF:C1:F4:EC:BB:B4';

const enc = (obj) => bytesToB64url(utf8Encode(JSON.stringify(obj)));
const nowS = () => Math.floor(Date.now() / 1000);

async function hs256(header, payload, secret) {
  const input = `${enc(header)}.${enc(payload)}`;
  const key = await crypto.subtle.importKey('raw', utf8Encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8Encode(input)));
  return `${input}.${bytesToB64url(sig)}`;
}

function pem(label, bytes) {
  const b64 = bytesToB64(bytes).match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----`;
}

export const JWT_SAMPLES = {
  async valid() {
    const t = nowS();
    const token = await hs256(
      { alg: 'HS256', typ: 'JWT' },
      { iss: 'https://auth.example.com/', sub: 'user_8f3a21', aud: 'https://api.example.com', iat: t - 60, exp: t + 3600, scope: 'orders:read orders:write', email: 'ada@example.com', roles: ['admin'] },
      DEMO_SECRET,
    );
    return { token, key: DEMO_SECRET, expectedIss: 'https://auth.example.com/', expectedAud: 'https://api.example.com' };
  },
  async expiredRs256() {
    const t = nowS();
    const pair = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    );
    const header = { alg: 'RS256', typ: 'JWT', kid: 'demo-key-2026' };
    const payload = { iss: 'https://login.example.com', sub: 'f1e2d3c4', aud: 'orders-api', iat: t - 7200, exp: t - 3600, azp: 'web-app', nonce: 'n-0S6_WzA2Mj', email: 'grace@example.com' };
    const input = `${enc(header)}.${enc(payload)}`;
    const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, utf8Encode(input)));
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
    return { token: `${input}.${bytesToB64url(sig)}`, key: pem('PUBLIC KEY', spki), expectedIss: 'https://login.example.com', expectedAud: 'https://api.example.com/orders' };
  },
  async unsigned() {
    const t = nowS();
    return { token: `${enc({ alg: 'none', typ: 'JWT' })}.${enc({ sub: 'admin', role: 'superuser', iat: t })}.`, key: '' };
  },
  async mistakes() {
    const t = nowS();
    const token = await hs256(
      { alg: 'HS256' },
      { iss: 'https://auth.example.com', sub: '42', iat: t * 1000, exp: (t + 900) * 1000, password: 'hunter2' },
      'short',
    );
    return { token, key: 'short' };
  },
};

function iso(offsetSeconds) {
  return new Date(Date.now() + offsetSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function rid() {
  return '_' + Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, '0')).join('');
}

function signatureBlock(refId) {
  return `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#${refId}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>ZGVtby1kaWdlc3QtdmFsdWUtbm90LXJlYWw=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>ZGVtby1zaWduYXR1cmUtdmFsdWUtbm90LXJlYWw=</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${DEMO_CERT}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`;
}

function response({ status = 'Success', subStatus = null, message = null, audience, recipient, offset = 0, withAssertion = true, requestId = null }) {
  const respId = rid();
  const asId = rid();
  const irt = requestId ? ` InResponseTo="${requestId}"` : '';
  const statusXml = `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${status}">${subStatus ? `<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:${subStatus}"/>` : ''}</samlp:StatusCode>${message ? `<samlp:StatusMessage>${message}</samlp:StatusMessage>` : ''}</samlp:Status>`;
  const assertion = withAssertion
    ? `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${asId}" Version="2.0" IssueInstant="${iso(offset)}"><saml:Issuer>https://idp.example.com/saml</saml:Issuer>${signatureBlock(asId)}<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">ada@example.com</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${iso(offset + 300)}" Recipient="${recipient}"${irt}/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${iso(offset - 30)}" NotOnOrAfter="${iso(offset + 300)}"><saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${iso(offset - 5)}" SessionIndex="${rid()}" SessionNotOnOrAfter="${iso(offset + 28800)}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic"><saml:AttributeValue>ada@example.com</saml:AttributeValue></saml:Attribute><saml:Attribute Name="firstName"><saml:AttributeValue>Ada</saml:AttributeValue></saml:Attribute><saml:Attribute Name="lastName"><saml:AttributeValue>Lovelace</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>engineering</saml:AttributeValue><saml:AttributeValue>platform-admins</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`
    : '';
  return `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${respId}" Version="2.0" IssueInstant="${iso(offset)}" Destination="${recipient}"${irt}><saml:Issuer>https://idp.example.com/saml</saml:Issuer>${statusXml}${assertion}</samlp:Response>`;
}

const toB64 = (xml) => bytesToB64(utf8Encode(xml));

export const SAML_SAMPLES = {
  async success() {
    const xml = response({ audience: 'https://app.example.com/saml/metadata', recipient: 'https://app.example.com/saml/acs' });
    return { input: toB64(xml), expectedAudience: 'https://app.example.com/saml/metadata', expectedAcs: 'https://app.example.com/saml/acs', expectedIssuer: 'https://idp.example.com/saml', expectedFingerprint: DEMO_CERT_SHA256 };
  },
  async broken() {
    const xml = response({ audience: 'https://app.example.com/saml/metadata/', recipient: 'http://app.example.com/saml/acs', offset: -3 * 3600, requestId: '_a1b2c3d4e5' });
    return { input: toB64(xml), expectedAudience: 'https://app.example.com/saml/metadata', expectedAcs: 'https://app.example.com/saml/acs', expectedIssuer: 'https://idp.example.com/saml', expectedFingerprint: '' };
  },
  async denied() {
    const xml = response({ status: 'Responder', subStatus: 'RequestDenied', message: 'User is not assigned to this application.', audience: '', recipient: 'https://app.example.com/saml/acs', withAssertion: false, requestId: '_77f0c1e2a9' });
    return { input: toB64(xml), expectedAudience: '', expectedAcs: 'https://app.example.com/saml/acs', expectedIssuer: '', expectedFingerprint: '' };
  },
  async request() {
    const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${rid()}" Version="2.0" IssueInstant="${iso(0)}" Destination="https://idp.example.com/sso" AssertionConsumerServiceURL="https://app.example.com/saml/acs" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>https://app.example.com/saml/metadata</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/><samlp:RequestedAuthnContext Comparison="exact"><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></samlp:RequestedAuthnContext></samlp:AuthnRequest>`;
    const stream = new Blob([utf8Encode(xml)]).stream().pipeThrough(new CompressionStream('deflate-raw'));
    const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
    const value = encodeURIComponent(bytesToB64(bytes));
    return { input: `https://idp.example.com/sso?SAMLRequest=${value}&RelayState=%2Fdashboard`, expectedAudience: '', expectedAcs: '', expectedIssuer: '', expectedFingerprint: '' };
  },
};
