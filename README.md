# JWT & SAML Debugger

**Try it live: https://jwt-saml-debugger.amplify.app**

Paste a JWT or a SAML response and see what is inside it, whether it is still valid, and the most likely reason a login is failing.

Everything runs in the browser. There is no server and no analytics, and the page's Content Security Policy sets `connect-src 'none'`, so the page cannot send what you paste anywhere.

## Why this exists

Most broken logins come down to a short list of causes: an expired token, clocks that disagree, an audience or ACS URL that differs by a trailing slash, a rotated signing certificate, or an IdP error code nobody can read. Generic decoders show you the raw contents and leave the diagnosis to you. This tool reads the token the way a receiving service would and tells you, in plain language, what will make it fail and how to fix it.

## What it does

### JWT and OpenID Connect tokens

- Decodes header and payload, with a short explanation of each standard claim and readable times.
- Accepts a bare token, `Bearer <token>`, or a whole `Authorization:` header line.
- Flags expiry, `nbf` in the future, timestamps written in milliseconds, missing `exp`, `aud` or `iss`, long lifetimes, `alg: none`, key URLs in the header (`jku`, `x5u`), embedded `jwk`, oversized tokens and secrets in the payload.
- Optional checks against the issuer and audience your app expects, with a clock skew allowance. Near misses (trailing slash, case, http vs https) are called out.
- Verifies signatures with Web Crypto: HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA (Ed25519).
- Keys can be a shared secret (text, base64 or hex), a PEM public key (SPKI or PKCS#1), an X.509 certificate, a JWK, or a whole JWKS, where the right key is picked by `kid`.
- Explains common verification mistakes: algorithm confusion (an HMAC token checked with a public key), wrong key type or curve, DER-encoded ECDSA signatures, base64 secrets pasted as text, short secrets and pasted private keys.
- Recognises encrypted tokens (JWE) and reads their header.

### SAML 2.0

- Accepts raw XML, base64 from the HTTP-POST binding, deflated base64 from the HTTP-Redirect binding, URL-encoded values, or a whole URL or form body containing `SAMLResponse=` or `SAMLRequest=`.
- Shows status, issuer, destination, subject and NameID format, conditions, audience, subject confirmation, authentication context and attributes, plus a timeline of every validity window.
- Translates IdP status codes such as `RequestDenied`, `InvalidNameIDPolicy` and `NoAuthnContext` into likely causes.
- Flags expired or not-yet-valid assertions, audience, recipient, destination and issuer mismatches, unsigned messages, SHA-1, IdP-initiated responses, transient NameIDs, missing attributes, encrypted assertions, and signs of XML signature wrapping (extra assertions, references to the wrong element).
- Reads embedded signing certificates (subject, validity, key, SHA-256 and SHA-1 fingerprints) and compares them with the fingerprint your app trusts, which catches certificate rotation problems.
- Refuses XML that contains a DOCTYPE, since real SAML never does and DOCTYPEs are how XXE attacks work.
- Also decodes AuthnRequest and logout messages.

### Limits, stated plainly

- SAML signatures are displayed but not cryptographically verified. That requires XML canonicalisation, which this tool does not implement. Use the fingerprint comparison, and verify on the server.
- Encrypted SAML assertions and JWE payloads cannot be read, because that needs a private key, and private keys should never be pasted into a web page.

## Running it

It is a static site with no build step and no dependencies.

```bash
python3 -m http.server 8080
# then open http://localhost:8080
```

ES modules need to be served over HTTP, so opening `index.html` from disk will not work.

## Tests

The JWT logic has unit tests that sign real tokens with Node's crypto module and check that the browser code verifies or rejects them.

```bash
node --test test/*.test.mjs
```

Requires Node 20 or newer, and `openssl` for the certificate test.

## Project layout

```
index.html        page structure
css/styles.css    light and dark themes, responsive layout
js/app.js         UI wiring and rendering (DOM nodes only, no innerHTML with user data)
js/jwt.js         JWT decoding, diagnosis and signature verification
js/saml.js        SAML decoding, parsing and diagnosis
js/der.js         small DER reader for X.509 certificates and public keys
js/util.js        encoding, time and comparison helpers
js/samples.js     sample tokens and messages, generated at runtime
_headers          security headers for Netlify
test/             unit tests
```

## Deploying

Any static host works. On Netlify, the `_headers` file applies a strict Content Security Policy and other security headers.

## License

MIT
