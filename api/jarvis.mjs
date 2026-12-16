import {createHash, createHmac, randomBytes, timingSafeEqual} from 'node:crypto';
import {readFileSync} from 'node:fs';

const page = readFileSync(new URL('../lib/page.html', import.meta.url), 'utf8');
const origin = 'https://jarvis-ai2-brown.vercel.app';
const redirectUri = origin + '/api/jarvis';
const sessionCookie = '__Host-jarvis-session';
const stateCookie = '__Host-jarvis-oauth';
const sessionAge = 7 * 24 * 60 * 60;
const stateAge = 10 * 60;
const baseHeaders = {
  'Cache-Control': 'private, no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff'
};

function safeEqual(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

function sign(data, secret) {
  const payload = Buffer.from(JSON.stringify(data)).toString('base64url');
  return payload + '.' + createHmac('sha256', secret).update(payload).digest('base64url');
}

function verify(value, type, secret) {
  if (!value || value.length > 2500) return null;
  const [payload

Kod blokining yuqori o‘ngidagi **Copy** tugmasini bos. GitHub’da [api/jarvis.mjs](https://github.com/jecoo2014/jarvis-ai2/edit/main/api/jarvis.mjs) faylini och, `Ctrl + A` va `Ctrl + V` bilan butun kodni almashtir, keyin **Commit changes** ni bos.

```javascript
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';

const page = readFileSync(new URL('../lib/page.html', import.meta.url), 'utf8');
const origin = 'https://jarvis-ai2-brown.vercel.app';
const redirectUri = origin + '/api/jarvis';
const sessionCookie = '__Host-jarvis-session';
const stateCookie = '__Host-jarvis-oauth';
const sessionAge = 7 * 24 * 60 * 60;
const stateAge = 10 * 60;

const baseHeaders = {
  'Cache-Control': 'private, no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff'
};

function safeEqual(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

function sign(data, secret) {
  const payload = Buffer.from(JSON.stringify(data)).toString('base64url');
  return payload + '.' + createHmac('sha256', secret).update(payload).digest('base64url');
}

function verify(value, type, secret) {
  if (!value || value.length > 2500) return null;
  const [payload, signature, extra] = value.split('.');
  if (!payload || !signature || extra !== undefined) return null;

  const expected = createHmac('sha256', secret).update(payload).digest('base64url');
  if (!safeEqual(signature, expected)) return null;

  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.type === type && Number.isInteger(data.exp) && data.exp > Date.now()
      ? data
      : null;
  } catch {
    return null;
  }
}

function readCookie(request, name) {
  return (request.headers.get('cookie') || '')
    .split(';')
    .map(value => value.trim())
    .find(value => value.startsWith(name + '='))
    ?.slice(name.length + 1);
}

function cookie(name, value, age) {
  return `${name}=${value}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Lax`;
}

function redirect(target, cookies = []) {
  const headers = new Headers({ ...baseHeaders, Location: target });
  for (const value of cookies) headers.append('Set-Cookie', value);
  return new Response(null, { status: 303, headers });
}

function login(error = '') {
  const messages = {
    denied: 'Google hisobingdagi email tasdiqlangan bo‘lishi kerak.',
    expired: 'Kirish seansi tugadi. Qayta urin.',
    declined: 'Google orqali kirish bekor qilindi. Qayta urin.',
    client: 'Google Client ID yoki Client Secret’ni qabul qilmadi. Vercel’dagi GOOGLE_CLIENT_ID va GOOGLE_CLIENT_SECRET bir xil OAuth client’dan olinganini va yangi secret Enabled ekanini tekshir.',
    callback: 'Google kirish kodini qabul qilmadi. Authorized redirect URI qiymatini tekshir va yangidan kir.',
    token: 'Google kirish kodini sessiyaga almashtira olmadi. Vercel Logs’da jarvis_oauth_token xabarini tekshir.',
    profile: 'Google hisob ma’lumotini olishning iloji bo‘lmadi.',
    network: 'Vercel Google bilan bog‘lana olmadi. Bir ozdan keyin qayta urin.',
    failed: 'Google orqali kirish tugamadi. Qayta urin.',
    setup: 'Google orqali kirish hali sozlanmagan.'
  };
  const detail = Object.hasOwn(messages, error) ? messages[error] : '';

  const html = `<!doctype html>
<html lang="uz">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>JARVIS · Kirish</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100svh;
      display: grid;
      place-items: center;
      padding: 1rem;
      background: radial-gradient(circle at 50% 42%, #1b355c, #0d111a 58%);
      color: #edf4ff;
      font: 1rem system-ui;
    }
    main {
      width: min(100%, 390px);
      padding: 2rem;
      border: 1px solid #3b5275;
      border-radius: 22px;
      background: #151c2a;
      box-shadow: 0 20px 70px #03091699;
    }
    h1 { font-size: 2rem; margin: 0 0 .75rem; letter-spacing: .12em; }
    p { color: #c5d7ef; line-height: 1.55; }
    a {
      display: block;
      margin-top: 1.25rem;
      padding: .8rem;
      border-radius: 12px;
      background: #b7d4ff;
      color: #13294a;
      font-weight: 700;
      text-align: center;
      text-decoration: none;
    }
    a:focus-visible { outline: 2px solid white; outline-offset: 4px; }
    .error { color: #f9c8c8; }
  </style>
</head>
<body>
  <main>
    <h1>JARVIS</h1>
    <p>Shaxsiy yordamchingga kir.</p>
    ${detail ? `<p class="error" role="status">${detail}</p>` : ''}
    ${error === 'setup' ? '' : '<a href="/api/jarvis?route=google">Google bilan kirish</a>'}
  </main>
</body>
</html>`;

  return new Response(html, {
    status: error === 'setup' ? 503 : 200,
    headers: { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8' }
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== 'GET') {
      return new Response(null, { status: 405, headers: { ...baseHeaders, Allow: 'GET' } });
    }
    if (url.origin !== origin) return redirect(origin);

    const clientId = process.env.GOOGLE_CLIENT_ID?.trim();
    const clientSecret = process.env.GOOGLE_CLIENT_SECRET?.trim();
    const secret = process.env.JARVIS_PASSWORD;
    if (!clientId || !clientSecret || !secret) return login('setup');

    const route = url.searchParams.get('route');

    if (url.pathname === '/api/jarvis' && route === 'google') {
      const state = randomBytes(24).toString('base64url');
      const verifier = randomBytes(48).toString('base64url');
      const challenge = createHash('sha256').update(verifier).digest('base64url');
      const destination = new URL('https://accounts.google.com/o/oauth2/v2/auth');

      destination.search = new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: redirectUri,
        scope: 'openid email profile',
        state,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        prompt: 'select_account'
      }).toString();

      const signedState = sign({
        type: 'state',
        state,
        verifier,
        exp: Date.now() + stateAge * 1000
      }, secret);

      return redirect(destination.href, [cookie(stateCookie, signedState, stateAge)]);
    }

    if (url.pathname === '/api/jarvis' &&
        (url.searchParams.has('code') || url.searchParams.has('error'))) {
      const state = verify(readCookie(request, stateCookie), 'state', secret);
      const clear = cookie(stateCookie, '', 0);

      if (!state || !safeEqual(state.state, url.searchParams.get('state'))) {
        return redirect('/?login=expired', [clear]);
      }

      if (url.searchParams.has('error')) {
        const error = url.searchParams.get('error');
        return redirect(error === 'access_denied' ? '/?login=declined' : '/?login=failed', [clear]);
      }

      try {
        const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
          method: 'POST',
          signal: AbortSignal.timeout(15000),
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: clientId,
            client_secret: clientSecret,
            redirect_uri: redirectUri,
            code: url.searchParams.get('code'),
            code_verifier: state.verifier
          })
        });

        const token = await tokenResponse.json().catch(() => ({}));
        if (!tokenResponse.ok) {
          const knownErrors = ['invalid_client', 'unauthorized_client', 'invalid_grant', 'redirect_uri_mismatch'];
          const reason = knownErrors.includes(token.error) ? token.error : 'other';
          console.warn('jarvis_oauth_token', tokenResponse.status, reason);

          let failure = 'token';
          if (tokenResponse.status === 401 || ['invalid_client', 'unauthorized_client'].includes(reason)) {
            failure = 'client';
          } else if (['invalid_grant', 'redirect_uri_mismatch'].includes(reason)) {
            failure = 'callback';
          }
          return redirect('/?login=' + failure, [clear]);
        }

        if (typeof token.access_token !== 'string') return redirect('/?login=token', [clear]);

        const profileResponse = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
          signal: AbortSignal.timeout(15000),
          headers: { Authorization: 'Bearer ' + token.access_token }
        });

        if (!profileResponse.ok) {
          console.warn('jarvis_oauth_profile', profileResponse.status);
          return redirect('/?login=profile', [clear]);
        }

        const profile = await profileResponse.json();
        const email = typeof profile.email === 'string' ? profile.email.trim() : '';
        if (profile.email_verified !== true || !email || typeof profile.sub !== 'string' || !profile.sub) {
          return redirect('/?login=denied', [clear]);
        }

        const name = String(profile.given_name || profile.name || email.split('@')[0]).slice(0, 60);
        const session = sign({
          type: 'session',
          sub: profile.sub,
          name,
          exp: Date.now() + sessionAge * 1000
        }, secret);

        return redirect('/', [clear, cookie(sessionCookie, session, sessionAge)]);
      } catch {
        return redirect('/?login=network', [clear]);
      }
    }

    const session = verify(readCookie(request, sessionCookie), 'session', secret);
    const profileRoute = url.pathname === '/api/profile' || route === 'profile';

    if (!session) {
      return profileRoute
        ? Response.json({ error: 'Kirish kerak.' }, { status: 401, headers: baseHeaders })
        : login(url.searchParams.get('login'));
    }

    if (profileRoute) {
      return Response.json({ name: session.name }, { headers: baseHeaders });
    }

    return new Response(page, {
      headers: { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8' }
    });
  }
};
