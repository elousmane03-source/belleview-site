const CMS_ORIGIN = 'https://belleview-site.belleviewsendou.workers.dev';
const COOKIE_NAME = '__Host-bv-oauth-state';
const STATE_TTL = 600;

function randomHex(byteCount = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteCount));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function readCookie(request, name) {
  const cookie = request.headers.get('Cookie') || '';
  for (const part of cookie.split(';')) {
    const [key, ...value] = part.trim().split('=');
    if (key === name) return value.join('=');
  }
  return '';
}

function baseHeaders(extra = {}) {
  return {
    'Cache-Control': 'no-store, max-age=0',
    'Pragma': 'no-cache',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    ...extra,
  };
}

function safeJsonForScript(value) {
  return JSON.stringify(value).replace(/[<>&\u2028\u2029]/g, (c) => ({
    '<': '\\u003c', '>': '\\u003e', '&': '\\u0026', '\u2028': '\\u2028', '\u2029': '\\u2029',
  })[c]);
}

function callbackPage(status, data) {
  const nonce = randomHex(16);
  const message = `authorization:github:${status}:${JSON.stringify(data)}`;
  const script = `
(() => {
  const expectedOrigin = ${safeJsonForScript(CMS_ORIGIN)};
  const responseMessage = ${safeJsonForScript(message)};
  if (!window.opener) return;
  const onMessage = (event) => {
    if (event.origin !== expectedOrigin || event.data !== 'authorizing:github') return;
    window.removeEventListener('message', onMessage, false);
    window.opener.postMessage(responseMessage, expectedOrigin);
    setTimeout(() => window.close(), 100);
  };
  window.addEventListener('message', onMessage, false);
  window.opener.postMessage('authorizing:github', expectedOrigin);
})();`;
  return new Response(`<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connexion BelleView</title></head><body><p>Finalisation de la connexion…</p><script nonce="${nonce}">${script}</script></body></html>`, {
    status: 200,
    headers: baseHeaders({
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    }),
  });
}

function clearStateCookie() {
  return `${COOKIE_NAME}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax`;
}

async function handleAuth(request, env) {
  const url = new URL(request.url);
  if (request.method !== 'GET') return new Response('Method not allowed', { status: 405 });
  if (url.searchParams.get('provider') !== 'github') return callbackPage('error', { error: 'Fournisseur de connexion invalide.' });
  if (!env.GITHUB_OAUTH_ID || !env.GITHUB_OAUTH_SECRET) {
    return callbackPage('error', { error: 'La connexion GitHub doit être configurée dans Cloudflare.' });
  }

  const state = randomHex();
  const callbackUrl = `${CMS_ORIGIN}/callback`;
  const authorizeUrl = new URL('https://github.com/login/oauth/authorize');
  authorizeUrl.searchParams.set('client_id', env.GITHUB_OAUTH_ID);
  authorizeUrl.searchParams.set('redirect_uri', callbackUrl);
  authorizeUrl.searchParams.set('scope', 'public_repo');
  authorizeUrl.searchParams.set('state', state);

  return new Response(null, {
    status: 302,
    headers: baseHeaders({
      Location: authorizeUrl.toString(),
      'Set-Cookie': `${COOKIE_NAME}=${state}; Path=/; Max-Age=${STATE_TTL}; Secure; HttpOnly; SameSite=Lax`,
    }),
  });
}

async function handleCallback(request, env) {
  const url = new URL(request.url);
  if (request.method !== 'GET') return callbackPage('error', { error: 'Requête invalide.' });
  const returnedState = url.searchParams.get('state') || '';
  const savedState = readCookie(request, COOKIE_NAME);
  const headers = baseHeaders({
    'Content-Type': 'text/html; charset=utf-8',
    'Set-Cookie': clearStateCookie(),
  });

  if (!savedState || !constantTimeEqual(returnedState, savedState)) {
    const page = callbackPage('error', { error: 'La vérification de connexion a expiré. Recommencez.' });
    const merged = new Headers(page.headers);
    for (const [key, value] of Object.entries(Object.fromEntries(new Headers(headers)))) merged.set(key, value);
    return new Response(page.body, { status: page.status, headers: merged });
  }

  if (url.searchParams.has('error')) {
    const page = callbackPage('error', { error: 'La connexion GitHub a été annulée.' });
    const merged = new Headers(page.headers);
    merged.set('Set-Cookie', clearStateCookie());
    return new Response(page.body, { status: page.status, headers: merged });
  }

  const code = url.searchParams.get('code');
  if (!code || !env.GITHUB_OAUTH_ID || !env.GITHUB_OAUTH_SECRET) {
    const page = callbackPage('error', { error: 'GitHub n’a pas renvoyé un code de connexion valide.' });
    const merged = new Headers(page.headers);
    merged.set('Set-Cookie', clearStateCookie());
    return new Response(page.body, { status: page.status, headers: merged });
  }

  try {
    const tokenResponse = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: env.GITHUB_OAUTH_ID,
        client_secret: env.GITHUB_OAUTH_SECRET,
        code,
        redirect_uri: `${CMS_ORIGIN}/callback`,
      }),
    });
    const tokenData = await tokenResponse.json();
    if (!tokenResponse.ok || !tokenData.access_token) {
      const page = callbackPage('error', { error: 'GitHub a refusé la connexion. Vérifiez les identifiants OAuth dans Cloudflare.' });
      const merged = new Headers(page.headers);
      merged.set('Set-Cookie', clearStateCookie());
      return new Response(page.body, { status: page.status, headers: merged });
    }
    const page = callbackPage('success', { token: tokenData.access_token, provider: 'github' });
    const merged = new Headers(page.headers);
    merged.set('Set-Cookie', clearStateCookie());
    return new Response(page.body, { status: page.status, headers: merged });
  } catch {
    const page = callbackPage('error', { error: 'Impossible de terminer la connexion GitHub. Réessayez.' });
    const merged = new Headers(page.headers);
    merged.set('Set-Cookie', clearStateCookie());
    return new Response(page.body, { status: page.status, headers: merged });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.origin !== CMS_ORIGIN) return new Response('Not found', { status: 404 });
    if (url.pathname === '/auth') return handleAuth(request, env);
    if (url.pathname === '/callback') return handleCallback(request, env);
    return env.ASSETS.fetch(request);
  },
};
