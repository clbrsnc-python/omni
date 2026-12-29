/**
 * OmniScholar Neon Proxy Cloudflare Worker
 * Routes Neon Auth (/auth/*) and Neon Data API (/rest/*) through workers.dev
 * to bypass ISP/mobile DNS blocks on *.aws.neon.tech — INCLUDING Google OAuth callbacks.
 *
 * Deploy via Wrangler:
 *   wrangler deploy neon-proxy.js --name omnischolar-neon-proxy
 *
 * Required Google Cloud Console OAuth 2.0 Authorized Redirect URI:
 *   https://omnischolar-neon-proxy.<your-subdomain>.workers.dev/auth/callback/google
 */

const DEFAULT_NEON_AUTH_ORIGIN = 'https://ep-noisy-field-bi9mg5p0.neonauth.c-5.ap-southeast-1.aws.neon.tech/neondb/auth';
const DEFAULT_NEON_REST_ORIGIN = 'https://ep-noisy-field-bi9mg5p0.apirest.c-5.ap-southeast-1.aws.neon.tech/neondb/rest/v1';
const DEFAULT_ALLOWED_ORIGIN = 'https://clbrsnc-python.github.io';

function getCorsHeaders(env, origin, reqHeaders = '') {
  const allowed = env.ALLOWED_ORIGIN || DEFAULT_ALLOWED_ORIGIN;
  const allowOrigin =
    allowed === '*'
      ? '*'
      : origin && (origin === allowed || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin))
        ? origin
        : allowed;

  const baseAllowHeaders = 'authorization, content-type, apikey, prefer, x-client-info, x-neon-client-info, x-omni-cookie, origin, accept, cache-control, pragma';
  const allowHeaders = reqHeaders ? `${baseAllowHeaders}, ${reqHeaders}` : baseAllowHeaders;

  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': allowHeaders,
    'Access-Control-Expose-Headers': 'x-omni-set-cookies, set-auth-jwt, content-range, location',
    Vary: 'Origin',
  };
}

function parseSetCookieRecords(rawSetCookies) {
  const records = [];
  for (const line of rawSetCookies) {
    const parts = line.split(';').map((p) => p.trim());
    const eqIdx = parts[0].indexOf('=');
    if (eqIdx <= 0) continue;
    const name = parts[0].slice(0, eqIdx).trim();
    const value = parts[0].slice(eqIdx + 1).trim();
    const lowerAttrs = parts.slice(1).map((a) => a.toLowerCase());
    const maxAgeAttr = lowerAttrs.find((a) => a.startsWith('max-age='));
    const isMaxAgeZero = maxAgeAttr && Number(maxAgeAttr.split('=')[1]) <= 0;
    const expired = value === '' || Boolean(isMaxAgeZero);
    records.push({ name, value, expired });
  }
  return records;
}

function rewriteSetCookieForWorker(line) {
  const segments = line
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s && !/^domain=/i.test(s) && !/^samesite=/i.test(s) && !/^path=/i.test(s));
  segments.push('Path=/', 'SameSite=None', 'Secure');
  return segments.join('; ');
}

function getSharedOAuthOrigin(neonAuthBase) {
  try {
    const u = new URL(neonAuthBase);
    const parts = u.hostname.split('.');
    if (parts.length > 2 && parts[1].startsWith('neonauth')) {
      return `${u.protocol}//${parts.slice(1).join('.')}`;
    }
  } catch {}
  return 'https://neonauth.c-5.ap-southeast-1.aws.neon.tech';
}

function rewriteNeonUrlToWorker(targetUrl, neonAuthBase, workerAuthBase, sharedOAuthOrigin, workerOrigin) {
  if (typeof targetUrl === 'string') {
    if (targetUrl.startsWith(neonAuthBase)) {
      return workerAuthBase + targetUrl.slice(neonAuthBase.length);
    }
    if (sharedOAuthOrigin && targetUrl.startsWith(`${sharedOAuthOrigin}/auth/`)) {
      return `${workerOrigin}${targetUrl.slice(sharedOAuthOrigin.length)}`;
    }
  }
  try {
    const parsed = new URL(targetUrl);
    const redirectUri = parsed.searchParams.get('redirect_uri');
    if (redirectUri) {
      if (redirectUri.startsWith(neonAuthBase)) {
        parsed.searchParams.set('redirect_uri', workerAuthBase + redirectUri.slice(neonAuthBase.length));
        return parsed.toString();
      }
      if (sharedOAuthOrigin && redirectUri.startsWith(`${sharedOAuthOrigin}/auth/`)) {
        parsed.searchParams.set('redirect_uri', `${workerOrigin}${redirectUri.slice(sharedOAuthOrigin.length)}`);
        return parsed.toString();
      }
    }
  } catch {}
  return targetUrl;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const origin = req.headers.get('Origin') || '';
    const reqCorsHeaders = req.headers.get('Access-Control-Request-Headers') || '';
    const cors = getCorsHeaders(env, origin, reqCorsHeaders);

    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: cors });
    }

    const neonAuthBase = (env.NEON_AUTH_URL || DEFAULT_NEON_AUTH_ORIGIN).replace(/\/+$/, '');
    const neonRestBase = (env.NEON_DATA_API_URL || DEFAULT_NEON_REST_ORIGIN).replace(/\/+$/, '');
    const sharedOAuthOrigin = getSharedOAuthOrigin(neonAuthBase);
    const workerAuthBase = `${url.origin}/auth`;

    let upstreamUrl = '';
    const isAuth = url.pathname === '/auth' || url.pathname.startsWith('/auth/');
    const isRest = url.pathname === '/rest' || url.pathname.startsWith('/rest/');

    if (url.pathname.startsWith('/auth/oauth/')) {
      upstreamUrl = `${sharedOAuthOrigin}${url.pathname}${url.search}`;
    } else if (isAuth) {
      const subPath = url.pathname.slice('/auth'.length);
      upstreamUrl = `${neonAuthBase}${subPath}${url.search}`;
    } else if (isRest) {
      const subPath = url.pathname.slice('/rest'.length);
      upstreamUrl = `${neonRestBase}${subPath}${url.search}`;
    } else {
      return new Response(JSON.stringify({ ok: true, service: 'omnischolar-neon-proxy' }), {
        status: 200,
        headers: { ...cors, 'Content-Type': 'application/json' },
      });
    }

    const fwdHeaders = new Headers(req.headers);
    fwdHeaders.delete('host');
    fwdHeaders.delete('cf-connecting-ip');
    fwdHeaders.delete('cf-ipcountry');
    fwdHeaders.delete('cf-ray');
    fwdHeaders.delete('cf-visitor');

    // Merge browser Cookie header with X-Omni-Cookie jar used by index.html / admin.html
    const omniCookie = req.headers.get('X-Omni-Cookie');
    const browserCookie = req.headers.get('Cookie');
    if (omniCookie && browserCookie) {
      fwdHeaders.set('Cookie', `${browserCookie}; ${omniCookie}`);
    } else if (omniCookie) {
      fwdHeaders.set('Cookie', omniCookie);
    }
    fwdHeaders.delete('X-Omni-Cookie');

    // Ensure Neon Auth sees the expected Origin when proxied
    if (isAuth && !fwdHeaders.get('Origin')) {
      fwdHeaders.set('Origin', env.ALLOWED_ORIGIN || DEFAULT_ALLOWED_ORIGIN);
    }

    const init = {
      method: req.method,
      headers: fwdHeaders,
      redirect: 'manual',
    };
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      init.body = await req.arrayBuffer();
    }

    const upstreamRes = await fetch(upstreamUrl, init);
    const outHeaders = new Headers(upstreamRes.headers);

    // Apply CORS headers
    for (const [k, v] of Object.entries(cors)) {
      outHeaders.set(k, v);
    }

    // Rewrite Set-Cookie headers for Worker origin AND emit X-Omni-Set-Cookies for fetch() cookie jar
    const rawSetCookies = typeof upstreamRes.headers.getSetCookie === 'function'
      ? upstreamRes.headers.getSetCookie()
      : [];
    if (rawSetCookies.length) {
      outHeaders.delete('set-cookie');
      for (const sc of rawSetCookies) {
        outHeaders.append('Set-Cookie', rewriteSetCookieForWorker(sc));
      }
      const records = parseSetCookieRecords(rawSetCookies);
      if (records.length) {
        outHeaders.set('X-Omni-Set-Cookies', JSON.stringify(records));
      }
    }

    // Rewrite Location header if Neon Auth redirects to its own *.aws.neon.tech URL or Google OAuth
    const location = outHeaders.get('Location');
    if (location) {
      outHeaders.set('Location', rewriteNeonUrlToWorker(location, neonAuthBase, workerAuthBase, sharedOAuthOrigin, url.origin));
    }

    // Rewrite Neon Auth URLs inside any /auth/* JSON response
    const contentType = outHeaders.get('Content-Type') || '';
    if (isAuth && contentType.includes('application/json')) {
      const text = await upstreamRes.text();
      try {
        const json = JSON.parse(text);
        if (json?.url && typeof json.url === 'string') {
          json.url = rewriteNeonUrlToWorker(json.url, neonAuthBase, workerAuthBase, sharedOAuthOrigin, url.origin);
        }
        return new Response(JSON.stringify(json), {
          status: upstreamRes.status,
          statusText: upstreamRes.statusText,
          headers: outHeaders,
        });
      } catch {
        return new Response(text, {
          status: upstreamRes.status,
          statusText: upstreamRes.statusText,
          headers: outHeaders,
        });
      }
    }

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: outHeaders,
    });
  },
};
