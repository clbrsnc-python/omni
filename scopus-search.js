/**
 * OmniScholar Cloudflare Worker — Scopus OA Encrypted Key Vault + CORS-Safe Academic Proxy
 * Zero 7-day pause, zero npm dependencies (uses native WebCrypto + Neon HTTP SQL API).
 *
 * Required Worker Secrets (`wrangler secret put ...`):
 *   - NEON_DATABASE_URL         (e.g. postgresql://neondb_owner:...@ep-xxx.aws.neon.tech/neondb?sslmode=require)
 *   - NEON_AUTH_URL             (e.g. https://ep-xxx.neonauth.us-east-2.aws.neon.tech/neondb/auth)
 *   - SCOPUS_ENCRYPTION_SECRET  (strong random string, >= 32 characters)
 * Optional Secrets:
 *   - ALLOWED_ORIGIN            (default: https://clbrsnc-python.github.io)
 *   - CORE_API_KEY              (optional free CORE v3 API key for higher limits)
 */

const enc = new TextEncoder();

function corsHeaders(env, origin) {
  const allowed = env.ALLOWED_ORIGIN || '*';
  const allowOrigin =
    allowed === '*'
      ? '*'
      : origin && (origin === allowed || origin.startsWith('http://localhost'))
        ? origin
        : allowed;
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Headers': 'authorization, content-type',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    Vary: 'Origin',
  };
}

function jsonResp(body, status, headers) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...headers, 'Content-Type': 'application/json' },
  });
}

function toB64(bytes) {
  let s = '';
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s);
}

function fromB64(value) {
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

function b64UrlToBytes(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return fromB64(padded);
}

async function getAesKey(secret) {
  if (!secret || secret.length < 32) {
    throw new Error('SCOPUS_ENCRYPTION_SECRET must be at least 32 characters');
  }
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(secret));
  return crypto.subtle.importKey('raw', digest, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function encryptValue(plain, secret) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await getAesKey(secret);
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plain));
  return { ciphertext: toB64(new Uint8Array(cipher)), iv: toB64(iv) };
}

async function decryptValue(ciphertext, iv, secret) {
  const key = await getAesKey(secret);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(iv) }, key, fromB64(ciphertext));
  return new TextDecoder().decode(plain);
}

// Execute parameterized SQL against Neon's built-in Serverless SQL-over-HTTP endpoint
async function neonSql(env, query, params = []) {
  const parsed = new URL(env.NEON_DATABASE_URL);
  const endpoint = `https://${parsed.hostname}/sql`;
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Neon-Connection-String': env.NEON_DATABASE_URL,
    },
    body: JSON.stringify({ query, params }),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Neon SQL error ${res.status}: ${errText}`);
  }
  return res.json();
}

// Verify Neon Auth JWT using its JWKS endpoint (supports RS256 / ES256 / EdDSA)
async function verifyNeonJwt(token, neonAuthUrl) {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const header = JSON.parse(new TextDecoder().decode(b64UrlToBytes(parts[0])));
  const payload = JSON.parse(new TextDecoder().decode(b64UrlToBytes(parts[1])));
  if (payload.exp && Date.now() / 1000 > payload.exp) return null;

  const base = neonAuthUrl.replace(/\/+$/, '');
  const jwksRes = await fetch(`${base}/.well-known/jwks.json`, { cf: { cacheTtl: 300 } });
  if (!jwksRes.ok) return null;
  const { keys = [] } = await jwksRes.json();
  const jwk = keys.find((k) => !header.kid || k.kid === header.kid) || keys[0];
  if (!jwk) return null;

  const algMap = {
    RS256: { importAlg: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, verifyAlg: { name: 'RSASSA-PKCS1-v1_5' } },
    ES256: { importAlg: { name: 'ECDSA', namedCurve: 'P-256' }, verifyAlg: { name: 'ECDSA', hash: 'SHA-256' } },
    EdDSA: { importAlg: { name: 'Ed25519' }, verifyAlg: { name: 'Ed25519' } },
  };
  const cfg = algMap[header.alg] || algMap.EdDSA;
  const key = await crypto.subtle.importKey('jwk', jwk, cfg.importAlg, false, ['verify']);
  const signingInput = enc.encode(`${parts[0]}.${parts[1]}`);
  const signature = b64UrlToBytes(parts[2]);
  const valid = await crypto.subtle.verify(cfg.verifyAlg, key, signature, signingInput);
  return valid && payload.sub ? payload : null;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const headers = corsHeaders(env, req.headers.get('Origin'));

    if (req.method === 'OPTIONS') {
      return new Response('ok', { headers });
    }

    // --- CORS-Safe Academic Proxy Routes for GitHub Pages (CORE, arXiv, DOAB) ---
    if (req.method === 'GET' && url.pathname === '/proxy/core') {
      const q = (url.searchParams.get('q') || '').trim().slice(0, 400);
      if (!q) return jsonResp({ results: [] }, 400, headers);
      const coreHeaders = { Accept: 'application/json' };
      if (env.CORE_API_KEY) coreHeaders.Authorization = `Bearer ${env.CORE_API_KEY}`;
      const r = await fetch(`https://api.core.ac.uk/v3/search/works/?q=${encodeURIComponent(q)}&limit=60&offset=0`, {
        headers: coreHeaders,
      });
      const body = await r.text();
      return new Response(body, { status: r.status, headers: { ...headers, 'Content-Type': 'application/json' } });
    }

    if (req.method === 'GET' && url.pathname === '/proxy/arxiv') {
      const q = (url.searchParams.get('q') || '').trim().slice(0, 400);
      const start = Number(url.searchParams.get('start') || 0);
      if (!q) return new Response('', { status: 400, headers });
      const r = await fetch(
        `https://export.arxiv.org/api/query?search_query=${encodeURIComponent(q)}&start=${start}&max_results=100`,
      );
      const xml = await r.text();
      return new Response(xml, { status: r.status, headers: { ...headers, 'Content-Type': 'application/xml; charset=utf-8' } });
    }

    if (req.method === 'GET' && url.pathname === '/proxy/doab') {
      const q = (url.searchParams.get('q') || '').trim().slice(0, 400);
      if (!q) return jsonResp({ results: [] }, 400, headers);
      try {
        const direct = await fetch(
          `https://directory.doabooks.org/rest/search?query=${encodeURIComponent(q)}&expand=metadata&limit=60`,
          { headers: { Accept: 'application/json' } },
        );
        if (direct.ok) {
          const items = await direct.json();
          return jsonResp({ source: 'doab-direct', items }, 200, headers);
        }
      } catch {
        // fallback below
      }
      const oa = await fetch(
        `https://api.openalex.org/works?search=${encodeURIComponent(q)}&filter=is_oa:true,type:book&per-page=100&page=1`,
      );
      const data = oa.ok ? await oa.json() : { results: [] };
      return jsonResp({ source: 'doab-openalex', results: data.results || [] }, 200, headers);
    }

    // --- Scopus Encrypted Key Vault & Search Endpoint ---
    if (req.method !== 'POST') {
      return jsonResp({ error: 'Method not allowed' }, 405, headers);
    }

    try {
      const authHeader = req.headers.get('Authorization') || '';
      if (!authHeader.startsWith('Bearer ')) {
        return jsonResp({ error: 'Authentication required' }, 401, headers);
      }
      const user = await verifyNeonJwt(authHeader.slice(7), env.NEON_AUTH_URL);
      if (!user) {
        return jsonResp({ error: 'Invalid or expired Neon session token' }, 401, headers);
      }

      const body = await req.json();
      const action = body?.action;

      if (action === 'status') {
        const res = await neonSql(env, 'select user_id from public.user_scopus_keys where user_id = $1 limit 1', [
          user.sub,
        ]);
        return jsonResp({ configured: (res.rows || []).length > 0 }, 200, headers);
      }

      if (action === 'save') {
        const apiKey = String(body?.apiKey || '').trim();
        if (apiKey.length < 8 || apiKey.length > 300) {
          return jsonResp({ error: 'Invalid API key format' }, 400, headers);
        }
        const encrypted = await encryptValue(apiKey, env.SCOPUS_ENCRYPTION_SECRET);
        await neonSql(
          env,
          `insert into public.user_scopus_keys (user_id, ciphertext, iv, updated_at)
           values ($1, $2, $3, now())
           on conflict (user_id) do update
           set ciphertext = excluded.ciphertext, iv = excluded.iv, updated_at = now()`,
          [user.sub, encrypted.ciphertext, encrypted.iv],
        );
        return jsonResp({ saved: true }, 200, headers);
      }

      if (action === 'delete') {
        await neonSql(env, 'delete from public.user_scopus_keys where user_id = $1', [user.sub]);
        return jsonResp({ deleted: true }, 200, headers);
      }

      if (action === 'search') {
        const term = String(body?.term || '').trim();
        if (!term || term.length > 500) {
          return jsonResp({ error: 'Search term is required and must be under 500 characters' }, 400, headers);
        }
        const res = await neonSql(
          env,
          'select ciphertext, iv from public.user_scopus_keys where user_id = $1 limit 1',
          [user.sub],
        );
        const saved = (res.rows || [])[0];
        if (!saved) {
          return jsonResp({ error: 'No Scopus API key saved for this account' }, 400, headers);
        }
        const apiKey = await decryptValue(saved.ciphertext, saved.iv, env.SCOPUS_ENCRYPTION_SECRET);
        const offsets = [0, 25, 50, 75];
        const responses = await Promise.all(
          offsets.map(async (start) => {
            const scopusUrl = `https://api.elsevier.com/content/search/scopus?query=${encodeURIComponent(
              `TITLE-ABS-KEY(${term}) AND OA(ALL)`,
            )}&count=25&start=${start}&httpAccept=application/json`;
            const r = await fetch(scopusUrl, {
              headers: { 'X-ELS-APIKey': apiKey, Accept: 'application/json' },
            });
            if (!r.ok) return { 'search-results': { entry: [] } };
            return r.json();
          }),
        );
        const raw = responses.flatMap((r) => r?.['search-results']?.entry || []).filter((x) => x && !x.error);
        const items = raw.map((item) => ({
          id: item['dc:identifier'] || crypto.randomUUID(),
          title: item['dc:title'] || 'Scopus Open Access Work',
          authors: item['dc:creator'] || 'Scopus Author',
          year: item['prism:coverDate'] ? String(item['prism:coverDate']).slice(0, 4) : 'N/A',
          journal: item['prism:publicationName'] || 'Scopus Indexed Journal',
          volume: item['prism:volume'] || '',
          issue: item['prism:issueIdentifier'] || '',
          pages: item['prism:pageRange'] || '',
          doi: item['prism:doi'] || '',
          language: item.language || 'Language not specified',
          pdfUrl: item['prism:doi']
            ? `https://doi.org/${item['prism:doi']}`
            : (item.link || []).find((l) => l['@ref'] === 'scopus')?.['@href'] || null,
          abstract: item['dc:description'] || 'Indexed in Elsevier Scopus Open Access database.',
          keywords: item.authkeywords
            ? String(item.authkeywords)
                .split(/;|,/)
                .map((k) => k.trim())
                .filter(Boolean)
            : [],
          source: 'Scopus OA',
          type: 'article',
          documentType: item.subtypeDescription || 'Article',
          peerReviewed: true,
        }));
        return jsonResp({ items }, 200, headers);
      }

      return jsonResp({ error: 'Unknown action' }, 400, headers);
    } catch (error) {
      console.error('Worker error:', error);
      return jsonResp({ error: 'Scopus operation failed' }, 500, headers);
    }
  },
};
