# OmniScholar — Neon + GitHub Pages Restoration Guide (Zero 7-Day Pause)

This package replaces Supabase with **Neon Postgres + Neon Auth + Neon Data API** (which auto-wakes on demand and never pauses permanently after 7 days) plus an optional free **Cloudflare Worker** for encrypted Scopus keys and CORS-free CORE/arXiv/DOAB proxying.

## Included Files
- `index.html` — Identical OmniScholar UI with Neon Google Sign-In, activity logging, and all **9 resources synced** (OpenAlex, CORE, arXiv, DOAJ, DOAB, Europe PMC, Unpaywall, Semantic Scholar, Scopus OA).
- `admin.html` — Administrator dashboard powered by Neon Auth + Neon Data API.
- `neon/schema.sql` — Postgres tables (`profiles`, `activity_logs`, `user_scopus_keys`) and `auth.user_id()` Row-Level Security (RLS) policies.
- `cloudflare-worker/scopus-search.js` + `wrangler.toml` — Free zero-pause Cloudflare Worker for AES-GCM encrypted Scopus keys and CORS-safe proxy routes (`/proxy/core`, `/proxy/arxiv`, `/proxy/doab`).

---

## Step-by-Step Setup

### 1. Create a Neon Project & Enable Auth + Data API
1. Sign up / log in at [console.neon.tech](https://console.neon.tech) and create a new Postgres project.
2. In your Neon project sidebar:
   - Enable **Neon Auth** → copy your **Auth URL** (`https://<id>.neonauth.<region>.aws.neon.tech/<db>/auth`).
   - Enable **Data API** → copy your **Data API URL** (`https://<id>.apirest.<region>.aws.neon.build/<db>/rest/v1`).
3. In **Neon Auth → Trusted Domains**, add:
   - `https://clbrsnc-python.github.io`
4. In **Neon Auth → Providers → Google**, enable Google OAuth with your Google Cloud OAuth Client ID and Client Secret.
5. In **Google Cloud Console → Credentials → OAuth 2.0 Client**, add this **Authorized redirect URI**:
   ```
   <YOUR_NEON_AUTH_URL>/callback/google
   ```

### 2. Run the SQL Schema
1. Open the **SQL Editor** in Neon Console.
2. Paste and run the entire contents of `neon/schema.sql`.

### 3. Deploy the Cloudflare Workers (Neon Mobile DNS Proxy + Scopus)
1. Install Wrangler (`npm i -g wrangler`) and run `wrangler login`.
2. **Deploy the Neon Auth/Data Proxy (`neon-proxy.js`)** so mobile carriers (Jio/Airtel 5G) never hit `*.aws.neon.tech` directly (including the Google OAuth callback):
   ```bash
   wrangler deploy neon-proxy.js --name omnischolar-neon-proxy --compatibility-date 2026-10-01
   ```
   Then in **Google Cloud Console → Credentials → OAuth 2.0 Client → Authorized redirect URIs**, add:
   ```
   https://omnischolar-neon-proxy.<your-subdomain>.workers.dev/auth/callback/google
   ```
   And in **Neon Auth → Trusted Domains**, ensure both `https://clbrsnc-python.github.io` and `https://omnischolar-neon-proxy.<your-subdomain>.workers.dev` are listed.
3. **Deploy the Scopus/Proxy Worker (`scopus-search.js`)**:
   Set your 3 secrets:
   ```bash
   wrangler secret put NEON_DATABASE_URL
   wrangler secret put NEON_AUTH_URL
   wrangler secret put SCOPUS_ENCRYPTION_SECRET
   ```
   *(Use a random string of at least 32 characters for `SCOPUS_ENCRYPTION_SECRET`.)*
   Deploy:
   ```bash
   wrangler deploy
   ```
   Copy the deployed worker URL (e.g., `https://omnischolar-scopus-worker.<your-subdomain>.workers.dev`).

### 4. Update Configuration & Push to GitHub Pages
1. Open `index.html` and replace the 3 constants near the top of the auth script:
   - `NEON_AUTH_URL`
   - `NEON_DATA_API_URL`
   - `OMNI_WORKER_URL`
2. Open `admin.html` and replace `NEON_AUTH_URL` and `NEON_DATA_API_URL`.
3. Upload `index.html` and `admin.html` to the branch your GitHub Pages publishes from (`supabase-clean` or switch GitHub **Settings → Pages** to `main` and push there).

### 5. Promote Your Admin Account
1. Visit `https://clbrsnc-python.github.io/omni/` and sign in with Google once.
2. In Neon **SQL Editor**, run:
   ```sql
   update public.profiles set is_admin = true where email = 'YOUR_ADMIN_EMAIL';
   ```
3. Visit `https://clbrsnc-python.github.io/omni/admin.html`.
