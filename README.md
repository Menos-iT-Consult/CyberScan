# CyberScan

Authenticated platform for authorized, passive reconnaissance. Enabled remote checks: DNS (1 credit), email security (1), RDAP/ASN (1), TLS/HTTP headers (2), and archived URLs (2). Browser-based tools run locally without uploading input. Billing, API keys, webhooks, CT enumeration, and active scanners are not enabled.

## Repository layout

```text
apps/
  api/
    prisma/            PostgreSQL schema and migrations
    src/               Fastify docs, auth, scope checks, recon, reports, BullMQ worker
    Dockerfile         Vercel Daemon image for the durable scan worker
  web/
    app/               Next.js console and scan/report UI
    pages/api/         Authenticated same-origin API routes
    vercel.json        Single Next.js project plus the worker Daemon
packages/
  shared/              Shared Zod schemas and TypeScript types
```

## Run locally (Windows / PowerShell)

Requirements: Node.js 20+, npm, and Docker Desktop. From the repository root:

```powershell
Copy-Item .env.example .env
npm install
docker compose up -d
npm run db:migrate
npm run dev
```

The local `.env.example` database URL matches `docker-compose.yml`. Use valid PostgreSQL credentials if you change it. The migration command must succeed before authentication, projects, credits, or scans can persist. The development launcher starts Next.js, the API documentation listener, and (when `REDIS_URL` is set) the BullMQ worker. Open `http://localhost:3000`; the API docs listener is at `http://localhost:4000/docs`.

Email/password signup requires working SMTP credentials for email verification. Google sign-in requires OAuth credentials from Google Cloud; GitHub sign-in requires an OAuth App configured in GitHub Developer Settings. The local worker uses Redis at `REDIS_URL` and listens for health checks on port 8790.

## Vercel deployment

Use one Vercel project with **Root Directory** set to `apps/web` and the Next.js framework. The Next.js app and authenticated API routes deploy together under the same domain. `apps/web/vercel.json` also configures one internal Vercel Daemon (`passive-scan-worker`) that consumes BullMQ jobs; it is not a second public service.

Configure these Vercel environment variables for **Production**:

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | PostgreSQL connection string used by the app and worker |
| `REDIS_URL` | Redis connection string used by the scan queue and rate limiter |
| `BETTER_AUTH_SECRET` | Random session/auth secret, at least 32 characters |
| `BETTER_AUTH_URL` | Canonical HTTPS application URL |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | Email verification |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Google OAuth credentials from Google Cloud |
| `NEXT_PUBLIC_GOOGLE_AUTH_ENABLED` | Set to `true` to show Google sign-in after configuring its credentials |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub OAuth App credentials |
| `NEXT_PUBLIC_GITHUB_AUTH_ENABLED` | Set to `true` to show GitHub sign-in after configuring its credentials |

For Google OAuth, register `https://your-domain/api/auth/callback/google` in Google Cloud. For GitHub OAuth, set the authorization callback URL to `https://your-domain/api/auth/callback/github`. Use the matching localhost callback URLs during local development. Set each provider's client ID and secret, and its `NEXT_PUBLIC_*_AUTH_ENABLED=true` flag in the deployment environment; never commit credentials.

Apply migrations from a machine that can reach the production database with `npm run db:migrate` before deploying. Scans are intentionally disabled on Vercel preview deployments and `vercel dev`, because Vercel Daemons run only for production deployments. For local scans, run `npm run dev` with valid PostgreSQL and Redis URLs.

For Upstash, set `REDIS_URL` to the connection URL (not the `redis-cli` command). Use `rediss://default:<token>@<host>:6379`; the app also enforces TLS for Upstash hosts.

The Daemon is continuously provisioned in region `iad1` and consumes the Vercel plan's provisioned-memory quota while idle. Review [Vercel Daemon quotas](https://vercel.com/docs/daemons/limits) before enabling it on a quota-limited plan.

## Scan safeguards and accounting

- Every scan requires a signed-in user, explicit authorization acknowledgement, an owned project, an allow-scope match, and public DNS resolution.
- Project owners can request a unique `_cyberscan-verification.<domain>` TXT challenge and verify it from the Projects page. Changing project scopes invalidates the prior ownership verification. This proves DNS control; it does not enable active scanners.
- Explicit deny rules take precedence. Exact domain rules authorize only the exact domain; wildcard rules authorize the apex and its subdomains.
- Private, loopback, link-local, metadata, reserved, and IPv4-mapped private destinations are blocked. TLS and HTTPS requests pin to the validated public address, use `HEAD`, and do not follow redirects.
- Email checks query SPF/DMARC and only a user-supplied DKIM selector. RDAP uses IANA bootstrap registries and RIPE Stat for ASN context; archived URLs come from the Internet Archive and are filtered to the scoped domain. Remote responses have byte/time bounds; no target content is crawled.
- The Tools page includes local SHA-256/384/512 hashing, HTTP header analysis, password-strength estimation, URL inspection, and PEM certificate parsing. Local inputs stay in the browser; certificate parsing does not validate trust chains.
- Scan launch limits are separate from credits: five launches per user per minute and one launch per target every 30 seconds.
- Each new account receives an idempotent 100-credit starter grant. A scan reserves credits transactionally before it is queued. Successful scans record settlement; terminal worker failures append an idempotent refund.
- Scan logs, results, findings, and reports are persisted in PostgreSQL. The owner-authenticated SSE endpoint replays persisted logs and supports `Last-Event-ID`; reports are available as JSON and Markdown.
- Vercel billing and top-ups are disabled. No payment confirmations or credit purchases are simulated.

## API routes

The same-origin API is documented at `/docs` and `/api/openapi.json`. The enabled routes include:

- `GET/POST /api/v1/projects`
- `POST /api/v1/projects/:id/scopes`
- `GET/POST /api/v1/scans`
- `GET /api/v1/scans/:id`, `/logs`, `/stream`, and `/report`
- `GET /api/v1/findings`
- `GET /api/v1/credits/balance`

Interactive routes require the Better Auth session cookie. Scan creation also requires a same-origin request and the authorization acknowledgement. The public API-key system is not enabled.
