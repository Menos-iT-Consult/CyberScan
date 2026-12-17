# CyberScan
# CyberScan

Production-oriented monorepo for authorized, passive cybersecurity reconnaissance.

## Monorepo structure

```text
apps/
  api/                 Fastify API, BullMQ workers, SSE, Prisma
    prisma/schema.prisma
    src/scope.ts       Scope/CIDR and SSRF guardrails
    src/recon.ts       Passive DNS/TLS/header/CT checks
    src/report.ts      Findings and remediation report generator
    src/server.ts      API, SSE, OpenAPI, webhooks
  web/                 Next.js App Router security console
packages/
  shared/              Zod schemas and shared strict TypeScript types
```

## Run locally (Windows / PowerShell)

Install Node.js 20+ (Docker Desktop is optional). From the repository root:

```powershell
Copy-Item .env.example .env
npm install
npm run dev
```

Wait for Next.js to print `Ready` (the first start may take about a minute), then open `http://localhost:3000`. The root `npm run dev` command builds the shared package and starts both API and web app concurrently. Keep that terminal open; press `Ctrl+C` there to stop both services.

For account and project features, start PostgreSQL with `docker compose up -d`, apply the initial migration with `npm run db:migrate`, and configure `BETTER_AUTH_SECRET`. Email/password signup also requires working SMTP settings so verification emails can be sent. Google sign-in requires OAuth credentials in Google Cloud. The local Fastify listener on port 4000 is still available for the API starter; the account and project UI uses the same-origin Next.js API routes on port 3000.

## Services

- Web console: `http://localhost:3000`
- API: `http://localhost:4000`
- Swagger/OpenAPI docs: `http://localhost:4000/docs`
- OpenAPI JSON: `http://localhost:4000/openapi.json`

## Environment variables

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | PostgreSQL Prisma connection |
| `REDIS_URL` | BullMQ/SSE Redis connection |
| `API_PORT` | API listener port |
| `WEB_ORIGIN` | Allowed frontend origin |
| `BETTER_AUTH_SECRET` | Random session/auth secret (32+ characters) |
| `BETTER_AUTH_URL` | Canonical app URL used for auth callbacks |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Optional Google OAuth credentials |
| `NEXT_PUBLIC_GOOGLE_AUTH_ENABLED` | Show Google sign-in when credentials are configured |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | SMTP required for email verification |
| `STRIPE_SECRET_KEY` / `STRIPE_WEBHOOK_SECRET` | Verified Stripe billing |
| `PAYSTACK_SECRET_KEY` / `PAYSTACK_WEBHOOK_SECRET` | Verified Paystack billing |

Generate `BETTER_AUTH_SECRET` with `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"` and keep it out of source control. For Google OAuth, register `https://your-domain/api/auth/callback/google` as an authorized redirect URI, configure both Google credentials, and set `NEXT_PUBLIC_GOOGLE_AUTH_ENABLED=true`.

## Deploying on Vercel

Deploy this as one Vercel project with the project **Root Directory** set to `apps/web` and the Next.js framework selected. The project config is `apps/web/vercel.json`. Its build runs the shared and API workspace builds before Next.js. The Next.js deployment includes API functions at `/api/*`, so the frontend and API share one project and domain; this is one deployment, not one persistent Node.js process.

Email/password authentication uses Better Auth sessions persisted in PostgreSQL. Email signup requires SMTP verification. Google sign-in appears when both OAuth credentials are set and `NEXT_PUBLIC_GOOGLE_AUTH_ENABLED=true`; configure the Google OAuth callback as `https://your-domain/api/auth/callback/google` (and the equivalent localhost callback for development). Configure `DATABASE_URL`, `BETTER_AUTH_SECRET`, `BETTER_AUTH_URL`, SMTP credentials, and the Google credentials in Vercel. Apply Prisma schema changes before deploying with `npm run db:migrate` from the repository root in an environment that can reach the database. Console pages require a valid session, and project create/list/scope data is persisted and isolated by owner.

Scan, billing, credits, API-key, and webhook operations are not yet production features; scan execution remains disabled. The BullMQ worker is not a Vercel function; durable scan/job state and a separate worker are still required before enabling asynchronous scans.

For local development, start Postgres with Docker, apply the schema using `npm run db:push`, fill in `.env`, then run `npm run dev`. The web app runs on port 3000 and the standalone API on port 4000.

## Safety model

Every scan requires a project scope, explicit authorization confirmation, DNS resolution checks, and in-scope validation. Private, loopback, link-local, metadata, and RFC1918 targets are blocked. Deep scans require project DNS verification. The engine performs read-only DNS, TLS, header, and certificate-transparency requests and never sends exploit traffic.