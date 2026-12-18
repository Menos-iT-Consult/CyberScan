import { betterAuth, type BetterAuthOptions } from "better-auth";
import { prismaAdapter } from "better-auth/adapters/prisma";
import nodemailer from "nodemailer";
import { prisma } from "./prisma.js";
export { prisma };

const smtpHost = process.env.SMTP_HOST;
const smtpUser = process.env.SMTP_USER;
const smtpPassword = process.env.SMTP_PASSWORD;
const smtpFrom = process.env.SMTP_FROM;
const smtpPort = Number(process.env.SMTP_PORT ?? 587);
const hasAnySmtpConfig = Boolean(smtpHost || smtpUser || smtpPassword || smtpFrom);
const hasCompleteSmtpConfig = Boolean(smtpHost && smtpUser && smtpPassword && smtpFrom);
const mailer = smtpHost && smtpUser && smtpPassword && smtpFrom
  ? nodemailer.createTransport({
      host: smtpHost,
      port: smtpPort,
      secure: smtpPort === 465,
      auth: { user: smtpUser, pass: smtpPassword },
    })
  : null;

const googleClientId = process.env.GOOGLE_CLIENT_ID;
const googleClientSecret = process.env.GOOGLE_CLIENT_SECRET;
const githubClientId = process.env.GITHUB_CLIENT_ID;
const githubClientSecret = process.env.GITHUB_CLIENT_SECRET;

function createAuth() {
  const secret = process.env.BETTER_AUTH_SECRET
    ?? (process.env.NODE_ENV === "development" ? process.env.JWT_SECRET : undefined);
  if (!secret) {
    throw new Error("BETTER_AUTH_SECRET must be configured with a random value of at least 32 characters.");
  }
  if (secret.length < 32) {
    throw new Error("BETTER_AUTH_SECRET must be at least 32 characters long.");
  }
  if (hasAnySmtpConfig && !hasCompleteSmtpConfig) {
    throw new Error("Configure SMTP_HOST, SMTP_USER, SMTP_PASSWORD, and SMTP_FROM together.");
  }
  if (hasCompleteSmtpConfig && (!Number.isInteger(smtpPort) || smtpPort < 1 || smtpPort > 65535)) {
    throw new Error("SMTP_PORT must be an integer between 1 and 65535.");
  }
  if (Boolean(googleClientId) !== Boolean(googleClientSecret)) {
    throw new Error("Configure GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET together.");
  }
  if (Boolean(githubClientId) !== Boolean(githubClientSecret)) {
    throw new Error("Configure GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET together.");
  }
  const baseURL = process.env.BETTER_AUTH_URL
    ?? (process.env.NODE_ENV === "development" ? "http://localhost:3000" : undefined);
  if (!baseURL) {
    throw new Error("BETTER_AUTH_URL must be configured with the canonical application URL.");
  }
  let baseURLProtocol: string;
  try {
    baseURLProtocol = new URL(baseURL).protocol;
  } catch {
    throw new Error("BETTER_AUTH_URL must be a valid absolute URL.");
  }
  if (baseURLProtocol !== "http:" && baseURLProtocol !== "https:") {
    throw new Error("BETTER_AUTH_URL must use HTTP or HTTPS.");
  }
  if (process.env.NODE_ENV === "production" && baseURLProtocol !== "https:") {
    throw new Error("BETTER_AUTH_URL must use HTTPS in production.");
  }

  const options: BetterAuthOptions = {
    secret,
    baseURL,
    database: prismaAdapter(prisma, { provider: "postgresql" }),
    databaseHooks: {
      user: {
        create: {
          after: async (user) => {
            await prisma.creditLedger.createMany({
              data: [{
                userId: user.id,
                delta: 100,
                reason: "starter_grant",
                referenceId: "starter",
                idempotencyKey: `starter-grant:${user.id}`,
              }],
              skipDuplicates: true,
            });
          },
        },
      },
    },
    emailAndPassword: {
      enabled: true,
      requireEmailVerification: true,
    },
    emailVerification: {
      sendOnSignUp: true,
      sendVerificationEmail: async ({ user, url }) => {
        if (!mailer || !smtpFrom) {
          throw new Error("Email verification is unavailable until SMTP_HOST, SMTP_USER, SMTP_PASSWORD, and SMTP_FROM are configured.");
        }
        await mailer.sendMail({
          from: smtpFrom,
          to: user.email,
          subject: "Verify your CyberScan email",
          text: `Verify your email address to finish creating your account:\n\n${url}`,
        });
      },
    },
    socialProviders: {
      ...(googleClientId && googleClientSecret
        ? { google: { clientId: googleClientId, clientSecret: googleClientSecret } }
        : {}),
      ...(githubClientId && githubClientSecret
        ? { github: { clientId: githubClientId, clientSecret: githubClientSecret } }
        : {}),
    },
  };
  return betterAuth(options);
}

let authInstance: ReturnType<typeof createAuth> | undefined;

export function getAuth() {
  if (authInstance) return authInstance;
  authInstance = createAuth();
  return authInstance;
}
