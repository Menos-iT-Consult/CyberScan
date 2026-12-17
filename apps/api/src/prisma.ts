import { PrismaClient } from "@prisma/client";

const globalForPrisma = globalThis as typeof globalThis & { cyberscanPrisma?: PrismaClient };

export const prisma = globalForPrisma.cyberscanPrisma ?? new PrismaClient();

if (process.env.NODE_ENV !== "production") globalForPrisma.cyberscanPrisma = prisma;
