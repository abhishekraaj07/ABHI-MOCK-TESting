import { PrismaClient } from '@prisma/client';

let prisma: PrismaClient;
try {
  prisma = new PrismaClient();
} catch (err) {
  console.warn('[AI Studio] Database not connected — using mock', err);
  const noOp = {
    findMany: async () => [],
    findFirst: async () => null,
    findUnique: async () => null,
    create: async (d: any) => d?.data ?? {},
    update: async (d: any) => d?.data ?? {},
    delete: async () => ({}),
    count: async () => 0,
    upsert: async (d: any) => d?.create ?? {},
  };
  prisma = new Proxy({}, { get: () => noOp }) as unknown as PrismaClient;
}

export { prisma };

