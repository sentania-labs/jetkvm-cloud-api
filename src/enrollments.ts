import * as crypto from "crypto";
import express from "express";
import * as jose from "jose";
import { Prisma } from "@prisma/client";
import { prisma } from "./db";
import {
  ConflictError,
  NotFoundError,
  TooManyRequestsError,
  UnauthorizedError,
  UnprocessableEntityError,
} from "./errors";
import { oidcProvider } from "./oidc-config";
import { clientAddress, rateLimit } from "./rate-limit";

/**
 * A device that has no browser asks to be enrolled and shows a user code. A
 * signed-in user claims the code, which creates the Device for them, and the
 * device collects its secret token by polling with the secret it hashed into
 * the request.
 */

const ENROLLMENT_TTL_MS = 15 * 60 * 1000;
// Approved enrollments get this long for the device to collect its token
const APPROVED_TTL_MS = 15 * 60 * 1000;
const POLL_INTERVAL_SECONDS = 5;
const MAX_ENROLLMENTS_PER_DEVICE = 3;

// No vowels and no look-alikes (0/O, 1/I/L), so a code is easy to read aloud
const USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LENGTH = 8;
const USER_CODE_ATTEMPTS = 5;

const MAX_DEVICE_ID_LENGTH = 128;
const MAX_SECRET_LENGTH = 256;
const MAX_NAME_LENGTH = 100;
// All rows, pending or decided, that have not expired
const MAX_LIVE_ENROLLMENTS = 10_000;

export const createLimit = rateLimit({
  windowMs: 60_000,
  max: 10,
  key: req => clientAddress(req),
});
export const pollLimit = rateLimit({
  windowMs: 60_000,
  max: 60,
  key: req => clientAddress(req),
});
// Guessing a code means calling claim or reject, so they share one budget
export const userLimit = rateLimit({
  windowMs: 60_000,
  max: 10,
  key: req => jose.decodeJwt(req.session?.id_token).sub ?? "unknown",
});

const hashSecret = (secret: string) =>
  crypto.createHash("sha256").update(secret).digest("hex");

const hashMatches = (storedHash: string, secretHash: string) =>
  crypto.timingSafeEqual(Buffer.from(storedHash, "hex"), Buffer.from(secretHash, "hex"));

const generateUserCode = () => {
  let code = "";
  for (let i = 0; i < USER_CODE_LENGTH; i++) {
    code += USER_CODE_ALPHABET[crypto.randomInt(USER_CODE_ALPHABET.length)];
  }
  return code;
};

const formatUserCode = (code: string) => `${code.slice(0, 4)}-${code.slice(4)}`;

/** Case and dashes do not matter. Null when the input cannot be a user code. */
const normalizeUserCode = (input: unknown) => {
  if (typeof input !== "string")
    throw new UnprocessableEntityError("Missing userCode in body");
  const code = input.replace(/-/g, "").toUpperCase();
  return new RegExp(`^[${USER_CODE_ALPHABET}]{${USER_CODE_LENGTH}}$`).test(code)
    ? code
    : null;
};

// Raw queries report a unique violation as P2010 with the Postgres code inside
const isUniqueViolation = (e: unknown) =>
  e instanceof Prisma.PrismaClientKnownRequestError &&
  (e.code === "P2002" || (e.code === "P2010" && e.meta?.code === "23505"));

// Expiry is decided by the database, at the statement that reads or changes a
// row: columns are UTC timestamps, and clock_timestamp() moves while a
// statement waits on a lock, unlike now(), which is fixed at transaction start
const DB_NOW = Prisma.sql`(clock_timestamp() AT TIME ZONE 'UTC')`;
const DB_EXPIRY = Prisma.sql`(clock_timestamp() AT TIME ZONE 'UTC' + ${ENROLLMENT_TTL_MS / 1000} * interval '1 second')`;

type Enrollment = {
  id: bigint;
  deviceId: string;
  userCode: string;
  secretHash: string;
  status: string;
  createdAt: Date;
  expiresAt: Date;
};

const deleteExpired = (db: Prisma.TransactionClient | typeof prisma = prisma) =>
  db.$executeRaw`DELETE FROM "DeviceEnrollment" WHERE "expiresAt" <= ${DB_NOW}`;

/**
 * The unexpired enrollment matching `where`, with its row locked. The lock is
 * taken first and expiry read after it, in a statement of its own: a statement
 * that waited for a lock does not look at its conditions again for a row that
 * did not change, so a deadline that passed during the wait would be missed.
 */
const lockLive = async (tx: Prisma.TransactionClient, where: Prisma.Sql) => {
  const [locked] = await tx.$queryRaw<{ id: bigint }[]>`
    SELECT "id" FROM "DeviceEnrollment" WHERE ${where} FOR UPDATE`;
  if (!locked) return undefined;
  const [row] = await tx.$queryRaw<Enrollment[]>`
    SELECT * FROM "DeviceEnrollment"
    WHERE "id" = ${locked.id} AND "expiresAt" > ${DB_NOW}`;
  return row;
};

export const Create = async (req: express.Request, res: express.Response) => {
  const { deviceId, secretHash } = (req.body ?? {}) as Record<string, unknown>;
  if (
    typeof deviceId !== "string" ||
    !deviceId ||
    deviceId.length > MAX_DEVICE_ID_LENGTH
  ) {
    throw new UnprocessableEntityError("Invalid deviceId in body");
  }
  if (typeof secretHash !== "string" || !/^[0-9a-f]{64}$/.test(secretHash)) {
    throw new UnprocessableEntityError("Invalid secretHash in body");
  }

  await deleteExpired();

  for (let attempt = 0; attempt < USER_CODE_ATTEMPTS; attempt++) {
    const userCode = generateUserCode();
    try {
      const enrollment = await prisma.$transaction(async tx => {
        // One request at a time per device, so the cap and the lookup of an
        // existing enrollment cannot be raced past
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${deviceId}, 0))`;

        if (
          await tx.device.findUnique({ where: { id: deviceId }, select: { id: true } })
        ) {
          throw new ConflictError("Device already exists");
        }

        // Read after the lock, and only what has not expired by now
        await tx.$executeRaw`
          DELETE FROM "DeviceEnrollment"
          WHERE "deviceId" = ${deviceId} AND "expiresAt" <= ${DB_NOW}`;
        const existing = await tx.$queryRaw<Enrollment[]>`
          SELECT * FROM "DeviceEnrollment"
          WHERE "deviceId" = ${deviceId} AND "expiresAt" > ${DB_NOW}`;
        const same = existing.find(e => e.secretHash === secretHash);
        if (same) {
          if (same.status !== "pending")
            throw new ConflictError("Enrollment already decided");
          return same;
        }
        // Decided enrollments wait for the device to collect them: they do not count
        if (existing.filter(e => e.status === "pending").length >= MAX_ENROLLMENTS_PER_DEVICE) {
          throw new TooManyRequestsError("Too many pending enrollments for this device");
        }

        const [{ live }] = await tx.$queryRaw<{ live: bigint }[]>`
          SELECT count(*) AS live FROM "DeviceEnrollment" WHERE "expiresAt" > ${DB_NOW}`;
        if (live >= MAX_LIVE_ENROLLMENTS) {
          throw new TooManyRequestsError("Too many enrollments");
        }

        const [created] = await tx.$queryRaw<Enrollment[]>`
          INSERT INTO "DeviceEnrollment" ("deviceId", "secretHash", "userCode", "expiresAt")
          VALUES (${deviceId}, ${secretHash}, ${userCode}, ${DB_EXPIRY})
          RETURNING *`;
        return created;
      });

      return res.status(201).json({
        userCode: formatUserCode(enrollment.userCode),
        expiresAt: enrollment.expiresAt.toISOString(),
        interval: POLL_INTERVAL_SECONDS,
      });
    } catch (e) {
      // Another enrollment holds this code: draw a new one
      if (isUniqueViolation(e) && attempt < USER_CODE_ATTEMPTS - 1) continue;
      throw e;
    }
  }
};

export const Poll = async (req: express.Request, res: express.Response) => {
  const { deviceId, secret } = (req.body ?? {}) as Record<string, unknown>;
  if (
    typeof deviceId !== "string" ||
    !deviceId ||
    deviceId.length > MAX_DEVICE_ID_LENGTH
  ) {
    throw new UnprocessableEntityError("Invalid deviceId in body");
  }
  if (typeof secret !== "string" || !secret || secret.length > MAX_SECRET_LENGTH) {
    throw new UnprocessableEntityError("Invalid secret in body");
  }

  // Unknown device, wrong secret and expired enrollment all answer the same
  const notFound = () => new NotFoundError("Enrollment not found");

  const secretHash = hashSecret(secret);
  const candidates = await prisma.deviceEnrollment.findMany({ where: { deviceId } });
  const match = candidates.reduce<(typeof candidates)[number] | undefined>(
    (found, c) => (hashMatches(c.secretHash, secretHash) ? c : found),
    undefined,
  );
  if (!match) throw notFound();

  // Discover the provider first, so that a failure does not create the token.
  const { issuer, clientId } = await oidcProvider();

  // The answer is decided on the locked row, so a claim, a poll or the
  // expiry that runs at the same time cannot change it half way
  const answer = await prisma.$transaction(async tx => {
    const enrollment = await lockLive(tx, Prisma.sql`"id" = ${match.id}`);
    if (!enrollment) {
      await tx.$executeRaw`
        DELETE FROM "DeviceEnrollment" WHERE "id" = ${match.id} AND "expiresAt" <= ${DB_NOW}`;
      return null;
    }

    if (enrollment.status === "pending") return { status: "pending" };
    if (enrollment.status === "rejected") return { status: "rejected" };

    // Only the Device row this enrollment's claim created may get its token
    const device = await tx.device.findFirst({
      where: { id: deviceId, enrollmentId: enrollment.id },
      include: { user: { select: { googleId: true } } },
    });
    if (!device) {
      await tx.deviceEnrollment.deleteMany({ where: { id: enrollment.id } });
      return null;
    }

    // Created on the first poll, and the same on every later one
    const secretToken = device.secretToken ?? crypto.randomBytes(20).toString("hex");
    if (!device.secretToken) {
      await tx.device.update({
        where: { id: device.id },
        data: { secretToken, tempToken: null, tempTokenExpiresAt: null },
      });
    }

    return {
      status: "approved",
      secretToken,
      // The firmware checks the session tokens against this issuer and client
      // ID, as it does for the answer of POST /devices/token.
      googleClientId: clientId,
      oidcIssuer: issuer,
      googleIdentity: `${clientId}:${device.user.googleId}`,
    };
  });
  if (!answer) throw notFound();

  return res.json(answer);
};

export const Claim = async (req: express.Request, res: express.Response) => {
  const { sub } = jose.decodeJwt(req.session?.id_token);
  if (!sub) throw new UnauthorizedError("Missing sub in token");

  const { userCode, name } = (req.body ?? {}) as Record<string, unknown>;
  const code = normalizeUserCode(userCode);
  if (name !== undefined && (typeof name !== "string" || name.length > MAX_NAME_LENGTH)) {
    throw new UnprocessableEntityError("Invalid name in body");
  }

  const user = await prisma.user.findUnique({ where: { googleId: sub } });
  if (!user) throw new UnauthorizedError("Unknown user");

  await deleteExpired();
  if (!code) throw new NotFoundError("Enrollment not found");

  let claimed: { deviceId: string; name: string | null } | "adopted" | null;
  try {
    claimed = await prisma.$transaction(async tx => {
      // Of two claims of one code, the second waits on the row here and then
      // finds what the first did. A code that expires meanwhile is not found.
      const enrollment = await lockLive(tx, Prisma.sql`"userCode" = ${code}`);
      if (!enrollment) return null;

      if (enrollment.status === "approved") {
        // A repeat by the user who claimed it gets the same answer. Anyone
        // else finds nothing, and the approval stays for the device.
        const device = await tx.device.findFirst({
          where: { id: enrollment.deviceId, enrollmentId: enrollment.id, userId: user.id },
        });
        return device ? { deviceId: device.id, name: device.name } : null;
      }
      if (enrollment.status !== "pending") return null;

      const adopted = await tx.device.findUnique({
        where: { id: enrollment.deviceId },
        select: { id: true },
      });
      if (adopted) {
        // The enrollment is moot
        await tx.deviceEnrollment.deleteMany({ where: { id: enrollment.id } });
        return "adopted" as const;
      }

      await tx.$executeRaw`
        UPDATE "DeviceEnrollment"
        SET "status" = 'approved',
            "expiresAt" = (clock_timestamp() AT TIME ZONE 'UTC' + ${APPROVED_TTL_MS / 1000} * interval '1 second')
        WHERE "id" = ${enrollment.id}`;

      await tx.device.create({
        data: {
          id: enrollment.deviceId,
          userId: user.id,
          name: name || null,
          enrollmentId: enrollment.id,
        },
      });
      console.log("Adopted device", enrollment.deviceId, "for user", sub, "by enrollment");
      return { deviceId: enrollment.deviceId, name: name || null };
    });
  } catch (e) {
    // The device was adopted after the check above; the claim rolled back
    if (!isUniqueViolation(e)) throw e;
    await prisma.deviceEnrollment.deleteMany({
      where: { userCode: code, status: "pending" },
    });
    claimed = "adopted";
  }

  if (!claimed) throw new NotFoundError("Enrollment not found");
  if (claimed === "adopted") throw new ConflictError("Device already adopted");

  return res.json(claimed);
};

export const Reject = async (req: express.Request, res: express.Response) => {
  const code = normalizeUserCode((req.body ?? {}).userCode);

  await deleteExpired();
  const rejected = code
    ? await prisma.$transaction(async tx => {
        const enrollment = await lockLive(tx, Prisma.sql`"userCode" = ${code}`);
        if (enrollment?.status !== "pending") return false;
        await tx.$executeRaw`
          UPDATE "DeviceEnrollment" SET "status" = 'rejected' WHERE "id" = ${enrollment.id}`;
        return true;
      })
    : false;
  if (!rejected) throw new NotFoundError("Enrollment not found");

  return res.status(204).send();
};

// Listing every pending enrollment shows its device id and code to any
// signed-in user, so it is for deployments where that is acceptable
const pendingListEnabled = () => process.env.ENROLLMENT_PENDING_LIST === "true";

export const Settings = async (req: express.Request, res: express.Response) => {
  return res.json({ pendingList: pendingListEnabled() });
};

export const List = async (req: express.Request, res: express.Response) => {
  if (!pendingListEnabled()) throw new NotFoundError("Not found");

  // Every pending enrollment: the table is capped, so the list is bounded
  await deleteExpired();
  const enrollments = await prisma.$queryRaw<Enrollment[]>`
    SELECT * FROM "DeviceEnrollment"
    WHERE "status" = 'pending' AND "expiresAt" > ${DB_NOW}
    ORDER BY "createdAt" DESC`;

  return res.json(
    enrollments.map(e => ({
      deviceId: e.deviceId,
      userCode: formatUserCode(e.userCode),
      createdAt: e.createdAt.toISOString(),
      expiresAt: e.expiresAt.toISOString(),
    })),
  );
};
