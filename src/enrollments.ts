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
import { PAIRING } from "./pairing-config";
import { missLimit } from "./miss-limit";
import { clientAddress, rateLimit } from "./rate-limit";

/**
 * A device that has no browser asks to be enrolled and shows a user code. A
 * signed-in user claims the code, which creates the Device for them, and the
 * device collects its secret token by polling with the secret it hashed into
 * the request.
 */

// Long, as the user who claims the code may get to it days later
const DEFAULT_TTL_SECONDS = 48 * 60 * 60;
const MIN_TTL_SECONDS = 60;
const MAX_TTL_SECONDS = 7 * 24 * 60 * 60;

/**
 * How long a pending enrollment lives, and how long an approved or rejected
 * one stays for the device to collect the answer, from ENROLLMENT_TTL_SECONDS.
 * A value that is not a whole number of seconds in the accepted range throws,
 * so the API does not start with a lifetime other than the one that was asked
 * for.
 */
export const enrollmentTtlSeconds = (value = process.env.ENROLLMENT_TTL_SECONDS) => {
  if (value === undefined || value === "") return DEFAULT_TTL_SECONDS;
  const seconds = /^\d+$/.test(value) ? Number(value) : NaN;
  if (!(seconds >= MIN_TTL_SECONDS && seconds <= MAX_TTL_SECONDS)) {
    throw new Error(
      `ENROLLMENT_TTL_SECONDS must be a whole number of seconds from ${MIN_TTL_SECONDS} to ${MAX_TTL_SECONDS}, got "${value}"`,
    );
  }
  return seconds;
};

// Read once, when the module loads, so a bad value stops the API at startup
const ENROLLMENT_TTL_SECONDS = enrollmentTtlSeconds();
// An enrollment that a pairing call led to is claimed by that call or by nobody,
// so one that is left over must not hold up the device for days
const PAIRING_TTL_SECONDS = Math.min(ENROLLMENT_TTL_SECONDS, 15 * 60);
const POLL_INTERVAL_SECONDS = 5;
const MAX_ENROLLMENTS_PER_DEVICE = 3;

// No vowels and no look-alikes (0/O, 1/I/L), so a code is easy to read aloud
const USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LENGTH = 8;
const USER_CODE_ATTEMPTS = 5;

const MAX_DEVICE_ID_LENGTH = 128;
const MAX_SECRET_LENGTH = 256;
const MAX_NAME_LENGTH = 100;
// The image as it is stored. Base64 in the request makes it a third longer,
// which still fits the 100 kB that express.json() takes by default.
const MAX_SCREEN_BYTES = 64 * 1024;
const MAX_SCREEN_BASE64_LENGTH = Math.ceil(MAX_SCREEN_BYTES / 3) * 4;
const JPEG_MAGIC = Buffer.from([0xff, 0xd8, 0xff]);
// All rows, pending or decided, that have not expired
const MAX_LIVE_ENROLLMENTS = 10_000;
// Of these, those that one client address asked for: room for a site with 500
// devices behind one address, and a tenth of all
const MAX_LIVE_PER_ADDRESS = 1000;
const MAX_PAIRING_CREATES_PER_LIFETIME = 100;
// 500 devices behind one address that poll every POLL_INTERVAL_SECONDS make
// 6000 requests a minute. The rest is for polls that bunch up.
const MAX_POLLS_PER_MINUTE = 7500;

export const createLimit = rateLimit({
  windowMs: 60_000,
  max: 10,
  key: req => clientAddress(req),
});
// Next to MAX_LIVE_PER_ADDRESS, for enrollments that live only this long
const createPerPairingLifetime = rateLimit({
  windowMs: PAIRING_TTL_SECONDS * 1000,
  max: MAX_PAIRING_CREATES_PER_LIFETIME,
  key: req => clientAddress(req),
});
export const pollLimit = rateLimit({
  windowMs: 60_000,
  max: MAX_POLLS_PER_MINUTE,
  key: req => clientAddress(req),
});
// A budget of its own, so that the polls of the devices behind an address
// cannot keep one of them from withdrawing
export const cancelLimit = rateLimit({
  windowMs: 60_000,
  max: 60,
  key: req => clientAddress(req),
});
// Guessing a code means calling claim, reject, lookup or screen, so they share
// one budget
const accountOf = (req: express.Request) =>
  jose.decodeJwt(req.session?.id_token).sub ?? "unknown";
export const userLimit = rateLimit({
  windowMs: 60_000,
  max: 10,
  key: accountOf,
});
// Codes live for days, so guesses at 10 a minute would add up. An account is
// only in the table while it has a wrong code of the last day.
const takeMiss = missLimit({
  windowMs: 24 * 60 * 60 * 1000,
  max: 100,
  maxKeys: 100_000,
});

/**
 * A route that takes a user code. A code it does not find counts against the
 * account, and past the limit every code is refused, right or wrong, before it
 * is looked at. `found` is for a route that answers 404 for a code that exists.
 */
const codeRoute =
  (
    handler: (
      req: express.Request,
      res: express.Response,
      found: () => void,
    ) => Promise<unknown>,
  ) =>
  async (req: express.Request, res: express.Response) => {
    const giveBack = takeMiss(accountOf(req), res);
    let missed = false;
    let exists = false;
    try {
      return await handler(req, res, () => (exists = true));
    } catch (e) {
      missed = e instanceof NotFoundError && !exists;
      throw e;
    } finally {
      if (!missed) giveBack();
    }
  };

// One line in the log for a device and hour, however often it asks
const PENDING_CAP_LOG_MS = 60 * 60 * 1000;
const MAX_PENDING_CAP_LOGS = 10_000;
const pendingCapLogs = new Map<string, number>();
const logPendingCap = (deviceId: string) => {
  const now = Date.now();
  // In the order they were logged
  for (const [id, at] of pendingCapLogs) {
    if (at > now - PENDING_CAP_LOG_MS) break;
    pendingCapLogs.delete(id);
  }
  if (pendingCapLogs.has(deviceId) || pendingCapLogs.size >= MAX_PENDING_CAP_LOGS) return;
  pendingCapLogs.set(deviceId, now);
  // Quoted, as anyone can send any text for a device id
  console.warn(
    `Refused an enrollment: device ${JSON.stringify(deviceId)} already has ${MAX_ENROLLMENTS_PER_DEVICE} pending`,
  );
};

const hashSecret = (secret: string) =>
  crypto.createHash("sha256").update(secret).digest("hex");

/**
 * What is stored of the address that asked. Keyed, as all IPv4 addresses could
 * be hashed to find the one behind a plain hash.
 */
const clientHashOf = (req: express.Request) =>
  crypto
    .createHmac("sha256", process.env.COOKIE_SECRET ?? "")
    .update(`enrollment client ${clientAddress(req)}`)
    .digest("hex");

const hashMatches = (storedHash: string, secretHash: string) =>
  crypto.timingSafeEqual(Buffer.from(storedHash, "hex"), Buffer.from(secretHash, "hex"));

/** What is stored of a pairing nonce. Null when the device sent none. */
const pairingNonceHash = (nonce: unknown) => {
  if (nonce === undefined) return null;
  if (typeof nonce !== "string" || !/^[0-9a-f]{64}$/.test(nonce)) {
    throw new UnprocessableEntityError("Invalid pairingNonce in body");
  }
  return hashSecret(nonce);
};

const generateUserCode = () => {
  let code = "";
  for (let i = 0; i < USER_CODE_LENGTH; i++) {
    code += USER_CODE_ALPHABET[crypto.randomInt(USER_CODE_ALPHABET.length)];
  }
  return code;
};

const formatUserCode = (code: string) => `${code.slice(0, 4)}-${code.slice(4)}`;

/** Case and dashes do not matter. Null when the input cannot be a user code. */
const normalizeUserCode = (input: unknown, where: "body" | "query" = "body") => {
  if (typeof input !== "string")
    throw new UnprocessableEntityError(`Missing userCode in ${where}`);
  const code = input.replace(/-/g, "").toUpperCase();
  return new RegExp(`^[${USER_CODE_ALPHABET}]{${USER_CODE_LENGTH}}$`).test(code)
    ? code
    : null;
};

/**
 * The image a device sent with its request: standard base64 of a JPEG of at
 * most 64 KiB. Null when it sent none.
 */
const decodeScreen = (input: unknown) => {
  if (input === undefined) return null;
  if (
    typeof input !== "string" ||
    input.length > MAX_SCREEN_BASE64_LENGTH ||
    input.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]*={0,2}$/.test(input)
  ) {
    throw new UnprocessableEntityError("Invalid screen in body");
  }
  const screen = Buffer.from(input, "base64");
  if (
    screen.length > MAX_SCREEN_BYTES ||
    !screen.subarray(0, JPEG_MAGIC.length).equals(JPEG_MAGIC)
  ) {
    throw new UnprocessableEntityError("Invalid screen in body");
  }
  return screen;
};

// Raw queries report a unique violation as P2010 with the Postgres code inside
const isUniqueViolation = (e: unknown) =>
  e instanceof Prisma.PrismaClientKnownRequestError &&
  (e.code === "P2002" || (e.code === "P2010" && e.meta?.code === "23505"));

// Expiry is decided by the database, at the statement that reads or changes a
// row: columns are UTC timestamps, and clock_timestamp() moves while a
// statement waits on a lock, unlike now(), which is fixed at transaction start
const DB_NOW = Prisma.sql`(clock_timestamp() AT TIME ZONE 'UTC')`;
// The same for a statement that waits for no lock. An index on expiresAt can be
// used with it, and not with clock_timestamp(), which differs for each row.
const DB_STATEMENT_NOW = Prisma.sql`(statement_timestamp() AT TIME ZONE 'UTC')`;
/** A lifetime from now, for an enrollment with this nonce hash or with none. */
const dbExpiry = (nonceHash: string | null) =>
  Prisma.sql`(clock_timestamp() AT TIME ZONE 'UTC' + ${
    nonceHash ? PAIRING_TTL_SECONDS : ENROLLMENT_TTL_SECONDS
  } * interval '1 second')`;

type Enrollment = {
  id: bigint;
  deviceId: string;
  userCode: string;
  secretHash: string;
  status: string;
  createdAt: Date;
  expiresAt: Date;
  hasScreen: boolean;
  pairingNonceHash: string | null;
};

// Everything but the image, which is read only where it is served
const COLUMNS = Prisma.sql`
  "id", "deviceId", "userCode", "secretHash", "status", "createdAt", "expiresAt",
  "screen" IS NOT NULL AS "hasScreen", "pairingNonceHash"`;

// What the routes that take a user code see. An enrollment that a pairing call
// led to belongs to that call, and no code finds it (see claimEnrollment).
const NOT_PAIRING = Prisma.sql`"pairingNonceHash" IS NULL`;

const deleteExpired = (db: Prisma.TransactionClient | typeof prisma = prisma) =>
  db.$executeRaw`DELETE FROM "DeviceEnrollment" WHERE "expiresAt" <= ${DB_STATEMENT_NOW}`;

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
    SELECT ${COLUMNS} FROM "DeviceEnrollment"
    WHERE "id" = ${locked.id} AND "expiresAt" > ${DB_NOW}`;
  return row;
};

export const Create = async (req: express.Request, res: express.Response) => {
  const { deviceId, secretHash, screen, pairingNonce } = (req.body ?? {}) as Record<
    string,
    unknown
  >;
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
  const image = decodeScreen(screen);
  // Without enrollment by address no call has a nonce, and the field is unknown
  const nonceHash = PAIRING ? pairingNonceHash(pairingNonce) : null;
  // Only now, so that a malformed request does not count
  if (nonceHash) createPerPairingLifetime(req, res, () => {});
  const clientHash = clientHashOf(req);

  await deleteExpired();

  for (let attempt = 0; attempt < USER_CODE_ATTEMPTS; attempt++) {
    const userCode = generateUserCode();
    try {
      const enrollment = await prisma.$transaction(async tx => {
        // One request at a time per client address, so its cap cannot be raced
        // past. Always before the lock of the device: no two requests can wait
        // for each other.
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${clientHash}, 1))`;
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
          SELECT ${COLUMNS} FROM "DeviceEnrollment"
          WHERE "deviceId" = ${deviceId} AND "expiresAt" > ${DB_NOW}`;
        const same = existing.find(e => e.secretHash === secretHash);
        if (same) {
          if (same.pairingNonceHash !== nonceHash)
            throw new ConflictError("Enrollment already requested in another way");
          if (same.status !== "pending")
            throw new ConflictError("Enrollment already decided");
          return same;
        }
        // One enrollment for each pairing call
        if (
          nonceHash &&
          (await tx.deviceEnrollment.count({ where: { pairingNonceHash: nonceHash } })) > 0
        ) {
          throw new ConflictError("pairingNonce already used");
        }
        // Decided enrollments wait for the device to collect them: they do not count
        if (existing.filter(e => e.status === "pending").length >= MAX_ENROLLMENTS_PER_DEVICE) {
          logPendingCap(deviceId);
          throw Object.assign(
            new TooManyRequestsError("Too many pending enrollments for this device"),
            { error: "too_many_pending" },
          );
        }

        // The rows themselves are counted, so neither the end of a window, nor a
        // claim that extends one, nor a restart lets an address have more
        const [address] = await tx.$queryRaw<{ live: bigint; seconds: number }[]>`
          SELECT count(*) AS live,
            extract(epoch FROM min("expiresAt") - ${DB_STATEMENT_NOW})::float8 AS seconds
          FROM "DeviceEnrollment"
          WHERE "clientHash" = ${clientHash} AND "expiresAt" > ${DB_STATEMENT_NOW}`;
        if (address.live >= MAX_LIVE_PER_ADDRESS) {
          res.set?.("Retry-After", String(Math.ceil(address.seconds)));
          throw new TooManyRequestsError("Too many enrollments from this address");
        }

        const [{ live }] = await tx.$queryRaw<{ live: bigint }[]>`
          SELECT count(*) AS live FROM "DeviceEnrollment" WHERE "expiresAt" > ${DB_STATEMENT_NOW}`;
        if (live >= MAX_LIVE_ENROLLMENTS) {
          throw new TooManyRequestsError("Too many enrollments");
        }

        const [created] = await tx.$queryRaw<Enrollment[]>`
          INSERT INTO "DeviceEnrollment"
            ("deviceId", "secretHash", "userCode", "expiresAt", "screen", "pairingNonceHash",
              "clientHash")
          VALUES (${deviceId}, ${secretHash}, ${userCode}, ${dbExpiry(nonceHash)}, ${image}, ${nonceHash},
            ${clientHash})
          RETURNING ${COLUMNS}`;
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

// Unknown device, wrong secret and expired enrollment all answer the same
const notFound = () => new NotFoundError("Enrollment not found");

/**
 * The enrollment of the device in the body that was made with the secret in
 * the body, whatever its status and expired or not. The secret is hashed and
 * compared with every stored hash of the device in constant time. This one
 * lookup by an index is all the work that a wrong device or secret causes.
 */
const findBySecret = async (body: unknown) => {
  const { deviceId, secret } = (body ?? {}) as Record<string, unknown>;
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

  const secretHash = hashSecret(secret);
  const candidates = await prisma.$queryRaw<
    { id: bigint; secretHash: string; expired: boolean }[]
  >`
    SELECT "id", "secretHash", "expiresAt" <= ${DB_NOW} AS "expired"
    FROM "DeviceEnrollment" WHERE "deviceId" = ${deviceId}`;
  const match = candidates.reduce<(typeof candidates)[number] | undefined>(
    (found, c) => (hashMatches(c.secretHash, secretHash) ? c : found),
    undefined,
  );
  if (!match) throw notFound();
  return { deviceId, id: match.id, expired: match.expired };
};

const deleteIfExpired = (tx: Prisma.TransactionClient | typeof prisma, id: bigint) =>
  tx.$executeRaw`
    DELETE FROM "DeviceEnrollment" WHERE "id" = ${id} AND "expiresAt" <= ${DB_NOW}`;

export const Poll = async (req: express.Request, res: express.Response) => {
  const { deviceId, id, expired } = await findBySecret(req.body);
  // Before the provider is needed, so that it cannot turn this into an error
  if (expired) {
    await deleteIfExpired(prisma, id);
    throw notFound();
  }

  // Discover the provider first, so that a failure does not create the token.
  const { issuer, clientId } = await oidcProvider();

  // The answer is decided on the locked row, so a claim, a poll or the
  // expiry that runs at the same time cannot change it half way
  const answer = await prisma.$transaction(async tx => {
    const enrollment = await lockLive(tx, Prisma.sql`"id" = ${id}`);
    if (!enrollment) {
      await deleteIfExpired(tx, id);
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

/**
 * The device gave up: its enrollment is removed, image and all, so nobody can
 * look it up or approve it any more. An approved one stays, because its Device
 * row exists and the token is the device's to collect.
 */
export const Cancel = async (req: express.Request, res: express.Response) => {
  const { id } = await findBySecret(req.body);

  // Decided on the locked row, as a poll is: a claim that runs at the same
  // time either finds the row gone or has approved it before this reads it
  const cancelled = await prisma.$transaction(async tx => {
    const enrollment = await lockLive(tx, Prisma.sql`"id" = ${id}`);
    if (!enrollment) {
      await deleteIfExpired(tx, id);
      return null;
    }
    if (enrollment.status === "approved") return false;

    await tx.deviceEnrollment.deleteMany({ where: { id: enrollment.id } });
    return true;
  });
  if (cancelled === null) throw notFound();
  if (!cancelled) throw new ConflictError("Enrollment already approved");

  return res.status(204).send();
};

/** The name in a body for a claimed device, or undefined. */
export const deviceName = (name: unknown) => {
  if (name !== undefined && (typeof name !== "string" || name.length > MAX_NAME_LENGTH)) {
    throw new UnprocessableEntityError("Invalid name in body");
  }
  return name;
};

export const claimingUser = async (sub: string | undefined) => {
  if (!sub) throw new UnauthorizedError("Missing sub in token");
  const user = await prisma.user.findUnique({ where: { googleId: sub } });
  if (!user) throw new UnauthorizedError("Unknown user");
  return user;
};

/**
 * Claims the enrollment a code stands for, if the device asked for it on its
 * own. With `pairing`, claims the one enrollment that carries the nonce of
 * that call instead: what the KVM answered does not select it, but has to
 * match it. Neither can claim the other's. A call whose signal has aborted
 * claims nothing.
 */
export const claimEnrollment = async (
  sub: string | undefined,
  userCode: unknown,
  nameInput: unknown,
  pairing?: { nonce: string; deviceId: string; signal: AbortSignal },
) => {
  if (!sub) throw new UnauthorizedError("Missing sub in token");

  const code = normalizeUserCode(userCode);
  const name = deviceName(nameInput);
  const user = await claimingUser(sub);
  const nonceHash = pairing ? pairingNonceHash(pairing.nonce) : null;
  const claimable = nonceHash
    ? Prisma.sql`"pairingNonceHash" = ${nonceHash}`
    : Prisma.sql`"userCode" = ${code} AND ${NOT_PAIRING}`;

  await deleteExpired();
  if (!code) throw new NotFoundError("Enrollment not found");

  let claimed: { deviceId: string; name: string | null } | "adopted" | null;
  try {
    claimed = await prisma.$transaction(async tx => {
      // One claim at a time per device, under the lock its requests take: the
      // claim that wins removes the device's other enrollments, and two claims
      // of two of its codes would otherwise wait for each other's row
      const [found] = await tx.$queryRaw<{ deviceId: string }[]>`
        SELECT "deviceId" FROM "DeviceEnrollment" WHERE ${claimable}`;
      if (!found) return null;
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${found.deviceId}, 0))`;

      // Of two claims of one code, the second waits on the row here and then
      // finds what the first did. A code that expires meanwhile is not found.
      const enrollment = await lockLive(tx, claimable);
      if (!enrollment) return null;
      if (
        pairing &&
        (pairing.signal.aborted ||
          !enrollment.pairingNonceHash ||
          !hashMatches(enrollment.pairingNonceHash, hashSecret(pairing.nonce)) ||
          enrollment.deviceId !== pairing.deviceId ||
          enrollment.userCode !== code)
      ) {
        return null;
      }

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
        SET "status" = 'approved', "expiresAt" = ${dbExpiry(enrollment.pairingNonceHash)}, "screen" = NULL
        WHERE "id" = ${enrollment.id}`;
      // The device's other codes are moot now, and what they show is not for
      // anyone but its owner
      await tx.$executeRaw`
        DELETE FROM "DeviceEnrollment"
        WHERE "deviceId" = ${enrollment.deviceId} AND "id" <> ${enrollment.id}`;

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
      where: { userCode: code, status: "pending", pairingNonceHash: nonceHash },
    });
    claimed = "adopted";
  }

  if (!claimed) throw new NotFoundError("Enrollment not found");
  if (claimed === "adopted") throw new ConflictError("Device already adopted");

  return claimed;
};

/**
 * Removes the enrollment a pairing call led to and did not claim. Nothing else
 * can claim it, so it would only keep the device waiting until it expires.
 */
export const withdrawPairing = (nonce: string) =>
  prisma.deviceEnrollment.deleteMany({
    where: { pairingNonceHash: hashSecret(nonce), status: "pending" },
  });

export const Claim = codeRoute(async (req, res) => {
  const { sub } = jose.decodeJwt(req.session?.id_token);
  const { userCode, name } = (req.body ?? {}) as Record<string, unknown>;
  return res.json(await claimEnrollment(sub, userCode, name));
});

export const Reject = codeRoute(async (req, res) => {
  const code = normalizeUserCode((req.body ?? {}).userCode);

  await deleteExpired();
  const rejected = code
    ? await prisma.$transaction(async tx => {
        const enrollment = await lockLive(
          tx,
          Prisma.sql`"userCode" = ${code} AND ${NOT_PAIRING}`,
        );
        if (enrollment?.status !== "pending") return false;
        // As for a claim: the device has a lifetime from now to collect the answer
        await tx.$executeRaw`
          UPDATE "DeviceEnrollment"
          SET "status" = 'rejected', "screen" = NULL, "expiresAt" = ${dbExpiry(null)}
          WHERE "id" = ${enrollment.id}`;
        return true;
      })
    : false;
  if (!rejected) throw new NotFoundError("Enrollment not found");

  return res.status(204).send();
});

// A device adopted the other way keeps its pending codes until they expire or
// are claimed. They can no longer be claimed, so they show nothing either.
const NOT_ADOPTED = Prisma.sql`NOT EXISTS (
  SELECT 1 FROM "Device" WHERE "Device"."id" = "DeviceEnrollment"."deviceId")`;

/**
 * The pending, unexpired enrollment a user code stands for, if there is one
 * and its device has not been adopted.
 */
const findPending = async (code: string | null) => {
  await deleteExpired();
  if (!code) return undefined;
  const [enrollment] = await prisma.$queryRaw<Enrollment[]>`
    SELECT ${COLUMNS} FROM "DeviceEnrollment"
    WHERE "userCode" = ${code} AND "status" = 'pending' AND "expiresAt" > ${DB_NOW}
      AND ${NOT_ADOPTED} AND ${NOT_PAIRING}`;
  return enrollment;
};

/** What a code stands for, so a user can look before claiming it. Claims nothing. */
export const Lookup = codeRoute(async (req, res) => {
  const enrollment = await findPending(normalizeUserCode(req.query?.userCode, "query"));
  if (!enrollment) throw new NotFoundError("Enrollment not found");

  return res.json({
    deviceId: enrollment.deviceId,
    createdAt: enrollment.createdAt.toISOString(),
    expiresAt: enrollment.expiresAt.toISOString(),
    hasScreen: enrollment.hasScreen,
  });
});

export const Screen = codeRoute(async (req, res, found) => {
  const code = normalizeUserCode(req.query?.userCode, "query");

  await deleteExpired();
  const [enrollment] = code
    ? await prisma.$queryRaw<{ screen: Uint8Array | null }[]>`
        SELECT "screen" FROM "DeviceEnrollment"
        WHERE "userCode" = ${code} AND "status" = 'pending' AND "expiresAt" > ${DB_NOW}
          AND ${NOT_ADOPTED} AND ${NOT_PAIRING}`
    : [];
  // No such code and a code without an image answer the same
  if (enrollment) found();
  if (!enrollment?.screen) throw new NotFoundError("Enrollment not found");

  // The bytes came from a device nobody has vouched for yet: they are only
  // ever an image, shown in place and never kept by a cache
  res.set({
    "Content-Type": "image/jpeg",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Disposition": "inline",
  });
  return res.send(Buffer.from(enrollment.screen));
});

// Listing every pending enrollment shows its device id and code to any
// signed-in user, so it is for deployments where that is acceptable
const pendingListEnabled = () => process.env.ENROLLMENT_PENDING_LIST === "true";

export const Settings = async (req: express.Request, res: express.Response) => {
  return res.json({
    pendingList: pendingListEnabled(),
    // Absent when off, so the answer is then what it was without the feature
    ...(PAIRING && { byAddress: true }),
  });
};

export const List = async (req: express.Request, res: express.Response) => {
  if (!pendingListEnabled()) throw new NotFoundError("Not found");

  // Every pending enrollment: the table is capped, so the list is bounded
  await deleteExpired();
  const enrollments = await prisma.$queryRaw<Enrollment[]>`
    SELECT ${COLUMNS} FROM "DeviceEnrollment"
    WHERE "status" = 'pending' AND "expiresAt" > ${DB_NOW} AND ${NOT_PAIRING}
    ORDER BY "createdAt" DESC`;

  return res.json(
    enrollments.map(e => ({
      deviceId: e.deviceId,
      userCode: formatUserCode(e.userCode),
      createdAt: e.createdAt.toISOString(),
      expiresAt: e.expiresAt.toISOString(),
      hasScreen: e.hasScreen,
    })),
  );
};
