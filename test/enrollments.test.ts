import { createHash } from "crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Request, Response } from "express";
import { Issuer } from "openid-client";

import { testPrisma, unsignedJwt } from "./setup";

// devices.ts reaches the connection map; the signaling module would start the server
vi.mock("../src/webrtc-signaling", () => ({ activeConnections: new Map() }));

// The session check is not under test: the caller is always the first user
vi.mock("../src/auth", () => ({
  verifySession: async () => ({ sub: "enrollments-test-google-id" }),
}));

const {
  Cancel,
  Claim,
  Create,
  List,
  Lookup,
  Poll,
  Reject,
  Screen,
  Settings,
  createLimit,
  enrollmentTtlSeconds,
  pollLimit,
} = await import("../src/enrollments");
const { Delete } = await import("../src/devices");

const GOOGLE_ID = "enrollments-test-google-id";
const OTHER_GOOGLE_ID = "enrollments-test-other-google-id";
const DEVICE_ID = "enrollments-test-device";
const SECRET = "enrollments-test-secret";
const SECRET_HASH = createHash("sha256").update(SECRET).digest("hex");
const CLIENT_ID = "enrollments-test-client-id";
// Not Google: the answer must carry the issuer as discovered
const ISSUER = "https://login.example.test/realm/";
const CODE_PATTERN = /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/;
const MAX_SCREEN_BYTES = 64 * 1024;

/** Bytes that begin like a JPEG, which is all the cloud looks at. */
function jpeg(size = 2048): Buffer {
  return Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(size - 4, 7)]);
}

function bodyRequest(body: unknown): Request {
  return { body } as unknown as Request;
}

function sessionRequest(body: unknown, sub = GOOGLE_ID): Request {
  return {
    body,
    session: { id_token: unsignedJwt({ iss: ISSUER, sub }) },
  } as unknown as Request;
}

function queryRequest(query: Record<string, unknown>, sub = GOOGLE_ID): Request {
  return { ...sessionRequest(undefined, sub), query } as unknown as Request;
}

type MockResponse = Response & {
  _json: any;
  _status: number;
  _headers: Record<string, string>;
  _body: any;
};

function mockResponse(): MockResponse {
  const res = {
    _json: null,
    _status: 200,
    _headers: {} as Record<string, string>,
    _body: undefined,
    set: vi.fn(function (this: any, headers: Record<string, string>) {
      Object.assign(this._headers, headers);
      return this;
    }),
    status: vi.fn(function (this: any, code: number) {
      this._status = code;
      return this;
    }),
    json: vi.fn(function (this: any, data: any) {
      this._json = data;
      return this;
    }),
    send: vi.fn(function (this: any, body?: unknown) {
      this._body = body;
      return this;
    }),
  };
  return res as unknown as MockResponse;
}

async function call(
  handler: (req: Request, res: Response) => Promise<unknown>,
  req: Request,
) {
  const res = mockResponse();
  await handler(req, res);
  return res;
}

const create = (body: Record<string, unknown> = {}) =>
  call(Create, bodyRequest({ deviceId: DEVICE_ID, secretHash: SECRET_HASH, ...body }));
const poll = (body: Record<string, unknown> = {}) =>
  call(Poll, bodyRequest({ deviceId: DEVICE_ID, secret: SECRET, ...body }));
const cancel = (body: Record<string, unknown> = {}) =>
  call(Cancel, bodyRequest({ deviceId: DEVICE_ID, secret: SECRET, ...body }));
const claim = (body: unknown, sub?: string) => call(Claim, sessionRequest(body, sub));
const lookup = (userCode: unknown) => call(Lookup, queryRequest({ userCode }));
const screen = (userCode: unknown) => call(Screen, queryRequest({ userCode }));
const storedScreen = async (deviceId = DEVICE_ID) =>
  (await testPrisma.deviceEnrollment.findFirstOrThrow({ where: { deviceId } })).screen;

async function enrol(): Promise<string> {
  return (await create())._json.userCode;
}

/**
 * Holds the row lock of a device's enrollments for `ms` while `action` runs, so
 * what it does has to wait for the lock, as when the database is busy.
 */
async function whileRowIsLocked<T>(deviceId: string, ms: number, action: () => Promise<T>) {
  let locked!: () => void;
  const ready = new Promise<void>(resolve => (locked = resolve));
  const holder = testPrisma.$transaction(
    async tx => {
      await tx.$queryRaw`SELECT 1 FROM "DeviceEnrollment" WHERE "deviceId" = ${deviceId} FOR UPDATE`;
      locked();
      await new Promise(resolve => setTimeout(resolve, ms));
    },
    { timeout: ms + 5000 },
  );
  await ready;
  const result = action();
  await holder;
  return result;
}

/** Holds the advisory lock that serializes requests for one device. */
async function holdingDeviceLock<T>(deviceId: string, ms: number, action: () => Promise<T>) {
  let locked!: () => void;
  const ready = new Promise<void>(resolve => (locked = resolve));
  const holder = testPrisma.$transaction(
    async tx => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${deviceId}, 0))`;
      locked();
      await new Promise(resolve => setTimeout(resolve, ms));
    },
    { timeout: ms + 5000 },
  );
  await ready;
  const result = action();
  await holder;
  return result;
}

const rejection = (promise: Promise<unknown>, status: number) =>
  expect(promise).rejects.toMatchObject({ status });

describe("device enrollment", () => {
  beforeEach(async () => {
    vi.stubEnv("OIDC_ISSUER", "https://login.example.test/realm");
    vi.stubEnv("OIDC_CLIENT_ID", CLIENT_ID);
    vi.stubEnv("OIDC_CLIENT_SECRET", "enrollments-test-client-secret");
    vi.spyOn(Issuer, "discover").mockResolvedValue(
      new Issuer({ issuer: ISSUER, jwks_uri: "https://login.example.test/jwks" }),
    );
    await testPrisma.user.create({ data: { googleId: GOOGLE_ID } });
    await testPrisma.user.create({ data: { googleId: OTHER_GOOGLE_ID } });
  });

  afterEach(async () => {
    await testPrisma.deviceEnrollment.deleteMany({
      where: { deviceId: { startsWith: "enrollments-test-" } },
    });
    await testPrisma.device.deleteMany({
      where: { id: { startsWith: "enrollments-test-" } },
    });
    await testPrisma.user.deleteMany({
      where: { googleId: { startsWith: "enrollments-test-" } },
    });
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  describe("POST /devices/enrollments", () => {
    it("answers 201 with a user code, an expiry in 48 hours by default and the poll interval", async () => {
      const res = await create();

      expect(res._status).toBe(201);
      expect(res._json.userCode).toMatch(CODE_PATTERN);
      expect(res._json.interval).toBe(5);
      const expiresIn = new Date(res._json.expiresAt).getTime() - Date.now();
      expect(expiresIn).toBeGreaterThan((48 * 60 - 1) * 60_000);
      expect(expiresIn).toBeLessThanOrEqual(48 * 60 * 60_000);
    });

    it("stores the hash of the secret and never the secret", async () => {
      await create();

      const rows = await testPrisma.deviceEnrollment.findMany({
        where: { deviceId: DEVICE_ID },
      });
      expect(rows).toHaveLength(1);
      expect(rows[0].secretHash).toBe(SECRET_HASH);
      expect(Object.values(rows[0]).map(String)).not.toContain(SECRET);
    });

    it("answers 409 when the device already exists", async () => {
      const user = await testPrisma.user.findUniqueOrThrow({
        where: { googleId: GOOGLE_ID },
      });
      await testPrisma.device.create({ data: { id: DEVICE_ID, userId: user.id } });

      await rejection(create(), 409);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
    });

    it.each([
      ["no body", undefined],
      ["no deviceId", { secretHash: SECRET_HASH }],
      ["an empty deviceId", { deviceId: "", secretHash: SECRET_HASH }],
      ["a deviceId that is not a string", { deviceId: 7, secretHash: SECRET_HASH }],
      ["a very long deviceId", { deviceId: "d".repeat(129), secretHash: SECRET_HASH }],
      ["no secretHash", { deviceId: DEVICE_ID }],
      ["a short secretHash", { deviceId: DEVICE_ID, secretHash: SECRET_HASH.slice(1) }],
      [
        "an uppercase secretHash",
        { deviceId: DEVICE_ID, secretHash: SECRET_HASH.toUpperCase() },
      ],
      [
        "a secretHash that is not hex",
        { deviceId: DEVICE_ID, secretHash: "z".repeat(64) },
      ],
    ])("answers 422 for %s", async (_label, body) => {
      await rejection(call(Create, bodyRequest(body)), 422);
    });

    it("returns the pending enrollment for the same device and secret hash", async () => {
      const first = await enrol();
      const second = await enrol();

      expect(second).toBe(first);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(1);
    });

    it("leaves a pending enrollment made with another secret hash as it was", async () => {
      const code = await enrol();
      const before = await testPrisma.deviceEnrollment.findFirstOrThrow({
        where: { deviceId: DEVICE_ID },
      });

      const other = await create({ secretHash: "a".repeat(64) });

      expect(other._json.userCode).not.toBe(code);
      const after = await testPrisma.deviceEnrollment.findUniqueOrThrow({
        where: { id: before.id },
      });
      expect(after).toEqual(before);
      expect((await poll())._json).toEqual({ status: "pending" });
    });

    it("allows 3 pending enrollments per device and refuses the 4th", async () => {
      for (const hash of ["a", "b", "c"]) await create({ secretHash: hash.repeat(64) });

      await rejection(create({ secretHash: "d".repeat(64) }), 429);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(3);
      // The device may still ask again with a secret hash it already used
      expect((await create({ secretHash: "a".repeat(64) }))._status).toBe(201);
    });

    it("stays within the cap when requests arrive at once", async () => {
      const results = await Promise.allSettled(
        ["a", "b", "c", "d", "e", "f"].map(hash =>
          create({ secretHash: hash.repeat(64) }),
        ),
      );

      expect(results.filter(r => r.status === "fulfilled")).toHaveLength(3);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(3);
    });

    it("counts only pending enrollments toward the cap", async () => {
      const first = await enrol();
      const second = (await create({ secretHash: "a".repeat(64) }))._json.userCode;
      await call(Reject, sessionRequest({ userCode: first }));
      await call(Reject, sessionRequest({ userCode: second }));
      await create({ secretHash: "b".repeat(64) });

      expect((await create({ secretHash: "c".repeat(64) }))._status).toBe(201);
      await create({ secretHash: "d".repeat(64) });
      await rejection(create({ secretHash: "e".repeat(64) }), 429);
    });

    it("does not return an enrollment that expired while the request waited for the device lock", async () => {
      await enrol();
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() + 1000) },
      });

      const res = await holdingDeviceLock(DEVICE_ID, 1500, () => create());

      expect(res._status).toBe(201);
      expect(new Date(res._json.expiresAt).getTime()).toBeGreaterThan(Date.now());
    });

    it("answers 429 when 10000 enrollments are live", async () => {
      const alphabet = "BCDFGHJKLMNPQRSTVWXZ";
      const codeFor = (n: number) =>
        Array.from({ length: 8 }, (_, i) => alphabet[Math.floor(n / 20 ** i) % 20]).join("");
      await testPrisma.deviceEnrollment.createMany({
        data: Array.from({ length: 10_000 }, (_, n) => ({
          deviceId: `enrollments-test-flood-${n}`,
          secretHash: SECRET_HASH,
          userCode: codeFor(n),
          expiresAt: new Date(Date.now() + 60_000),
        })),
      });

      await rejection(create(), 429);
      // What is already pending is still answered
      const live = await testPrisma.deviceEnrollment.findFirstOrThrow({
        where: { deviceId: "enrollments-test-flood-0" },
      });
      expect(
        (await create({ deviceId: live.deviceId }))._json.userCode.replace("-", ""),
      ).toBe(live.userCode);
    });

    it("stores the screen image a device sends, decoded", async () => {
      const image = jpeg();

      expect((await create({ screen: image.toString("base64") }))._status).toBe(201);

      expect(Buffer.from((await storedScreen())!).equals(image)).toBe(true);
    });

    it("stores no image when the device sends none", async () => {
      await create();

      expect(await storedScreen()).toBeNull();
    });

    it("takes an image of exactly 64 KiB and answers 422 for one byte more", async () => {
      const largest = jpeg(MAX_SCREEN_BYTES);
      await rejection(create({ screen: jpeg(MAX_SCREEN_BYTES + 1).toString("base64") }), 422);
      // Two more bytes fill the last base64 group, so the text is no longer
      await rejection(create({ screen: jpeg(MAX_SCREEN_BYTES + 2).toString("base64") }), 422);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);

      expect((await create({ screen: largest.toString("base64") }))._status).toBe(201);
      expect((await storedScreen())!.length).toBe(MAX_SCREEN_BYTES);
    });

    it.each([
      ["a screen that is not a string", 7],
      ["a null screen", null],
      ["an empty screen", ""],
      ["a screen that is not base64", "not base64!"],
      ["a screen in URL-safe base64", Buffer.from([0xff, 0xd8, 0xff, 0xfb, 0xff]).toString("base64url")],
      ["a screen without its base64 padding", jpeg(8).toString("base64").replace(/=+$/, "")],
      ["a screen with a line break in it", `${jpeg(9).toString("base64")}\n`],
      ["a screen that is a PNG", Buffer.from("89504e470d0a1a0a", "hex").toString("base64")],
      ["a screen that is HTML", Buffer.from("<html><script>").toString("base64")],
      ["a screen cut off inside the JPEG marker", Buffer.from([0xff, 0xd8]).toString("base64")],
    ])("answers 422 for %s and stores nothing", async (_label, value) => {
      await rejection(create({ screen: value }), 422);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
    });

    it("keeps the first image when the same request is repeated with another", async () => {
      const first = jpeg(100);
      const code = (await create({ screen: first.toString("base64") }))._json.userCode;

      const again = await create({ screen: jpeg(200).toString("base64") });

      expect(again._json.userCode).toBe(code);
      expect(Buffer.from((await storedScreen())!).equals(first)).toBe(true);
    });

    it("deletes expired enrollments, so they do not count toward the cap", async () => {
      for (const hash of ["a", "b", "c"]) {
        await testPrisma.deviceEnrollment.create({
          data: {
            deviceId: DEVICE_ID,
            secretHash: hash.repeat(64),
            userCode: `BCDFGHJ${hash === "a" ? "K" : hash === "b" ? "L" : "M"}`,
            expiresAt: new Date(Date.now() - 1000),
          },
        });
      }

      expect((await create())._status).toBe(201);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(1);
    });
  });

  describe("POST /devices/enrollments/poll", () => {
    it("answers pending until the code is claimed", async () => {
      await enrol();
      expect((await poll())._json).toEqual({ status: "pending" });
    });

    it("hands over the secret token like POST /devices/token, with the owner's identity", async () => {
      const code = await enrol();
      await claim({ userCode: code }, OTHER_GOOGLE_ID);

      const res = await poll();

      expect(res._status).toBe(200);
      expect(res._json.status).toBe("approved");
      expect(res._json.secretToken).toMatch(/^[0-9a-f]{40}$/);
      expect(res._json.googleClientId).toBe(CLIENT_ID);
      expect(res._json.oidcIssuer).toBe(ISSUER);
      expect(res._json.googleIdentity).toBe(`${CLIENT_ID}:${OTHER_GOOGLE_ID}`);
      const device = await testPrisma.device.findUniqueOrThrow({
        where: { id: DEVICE_ID },
      });
      expect(device.secretToken).toBe(res._json.secretToken);
    });

    it("does not create the token when the provider cannot be discovered", async () => {
      await claim({ userCode: await enrol() });
      // A fresh module, as the one under test has discovered the provider already
      vi.resetModules();
      vi.spyOn(Issuer, "discover").mockRejectedValue(new Error("unreachable"));
      const fresh = await import("../src/enrollments");

      await expect(call(fresh.Poll, bodyRequest({ deviceId: DEVICE_ID, secret: SECRET }))).rejects.toThrow(
        "unreachable",
      );
      const device = await testPrisma.device.findUniqueOrThrow({ where: { id: DEVICE_ID } });
      expect(device.secretToken).toBeNull();

      vi.spyOn(Issuer, "discover").mockResolvedValue(
        new Issuer({ issuer: ISSUER, jwks_uri: "https://login.example.test/jwks" }),
      );
      expect((await call(fresh.Poll, bodyRequest({ deviceId: DEVICE_ID, secret: SECRET })))._json.status).toBe("approved");
    });

    it("repeats the approved answer, with the same token, until the enrollment expires", async () => {
      await claim({ userCode: await enrol() });

      const first = await poll();
      const second = await poll();

      expect(second._json).toEqual(first._json);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(1);

      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      await rejection(poll(), 404);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
      const device = await testPrisma.device.findUniqueOrThrow({
        where: { id: DEVICE_ID },
      });
      expect(device.secretToken).toBe(first._json.secretToken);
    });

    it("gives the same token to two polls made at once", async () => {
      await claim({ userCode: await enrol() });

      const results = await Promise.all([poll(), poll(), poll()]);

      expect(new Set(results.map(r => r._json.secretToken)).size).toBe(1);
      expect(results[0]._json.status).toBe("approved");
    });

    it("repeats the rejected answer until the enrollment expires", async () => {
      const code = await enrol();
      await call(Reject, sessionRequest({ userCode: code }));

      expect((await poll())._json).toEqual({ status: "rejected" });
      expect((await poll())._json).toEqual({ status: "rejected" });
      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);

      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      await rejection(poll(), 404);
    });

    it("answers 404, and the same, for an unknown device, a wrong secret and an expired enrollment", async () => {
      await enrol();
      const errors: unknown[] = [];
      for (const body of [
        { deviceId: "enrollments-test-unknown" },
        { secret: "wrong" },
      ]) {
        errors.push(await poll(body).catch(e => e));
      }
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      errors.push(await poll().catch(e => e));

      for (const error of errors) expect(error).toMatchObject({ status: 404 });
      expect(new Set(errors.map(e => (e as Error).message)).size).toBe(1);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
    });

    it("does not hand a token to a wrong secret after the code is claimed", async () => {
      await claim({ userCode: await enrol() });

      await rejection(poll({ secret: "wrong" }), 404);
      const device = await testPrisma.device.findUniqueOrThrow({
        where: { id: DEVICE_ID },
      });
      expect(device.secretToken).toBeNull();
      expect((await poll())._json.status).toBe("approved");
    });

    it("answers 404 when the owner removed the device before it collected the token", async () => {
      await claim({ userCode: await enrol() });
      await testPrisma.device.delete({ where: { id: DEVICE_ID } });

      await rejection(poll(), 404);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
    });

    it("never issues a token to a Device row its enrollment did not create", async () => {
      await claim({ userCode: await enrol() });
      // The device is removed behind the handlers' back and a new one, from
      // another account, takes the id before the old approval is collected
      await testPrisma.device.delete({ where: { id: DEVICE_ID } });
      const other = await testPrisma.user.findUniqueOrThrow({
        where: { googleId: OTHER_GOOGLE_ID },
      });
      await testPrisma.device.create({ data: { id: DEVICE_ID, userId: other.id } });

      await rejection(poll(), 404);
      const device = await testPrisma.device.findUniqueOrThrow({
        where: { id: DEVICE_ID },
      });
      expect(device.secretToken).toBeNull();
    });

    it("answers 404 for an approval that expires while the poll waits for the row", async () => {
      await claim({ userCode: await enrol() });
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() + 1000) },
      });

      await rejection(
        whileRowIsLocked(DEVICE_ID, 1500, () => poll()),
        404,
      );
      const device = await testPrisma.device.findUniqueOrThrow({
        where: { id: DEVICE_ID },
      });
      expect(device.secretToken).toBeNull();
    });

    it.each([
      ["no body", undefined],
      ["no deviceId", { secret: SECRET }],
      ["no secret", { deviceId: DEVICE_ID }],
      ["a secret that is not a string", { deviceId: DEVICE_ID, secret: 7 }],
      ["a very long secret", { deviceId: DEVICE_ID, secret: "s".repeat(257) }],
    ])("answers 422 for %s", async (_label, body) => {
      await rejection(call(Poll, bodyRequest(body)), 422);
    });
  });

  describe("POST /devices/enrollments/cancel", () => {
    const OTHER_SECRET = "enrollments-test-other-secret";
    const otherHash = createHash("sha256").update(OTHER_SECRET).digest("hex");
    const rows = (deviceId = DEVICE_ID) =>
      testPrisma.deviceEnrollment.findMany({ where: { deviceId } });

    it("answers 204 and removes a pending enrollment with its screen image", async () => {
      await create({ screen: jpeg().toString("base64") });

      const res = await cancel();

      expect(res._status).toBe(204);
      expect(res._json).toBeNull();
      expect(await rows()).toEqual([]);
    });

    it("leaves nothing of a cancelled code to look up, see, claim, reject, list or poll", async () => {
      vi.stubEnv("ENROLLMENT_PENDING_LIST", "true");
      const code = (await create({ screen: jpeg().toString("base64") }))._json.userCode;
      expect((await lookup(code))._status).toBe(200);
      expect((await screen(code))._status).toBe(200);

      await cancel();

      await rejection(lookup(code), 404);
      await rejection(screen(code), 404);
      await rejection(claim({ userCode: code }), 404);
      await rejection(call(Reject, sessionRequest({ userCode: code })), 404);
      const listed = (await call(List, sessionRequest(undefined)))._json;
      expect(listed.filter((e: any) => e.deviceId === DEVICE_ID)).toEqual([]);
      await rejection(poll(), 404);
      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);
    });

    it("answers 204 and removes a rejected enrollment", async () => {
      await call(Reject, sessionRequest({ userCode: await enrol() }));

      expect((await cancel())._status).toBe(204);
      expect(await rows()).toEqual([]);
    });

    it("answers 409 for an approved enrollment and keeps it for the device to collect", async () => {
      await claim({ userCode: await enrol() });

      const error = await cancel().catch(e => e);

      expect(error).toMatchObject({
        status: 409,
        name: "ConflictError",
        message: "Enrollment already approved",
      });
      expect((await rows()).map(r => r.status)).toEqual(["approved"]);
      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(1);
      expect((await poll())._json.status).toBe("approved");
    });

    it("answers 404, and the same, for an unknown device, a wrong secret and an expired enrollment", async () => {
      await enrol();
      const errors: unknown[] = [];
      for (const body of [
        { deviceId: "enrollments-test-unknown" },
        { secret: "wrong" },
      ]) {
        errors.push(await cancel(body).catch(e => e));
      }
      // Neither removed anything
      expect((await rows()).map(r => r.status)).toEqual(["pending"]);

      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      errors.push(await cancel().catch(e => e));

      for (const error of errors) expect(error).toMatchObject({ status: 404 });
      expect(new Set(errors.map(e => (e as Error).message)).size).toBe(1);
      // The same answer a poll gives
      expect((errors[0] as Error).message).toBe(
        ((await poll({ secret: "wrong" }).catch(e => e)) as Error).message,
      );
    });

    it("answers 404 when it is repeated", async () => {
      await enrol();
      await cancel();

      await rejection(cancel(), 404);
    });

    it("answers 404 for the hash of the secret in place of the secret", async () => {
      await enrol();

      await rejection(cancel({ secret: SECRET_HASH }), 404);
      expect(await rows()).toHaveLength(1);
    });

    it("leaves the device's other enrollments, and those of other devices, as they were", async () => {
      const first = await create({ screen: jpeg().toString("base64") });
      const second = await create({
        secretHash: otherHash,
        screen: jpeg().toString("base64"),
      });
      const decided = await create({ secretHash: "c".repeat(64) });
      await call(Reject, sessionRequest({ userCode: decided._json.userCode }));
      // Another device that happens to use the same secret
      const unrelated = await create({ deviceId: "enrollments-test-unrelated" });

      expect((await cancel())._status).toBe(204);

      expect(
        (await rows()).map(r => [r.secretHash, r.status]).sort(),
      ).toEqual([
        ["c".repeat(64), "rejected"],
        [otherHash, "pending"],
      ].sort());
      await rejection(lookup(first._json.userCode), 404);
      expect((await lookup(second._json.userCode))._json.hasScreen).toBe(true);
      expect((await screen(second._json.userCode))._status).toBe(200);
      expect((await poll({ secret: OTHER_SECRET }))._json).toEqual({ status: "pending" });
      expect((await lookup(unrelated._json.userCode))._status).toBe(200);
      expect(await rows("enrollments-test-unrelated")).toHaveLength(1);

      // The other code can still be claimed
      expect((await claim({ userCode: second._json.userCode }))._status).toBe(200);
    });

    it("lets the device ask again with the same secret, under a new code", async () => {
      const code = await enrol();
      await cancel();

      const again = await create();

      expect(again._status).toBe(201);
      expect(again._json.userCode).not.toBe(code);
      await rejection(lookup(code), 404);
    });

    it("frees a place under the cap of pending enrollments per device", async () => {
      await create();
      await create({ secretHash: "a".repeat(64) });
      await create({ secretHash: "b".repeat(64) });
      await rejection(create({ secretHash: "c".repeat(64) }), 429);

      await cancel();

      expect((await create({ secretHash: "c".repeat(64) }))._status).toBe(201);
    });

    it("lets a claim made at the same moment either win or find nothing, never both", async () => {
      const code = await enrol();

      const [cancelled, claimed] = await Promise.allSettled([
        cancel(),
        claim({ userCode: code }),
      ]);

      const devices = await testPrisma.device.count({ where: { id: DEVICE_ID } });
      if (cancelled.status === "fulfilled") {
        expect(claimed).toMatchObject({ status: "rejected", reason: { status: 404 } });
        expect(devices).toBe(0);
        expect(await rows()).toEqual([]);
      } else {
        expect(cancelled.reason).toMatchObject({ status: 409 });
        expect(claimed.status).toBe("fulfilled");
        expect(devices).toBe(1);
        expect((await poll())._json.status).toBe("approved");
      }
    });

    it("answers 409 when the claim went through while the cancel waited for the row", async () => {
      const code = await enrol();
      let cancelling!: Promise<unknown>;
      await testPrisma.$transaction(async tx => {
        await tx.$queryRaw`SELECT 1 FROM "DeviceEnrollment" WHERE "deviceId" = ${DEVICE_ID} FOR UPDATE`;
        cancelling = cancel().catch(e => e);
        await new Promise(resolve => setTimeout(resolve, 500));
        // What a claim does to the row, committed while the cancel waits
        await tx.deviceEnrollment.updateMany({
          where: { deviceId: DEVICE_ID },
          data: { status: "approved" },
        });
      });

      expect(await cancelling).toMatchObject({ status: 409 });
      expect((await rows()).map(r => [r.status, r.userCode])).toEqual([
        ["approved", code.replace("-", "")],
      ]);
    });

    it("answers 404 for an enrollment that expires while the cancel waits for the row", async () => {
      await enrol();
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() + 1000) },
      });

      await rejection(
        whileRowIsLocked(DEVICE_ID, 1500, () => cancel()),
        404,
      );
      expect(await rows()).toEqual([]);
    });

    it.each([
      ["no body", undefined],
      ["no deviceId", { secret: SECRET }],
      ["an empty deviceId", { deviceId: "", secret: SECRET }],
      ["a very long deviceId", { deviceId: "d".repeat(129), secret: SECRET }],
      ["no secret", { deviceId: DEVICE_ID }],
      ["a secret that is not a string", { deviceId: DEVICE_ID, secret: 7 }],
      ["a very long secret", { deviceId: DEVICE_ID, secret: "s".repeat(257) }],
    ])("answers 422 for %s and removes nothing", async (_label, body) => {
      await enrol();

      await rejection(call(Cancel, bodyRequest(body)), 422);
      expect(await rows()).toHaveLength(1);
    });
  });

  describe("POST /devices/enrollments/claim", () => {
    it("makes the device the caller's and approves the enrollment", async () => {
      const code = await enrol();

      const res = await claim({ userCode: code, name: "Rack 4" });

      expect(res._status).toBe(200);
      expect(res._json).toEqual({ deviceId: DEVICE_ID, name: "Rack 4" });
      const device = await testPrisma.device.findUniqueOrThrow({
        where: { id: DEVICE_ID },
        include: { user: true },
      });
      expect(device.user.googleId).toBe(GOOGLE_ID);
      expect(device.name).toBe("Rack 4");
      expect(device.secretToken).toBeNull();
      const enrollment = await testPrisma.deviceEnrollment.findFirstOrThrow({
        where: { deviceId: DEVICE_ID },
      });
      expect(enrollment.status).toBe("approved");
    });

    it("answers a null name when none is given", async () => {
      expect((await claim({ userCode: await enrol() }))._json).toEqual({
        deviceId: DEVICE_ID,
        name: null,
      });
    });

    it("compares the code ignoring case and the dash", async () => {
      const code = await enrol();
      expect(
        (await claim({ userCode: code.replace("-", "").toLowerCase() }))._status,
      ).toBe(200);
    });

    it("answers 404 for an unknown code and for a malformed one, and does not approve anything", async () => {
      await enrol();

      await rejection(claim({ userCode: "BCDF-GHJK" }), 404);
      await rejection(claim({ userCode: "not a code" }), 404);
      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);
    });

    it("answers 404 for an expired code, the same as for an unknown one", async () => {
      const code = await enrol();
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });

      const expired = await claim({ userCode: code }).catch(e => e);
      const unknown = await claim({ userCode: "BCDF-GHJK" }).catch(e => e);

      expect(expired).toMatchObject({ status: 404 });
      expect(expired.message).toBe(unknown.message);
      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);
    });

    it("answers 409 when the device was adopted after the enrollment began", async () => {
      const code = await enrol();
      const other = await testPrisma.user.findUniqueOrThrow({
        where: { googleId: OTHER_GOOGLE_ID },
      });
      await testPrisma.device.create({ data: { id: DEVICE_ID, userId: other.id } });

      await rejection(claim({ userCode: code }), 409);
      const device = await testPrisma.device.findUniqueOrThrow({
        where: { id: DEVICE_ID },
      });
      expect(device.userId).toBe(other.id);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
    });

    it("lets exactly one of two concurrent claims of a code win", async () => {
      const code = await enrol();

      const results = await Promise.allSettled([
        claim({ userCode: code }, GOOGLE_ID),
        claim({ userCode: code }, OTHER_GOOGLE_ID),
      ]);

      const won = results.filter(
        r => r.status === "fulfilled",
      ) as PromiseFulfilledResult<any>[];
      expect(won).toHaveLength(1);
      expect(results.find(r => r.status === "rejected")).toMatchObject({
        reason: { status: 404 },
      });
      const device = await testPrisma.device.findUniqueOrThrow({
        where: { id: DEVICE_ID },
        include: { user: true },
      });
      const winner = results[0].status === "fulfilled" ? GOOGLE_ID : OTHER_GOOGLE_ID;
      expect(device.user.googleId).toBe(winner);
    });

    it("does not let a claim that races the expiry succeed", async () => {
      const code = await enrol();
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() - 1) },
      });

      await rejection(claim({ userCode: code }), 404);
      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);
    });

    it("answers a repeated claim by the same user with the same result and keeps the approval", async () => {
      const code = await enrol();
      const first = await claim({ userCode: code, name: "Rack" });

      const again = await claim({ userCode: code, name: "Other name" });

      expect(again._status).toBe(200);
      expect(again._json).toEqual(first._json);
      expect((await poll())._json.status).toBe("approved");
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(1);
    });

    it("answers a claim of an approved code by another user with 404 and keeps the approval", async () => {
      const code = await enrol();
      await claim({ userCode: code });

      await rejection(claim({ userCode: code }, OTHER_GOOGLE_ID), 404);
      const device = await testPrisma.device.findUniqueOrThrow({
        where: { id: DEVICE_ID },
        include: { user: true },
      });
      expect(device.user.googleId).toBe(GOOGLE_ID);
      expect((await poll())._json.status).toBe("approved");
    });

    it("lets two concurrent claims by one user both succeed, and the device still collects its token", async () => {
      const code = await enrol();

      const results = await Promise.all([
        claim({ userCode: code }),
        claim({ userCode: code }),
      ]);

      expect(results.map(r => r._status)).toEqual([200, 200]);
      expect(results[1]._json).toEqual(results[0]._json);
      expect((await poll())._json.status).toBe("approved");
    });

    it("does not let a claim succeed when the code expires while it waits for the row", async () => {
      const code = await enrol();
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() + 1000) },
      });

      await rejection(
        whileRowIsLocked(DEVICE_ID, 1500, () => claim({ userCode: code })),
        404,
      );
      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);
    });

    it("does not claim a rejected code", async () => {
      const code = await enrol();
      await call(Reject, sessionRequest({ userCode: code }));

      await rejection(claim({ userCode: code }), 404);
    });

    it.each([
      ["no userCode", {}],
      ["a userCode that is not a string", { userCode: 7 }],
      ["a name that is not a string", { userCode: "BCDF-GHJK", name: 7 }],
      ["a very long name", { userCode: "BCDF-GHJK", name: "n".repeat(101) }],
    ])("answers 422 for %s", async (_label, body) => {
      await rejection(claim(body), 422);
    });

    it("answers 401 for a user the cloud does not know", async () => {
      await rejection(claim({ userCode: await enrol() }, "enrollments-test-nobody"), 401);
    });
  });

  describe("POST /devices/enrollments/reject", () => {
    it("answers 204 and marks the enrollment rejected", async () => {
      const code = await enrol();

      const res = await call(Reject, sessionRequest({ userCode: code.toLowerCase() }));

      expect(res._status).toBe(204);
      const enrollment = await testPrisma.deviceEnrollment.findFirstOrThrow({
        where: { deviceId: DEVICE_ID },
      });
      expect(enrollment.status).toBe("rejected");
    });

    it("answers 404 for an unknown, an expired and an already claimed code", async () => {
      const code = await enrol();
      await rejection(call(Reject, sessionRequest({ userCode: "BCDF-GHJK" })), 404);
      await rejection(call(Reject, sessionRequest({ userCode: "x" })), 404);

      await claim({ userCode: code });
      await rejection(call(Reject, sessionRequest({ userCode: code })), 404);

      await testPrisma.device.delete({ where: { id: DEVICE_ID } });
      await testPrisma.deviceEnrollment.deleteMany({ where: { deviceId: DEVICE_ID } });
      const expiring = await enrol();
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      await rejection(call(Reject, sessionRequest({ userCode: expiring })), 404);
    });

    it("does not reject a code that expires while the request waits for the row", async () => {
      const code = await enrol();
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() + 1000) },
      });

      await rejection(
        whileRowIsLocked(DEVICE_ID, 1500, () =>
          call(Reject, sessionRequest({ userCode: code })),
        ),
        404,
      );
    });

    it("answers 422 without a userCode", async () => {
      await rejection(call(Reject, sessionRequest({})), 422);
    });
  });

  describe("GET /devices/enrollments/lookup", () => {
    it("answers what a pending code stands for and claims nothing", async () => {
      const created = await create();

      const res = await lookup(created._json.userCode);

      expect(res._status).toBe(200);
      const row = await testPrisma.deviceEnrollment.findFirstOrThrow({
        where: { deviceId: DEVICE_ID },
      });
      expect(res._json).toEqual({
        deviceId: DEVICE_ID,
        createdAt: row.createdAt.toISOString(),
        expiresAt: created._json.expiresAt,
        hasScreen: false,
      });
      expect(row.status).toBe("pending");
      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);
      expect((await poll())._json).toEqual({ status: "pending" });
    });

    it("says when there is a screen image", async () => {
      const created = await create({ screen: jpeg().toString("base64") });

      expect((await lookup(created._json.userCode))._json.hasScreen).toBe(true);
    });

    it("compares the code ignoring case and the dash", async () => {
      const code = await enrol();

      const res = await lookup(code.replace("-", "").toLowerCase());

      expect(res._json.deviceId).toBe(DEVICE_ID);
    });

    it("answers 404, and the same, for an unknown, a malformed, an expired, a claimed and a rejected code", async () => {
      const errors: any[] = [];
      const failed = (promise: Promise<unknown>) =>
        promise.then(
          () => errors.push(undefined),
          e => errors.push(e),
        );

      await failed(lookup("BCDF-GHJK"));
      await failed(lookup("not a code"));

      const expired = await enrol();
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      await failed(lookup(expired));

      const claimed = await enrol();
      await claim({ userCode: claimed });
      await failed(lookup(claimed));

      const rejected = await create({ deviceId: "enrollments-test-rejected" });
      await call(Reject, sessionRequest({ userCode: rejected._json.userCode }));
      await failed(lookup(rejected._json.userCode));

      expect(errors.map(e => e?.status)).toEqual([404, 404, 404, 404, 404]);
      expect(new Set(errors.map(e => e.message)).size).toBe(1);
    });

    it.each([
      ["no userCode", undefined],
      ["a userCode given twice", ["BCDF-GHJK", "BCDF-GHJL"]],
    ])("answers 422 for %s", async (_label, userCode) => {
      await rejection(lookup(userCode), 422);
    });
  });

  describe("GET /devices/enrollments/screen", () => {
    it("serves the image as a JPEG that is shown in place and not cached or sniffed", async () => {
      const image = jpeg();
      const created = await create({ screen: image.toString("base64") });

      const res = await screen(created._json.userCode.toLowerCase());

      expect(res._status).toBe(200);
      expect(res._headers).toEqual({
        "Content-Type": "image/jpeg",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": "inline",
      });
      expect(Buffer.isBuffer(res._body)).toBe(true);
      expect(res._body.equals(image)).toBe(true);
      // Looking does not claim
      expect((await poll())._json).toEqual({ status: "pending" });
    });

    it("answers 404, and the same, for a code without an image and for an unknown code", async () => {
      const code = await enrol();
      const errors: any[] = [];
      for (const userCode of [code, "BCDF-GHJK", "not a code"]) {
        await screen(userCode).catch(e => errors.push(e));
      }

      expect(errors.map(e => e.status)).toEqual([404, 404, 404]);
      expect(new Set(errors.map(e => e.message)).size).toBe(1);
    });

    it("answers 422 without a userCode", async () => {
      await rejection(screen(undefined), 422);
    });

    it("no longer has the image once the enrollment expired, and the row is gone", async () => {
      const created = await create({ screen: jpeg().toString("base64") });
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });

      await rejection(screen(created._json.userCode), 404);

      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
    });

    it("drops the image when the code is claimed", async () => {
      const created = await create({ screen: jpeg().toString("base64") });

      await claim({ userCode: created._json.userCode });

      await rejection(screen(created._json.userCode), 404);
      expect(await storedScreen()).toBeNull();
      // The device still collects its token
      expect((await poll())._json.status).toBe("approved");
    });

    it("drops the image when the code is rejected", async () => {
      const created = await create({ screen: jpeg().toString("base64") });

      await call(Reject, sessionRequest({ userCode: created._json.userCode }));

      await rejection(screen(created._json.userCode), 404);
      expect(await storedScreen()).toBeNull();
    });

    it("removes the image with the enrollment when the device is adopted another way", async () => {
      const created = await create({ screen: jpeg().toString("base64") });
      const user = await testPrisma.user.findUniqueOrThrow({
        where: { googleId: GOOGLE_ID },
      });
      await testPrisma.device.create({ data: { id: DEVICE_ID, userId: user.id } });

      await rejection(claim({ userCode: created._json.userCode }), 409);

      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
    });

    it.each([
      ["lookup", lookup],
      ["screen", screen],
    ])("%s answers 404 for a pending code whose device was adopted meanwhile", async (_, get) => {
      const created = await create({ screen: jpeg().toString("base64") });
      expect((await get(created._json.userCode))._status).toBe(200);
      const user = await testPrisma.user.findUniqueOrThrow({
        where: { googleId: GOOGLE_ID },
      });
      await testPrisma.device.create({ data: { id: DEVICE_ID, userId: user.id } });

      await rejection(get(created._json.userCode), 404);
    });
  });

  describe("a device with several codes", () => {
    const OTHER_SECRET = "enrollments-test-other-secret";
    const otherHash = createHash("sha256").update(OTHER_SECRET).digest("hex");

    it("removes the device's other enrollments when one of its codes is claimed", async () => {
      const first = await create({ screen: jpeg().toString("base64") });
      const second = await create({
        secretHash: otherHash,
        screen: jpeg().toString("base64"),
      });
      const decided = await create({ secretHash: "c".repeat(64) });
      await call(Reject, sessionRequest({ userCode: decided._json.userCode }));
      const unrelated = await create({ deviceId: "enrollments-test-unrelated" });

      await claim({ userCode: first._json.userCode });

      const rows = await testPrisma.deviceEnrollment.findMany({
        where: { deviceId: DEVICE_ID },
      });
      expect(rows.map(r => [r.secretHash, r.status])).toEqual([[SECRET_HASH, "approved"]]);
      // The second code shows and claims nothing any more
      await rejection(lookup(second._json.userCode), 404);
      await rejection(screen(second._json.userCode), 404);
      await rejection(claim({ userCode: second._json.userCode }, OTHER_GOOGLE_ID), 404);
      await rejection(poll({ secret: OTHER_SECRET }), 404);
      // The claimed one still hands over its token, and other devices are untouched
      expect((await poll())._json.status).toBe("approved");
      expect((await lookup(unrelated._json.userCode))._status).toBe(200);
    });

    it("keeps the device's other enrollments when a claim does not go through", async () => {
      const first = await create();
      await create({ secretHash: otherHash });
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID, secretHash: SECRET_HASH },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });

      await rejection(claim({ userCode: first._json.userCode }), 404);

      expect((await poll({ secret: OTHER_SECRET }))._json).toEqual({ status: "pending" });
    });

    it("lets exactly one of two concurrent claims of a device's two codes win", async () => {
      for (let round = 0; round < 5; round++) {
        const first = await create();
        const second = await create({ secretHash: otherHash });

        const results = await Promise.allSettled([
          claim({ userCode: first._json.userCode }),
          claim({ userCode: second._json.userCode }, OTHER_GOOGLE_ID),
        ]);

        const won = results.filter(r => r.status === "fulfilled");
        const lost = results.filter(r => r.status === "rejected") as PromiseRejectedResult[];
        expect(won).toHaveLength(1);
        // The loser's code is gone, or it found the device adopted
        expect([404, 409]).toContain(lost[0].reason.status);
        expect(
          await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
        ).toBe(1);

        await testPrisma.device.deleteMany({ where: { id: DEVICE_ID } });
        await testPrisma.deviceEnrollment.deleteMany({ where: { deviceId: DEVICE_ID } });
      }
    });
  });

  describe("pending list", () => {
    it("lists every pending enrollment, not only the first 100", async () => {
      vi.stubEnv("ENROLLMENT_PENDING_LIST", "true");
      const alphabet = "BCDFGHJKLMNPQRSTVWXZ";
      await testPrisma.deviceEnrollment.createMany({
        data: Array.from({ length: 101 }, (_, n) => ({
          deviceId: `enrollments-test-many-${n}`,
          secretHash: SECRET_HASH,
          userCode: `${alphabet[Math.floor(n / 20)]}${alphabet[n % 20]}BCDFGH`,
          expiresAt: new Date(Date.now() + 60_000),
        })),
      });

      const res = await call(List, sessionRequest(undefined));

      expect(
        res._json.filter((e: any) => e.deviceId.startsWith("enrollments-test-many-")),
      ).toHaveLength(101);
    });

    it("reports in /settings whether the list is on", async () => {
      expect((await call(Settings, sessionRequest(undefined)))._json).toEqual({
        pendingList: false,
      });

      vi.stubEnv("ENROLLMENT_PENDING_LIST", "true");
      expect((await call(Settings, sessionRequest(undefined)))._json).toEqual({
        pendingList: true,
      });

      vi.stubEnv("ENROLLMENT_PENDING_LIST", "yes");
      expect((await call(Settings, sessionRequest(undefined)))._json).toEqual({
        pendingList: false,
      });
    });

    it("answers 404 when the flag is off, even with pending enrollments", async () => {
      await enrol();
      await rejection(call(List, sessionRequest(undefined)), 404);
    });

    it("lists pending, unexpired enrollments when the flag is on", async () => {
      vi.stubEnv("ENROLLMENT_PENDING_LIST", "true");
      const code = await enrol();
      const rejected = await create({ deviceId: "enrollments-test-rejected" });
      await call(Reject, sessionRequest({ userCode: rejected._json.userCode }));
      await testPrisma.deviceEnrollment.create({
        data: {
          deviceId: "enrollments-test-expired",
          secretHash: SECRET_HASH,
          userCode: "BCDFGHJK",
          expiresAt: new Date(Date.now() - 1000),
        },
      });

      const res = await call(List, sessionRequest(undefined));

      expect(res._status).toBe(200);
      const mine = res._json.filter((e: any) =>
        e.deviceId.startsWith("enrollments-test-"),
      );
      expect(mine).toHaveLength(1);
      expect(mine.map((e: any) => [e.deviceId, e.userCode])).toEqual([[DEVICE_ID, code]]);
      expect(Object.keys(mine[0]).sort()).toEqual([
        "createdAt",
        "deviceId",
        "expiresAt",
        "hasScreen",
        "userCode",
      ]);
    });

    it("tells for each row whether it has a screen image, without the image", async () => {
      vi.stubEnv("ENROLLMENT_PENDING_LIST", "true");
      const image = jpeg();
      await create({ screen: image.toString("base64") });
      await create({ deviceId: "enrollments-test-blind" });

      const res = await call(List, sessionRequest(undefined));

      const mine = res._json.filter((e: any) =>
        e.deviceId.startsWith("enrollments-test-"),
      );
      expect(
        Object.fromEntries(mine.map((e: any) => [e.deviceId, e.hasScreen])),
      ).toEqual({ [DEVICE_ID]: true, "enrollments-test-blind": false });
      expect(JSON.stringify(res._json)).not.toContain(image.toString("base64"));
    });
  });
  describe("ENROLLMENT_TTL_SECONDS", () => {
    // The lifetime is read when the module loads, as at startup
    const withLifetime = async (seconds: string) => {
      vi.stubEnv("ENROLLMENT_TTL_SECONDS", seconds);
      vi.resetModules();
      return import("../src/enrollments");
    };

    afterEach(async () => {
      // A module loaded again brought its own database client
      const { prisma } = await import("../src/db");
      await prisma.$disconnect();
      vi.resetModules();
    });

    it("defaults to 172800 seconds when it is not set or empty", () => {
      expect(enrollmentTtlSeconds(undefined)).toBe(172800);
      expect(enrollmentTtlSeconds("")).toBe(172800);
    });

    it("accepts 60 to 604800 seconds", () => {
      expect(enrollmentTtlSeconds("60")).toBe(60);
      expect(enrollmentTtlSeconds("3600")).toBe(3600);
      expect(enrollmentTtlSeconds("604800")).toBe(604800);
    });

    it.each(["59", "604801", "0", "-900", "900.5", "9e2", "0x384", "15m", " 900", "true"])(
      "refuses %j, naming the variable and the range",
      value => {
        expect(() => enrollmentTtlSeconds(value)).toThrow(
          `ENROLLMENT_TTL_SECONDS must be a whole number of seconds from 60 to 604800, got "${value}"`,
        );
      },
    );

    it("stops the module from loading with a value out of range", async () => {
      await expect(withLifetime("30")).rejects.toThrow(/ENROLLMENT_TTL_SECONDS must be/);
    });

    it.each([60, 604800])("gives a new enrollment %d seconds", async seconds => {
      const enrollments = await withLifetime(String(seconds));

      const res = await call(
        enrollments.Create,
        bodyRequest({ deviceId: DEVICE_ID, secretHash: SECRET_HASH }),
      );

      const expiresIn = new Date(res._json.expiresAt).getTime() - Date.now();
      expect(expiresIn).toBeGreaterThan((seconds - 30) * 1000);
      expect(expiresIn).toBeLessThanOrEqual(seconds * 1000);
    });

    it("reports the same expiry in the pending list", async () => {
      vi.stubEnv("ENROLLMENT_PENDING_LIST", "true");
      const enrollments = await withLifetime("3600");
      const created = await call(
        enrollments.Create,
        bodyRequest({ deviceId: DEVICE_ID, secretHash: SECRET_HASH }),
      );

      const res = await call(enrollments.List, sessionRequest(undefined));

      const listed = res._json.find((e: any) => e.deviceId === DEVICE_ID);
      expect(listed.expiresAt).toBe(created._json.expiresAt);
    });

    it("keeps an approved enrollment that long from the claim", async () => {
      const enrollments = await withLifetime("3600");
      const created = await call(
        enrollments.Create,
        bodyRequest({ deviceId: DEVICE_ID, secretHash: SECRET_HASH }),
      );
      // Claimed just before the code would have expired
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() + 30_000) },
      });

      await call(enrollments.Claim, sessionRequest({ userCode: created._json.userCode }));

      const row = await testPrisma.deviceEnrollment.findFirstOrThrow({
        where: { deviceId: DEVICE_ID },
      });
      expect(row.status).toBe("approved");
      const expiresIn = row.expiresAt.getTime() - Date.now();
      expect(expiresIn).toBeGreaterThan(3570 * 1000);
      expect(expiresIn).toBeLessThanOrEqual(3600 * 1000);
    });

    it("keeps a rejected enrollment that long from the rejection", async () => {
      const enrollments = await withLifetime("3600");
      const created = await call(
        enrollments.Create,
        bodyRequest({ deviceId: DEVICE_ID, secretHash: SECRET_HASH }),
      );
      // Rejected just before the code would have expired
      await testPrisma.deviceEnrollment.updateMany({
        where: { deviceId: DEVICE_ID },
        data: { expiresAt: new Date(Date.now() + 30_000) },
      });

      await call(enrollments.Reject, sessionRequest({ userCode: created._json.userCode }));

      const row = await testPrisma.deviceEnrollment.findFirstOrThrow({
        where: { deviceId: DEVICE_ID },
      });
      expect(row.status).toBe("rejected");
      const expiresIn = row.expiresAt.getTime() - Date.now();
      expect(expiresIn).toBeGreaterThan(3570 * 1000);
      expect(expiresIn).toBeLessThanOrEqual(3600 * 1000);
    });

    describe("requests to create, per client address", () => {
      const MINUTE = 60_000;
      const from = (address: string) =>
        ({ headers: {}, socket: { remoteAddress: address } }) as unknown as Request;
      const response = () => ({ set: vi.fn() }) as unknown as Response & { set: any };

      beforeEach(() => {
        // Only the clock the limiter reads: the database hooks keep their timers
        vi.useFakeTimers({ toFake: ["Date"] });
      });

      afterEach(() => {
        vi.useRealTimers();
      });

      /** Ten requests a minute, the most the per-minute budget lets through. */
      const send = (limit: typeof createLimit, address: string, count: number) => {
        const next = vi.fn();
        for (let sent = 0; sent < count; sent++) {
          if (sent > 0 && sent % 10 === 0) vi.advanceTimersByTime(MINUTE);
          limit(from(address), response(), next);
        }
        return next;
      };

      it("keeps the limit of 10 a minute", () => {
        const next = send(createLimit, "192.0.2.34", 10);
        expect(next).toHaveBeenCalledTimes(10);

        const res = response();
        expect(() => createLimit(from("192.0.2.34"), res, next)).toThrow(
          expect.objectContaining({ status: 429 }),
        );
        expect(res.set).toHaveBeenCalledWith("Retry-After", "60");
      });
    });

    describe("live enrollments, per client address", () => {
      const HOUR = 3600;
      const askFrom = (address: string, n: number | string, body: object = {}) =>
        ({
          body: { deviceId: `enrollments-test-site-${n}`, secretHash: SECRET_HASH, ...body },
          headers: {},
          socket: { remoteAddress: address },
        }) as unknown as Request;
      const live = () =>
        testPrisma.deviceEnrollment.count({
          where: {
            deviceId: { startsWith: "enrollments-test-site-" },
            expiresAt: { gt: new Date() },
          },
        });
      /** As if the time had passed: the database has a clock of its own. */
      const age = (seconds: number) =>
        testPrisma.$executeRaw`
          UPDATE "DeviceEnrollment" SET "expiresAt" = "expiresAt" - ${seconds} * interval '1 second'
          WHERE "deviceId" LIKE 'enrollments-test-site-%'`;
      /** Gives an address `count` live rows, the first `decided` of them approved. */
      const fill = async (address: string, count: number, decided = 0) => {
        await call(Create, askFrom(address, `${address}-0`));
        const first = await testPrisma.deviceEnrollment.findFirstOrThrow({
          where: { deviceId: `enrollments-test-site-${address}-0` },
        });
        const { id, userCode, ...row } = first;
        await testPrisma.deviceEnrollment.createMany({
          data: Array.from({ length: count - 1 }, (_, n) => ({
            ...row,
            deviceId: `enrollments-test-site-${address}-${n + 1}`,
            userCode: `${address}-${n + 1}`,
            status: n < decided ? "approved" : "pending",
          })),
        });
        return first;
      };

      it("are never more than 1000, also when a window ends and the next one begins", async () => {
        vi.useFakeTimers({ toFake: ["Date"] });
        const address = "192.0.2.41";
        // The clocks of the limiter and of the rows move together
        const pass = async (seconds: number) => {
          vi.setSystemTime(Date.now() + seconds * 1000);
          await age(seconds);
        };
        /** Ten requests, the most of a minute, with those that `store` for real. */
        let asked = 0;
        const minute = async (store: boolean) => {
          for (let sent = 0; sent < 10; sent++) {
            const req = askFrom(address, `window-${asked++}`);
            try {
              let allowed = false;
              createLimit(req, mockResponse(), () => (allowed = true));
              if (allowed && store) await call(Create, req);
            } catch (e) {
              expect(e).toMatchObject({ status: 429 });
            }
          }
        };
        const start = Date.now();
        const liveNow = () =>
          testPrisma.deviceEnrollment.count({
            where: {
              deviceId: { startsWith: "enrollments-test-site-" },
              // The rows were aged, and the clock of the database was not moved
              expiresAt: { gt: new Date(start) },
            },
          });
        try {
          // The worst case of a fixed window: one request opens it, 999 come in
          // its last minutes, and as many as it takes when the next one begins
          await call(Create, askFrom(address, "opens"));
          createLimit(askFrom(address, "opens"), mockResponse(), () => {});
          await pass(48 * HOUR - 100 * 60);
          for (let n = 0; n < 99; n++) {
            await minute(false);
            await pass(60);
          }
          await fill(address, 999);
          await pass(120);
          expect(await liveNow()).toBe(999);

          for (let n = 0; n < 5; n++) {
            await minute(true);
            await pass(60);
          }
          expect(await liveNow()).toBe(1000);
        } finally {
          vi.useRealTimers();
        }
      });

      it("count when decided too, are refused past 1000 with Retry-After, and make room as they end", async () => {
        const first = await fill("192.0.2.42", 1000, 400);
        await testPrisma.deviceEnrollment.update({
          where: { id: first.id },
          data: { expiresAt: new Date(Date.now() + 600_000) },
        });

        const res = mockResponse();
        await expect(Create(askFrom("192.0.2.42", "next"), res)).rejects.toMatchObject({
          status: 429,
        });
        const [name, seconds] = vi.mocked(res.set).mock.calls[0] as unknown as string[];
        expect(name).toBe("Retry-After");
        const retryAfter = Number(seconds);
        expect(retryAfter).toBeGreaterThan(570);
        expect(retryAfter).toBeLessThanOrEqual(600);
        // The device may still repeat a request, and another address may ask
        const again = await call(Create, askFrom("192.0.2.42", "192.0.2.42-0"));
        expect(again._json.expiresAt).toBeTruthy();
        expect((await call(Create, askFrom("192.0.2.43", "other")))._status).toBe(201);

        await testPrisma.deviceEnrollment.update({
          where: { id: first.id },
          data: { expiresAt: new Date(Date.now() - 1000) },
        });
        expect((await call(Create, askFrom("192.0.2.42", "next")))._status).toBe(201);
        expect(await live()).toBe(1001);
      });

      it("stay within the cap when requests arrive at once", async () => {
        await fill("192.0.2.44", 998);

        const results = await Promise.allSettled(
          Array.from({ length: 6 }, (_, n) =>
            call(Create, askFrom("192.0.2.44", `rush-${n}`)),
          ),
        );

        expect(results.filter(r => r.status === "fulfilled")).toHaveLength(2);
        expect(await live()).toBe(1000);
      });

      it("keep an address refused however many others ask, and refuse none of these", async () => {
        vi.useFakeTimers({ toFake: ["Date"] });
        try {
          const ask = async (address: string, n: string, body?: object) => {
            const req = askFrom(address, n, body);
            let allowed = false;
            createLimit(req, mockResponse(), () => (allowed = true));
            expect(allowed).toBe(true);
            return call(Create, req);
          };
          const spent = "192.0.2.45";
          await fill(spent, 1000);
          // As the limiter of a lifetime would have counted them
          for (let n = 0; n < 100; n++) {
            for (let sent = 0; sent < 10; sent++) {
              createLimit(askFrom(spent, "x"), mockResponse(), () => {});
            }
            vi.advanceTimersByTime(60_000);
          }
          await rejection(ask(spent, "spent-more"), 429);

          // More addresses than a limiter has room for, with requests that are
          // malformed and so leave nothing behind
          for (let n = 0; n < 11_000; n++) {
            if (n % 5500 === 0) vi.advanceTimersByTime(60_000);
            await expect(ask(`other-${n}`, "x", { secretHash: "" })).rejects.toMatchObject({
              status: 422,
            });
          }
          vi.advanceTimersByTime(60_000);

          expect((await ask("192.0.2.46", "new"))._status).toBe(201);
          await rejection(ask(spent, "spent-more"), 429);
        } finally {
          vi.useRealTimers();
        }
      });

      it("store a keyed hash of the address and not the address", async () => {
        await call(Create, askFrom("192.0.2.47", "hash"));

        const row = await testPrisma.deviceEnrollment.findFirstOrThrow({
          where: { deviceId: "enrollments-test-site-hash" },
        });
        expect(row.clientHash).toMatch(/^[0-9a-f]{64}$/);
        const plain = ["192.0.2.47", "enrollment client 192.0.2.47"].map(text =>
          createHash("sha256").update(text).digest("hex"),
        );
        expect(plain).not.toContain(row.clientHash);
        expect(Object.values(row).map(String).join()).not.toContain("192.0.2.47");
      });
    });

    describe("polls, per client address", () => {
      it("allows 500 devices that poll every 5 seconds, and not without end", () => {
        const req = {
          headers: {},
          socket: { remoteAddress: "192.0.2.36" },
        } as unknown as Request;
        const next = vi.fn();
        // Each device polls 12 times in a minute, and once more at its edge
        for (let sent = 0; sent < 500 * 13; sent++) pollLimit(req, mockResponse(), next);
        expect(next).toHaveBeenCalledTimes(6500);

        for (let sent = 6500; sent < 7500; sent++) pollLimit(req, mockResponse(), next);
        expect(() => pollLimit(req, mockResponse(), next)).toThrow(
          expect.objectContaining({ status: 429 }),
        );
      });
    });

    describe("an enrollment by address", () => {
      const NONCE = "0123456789abcdef".repeat(4);
      const withPairing = (seconds: string) => {
        vi.stubEnv("ENROLLMENT_BY_ADDRESS", "true");
        vi.stubEnv("ENROLLMENT_ADDRESS_ALLOW", "192.0.2.0/24");
        vi.stubEnv("ENROLLMENT_PUBLIC_API_URL", "https://api.example.test");
        vi.stubEnv("ENROLLMENT_PUBLIC_APP_URL", "https://app.example.test");
        return withLifetime(seconds);
      };
      const secondsLeft = async () => {
        const row = await testPrisma.deviceEnrollment.findFirstOrThrow({
          where: { deviceId: DEVICE_ID },
        });
        return { status: row.status, left: (row.expiresAt.getTime() - Date.now()) / 1000 };
      };

      it.each([
        ["", 900],
        ["604800", 900],
        ["60", 60],
      ])("with ENROLLMENT_TTL_SECONDS=%j lives %d seconds, before and after the claim", async (ttl, seconds) => {
        const enrollments = await withPairing(ttl);
        const created = await call(
          enrollments.Create,
          bodyRequest({
            deviceId: DEVICE_ID,
            secretHash: SECRET_HASH,
            pairingNonce: NONCE,
          }),
        );
        const pending = await secondsLeft();
        expect(pending.left).toBeGreaterThan(seconds - 30);
        expect(pending.left).toBeLessThanOrEqual(seconds);

        await testPrisma.deviceEnrollment.updateMany({
          where: { deviceId: DEVICE_ID },
          data: { expiresAt: new Date(Date.now() + 20_000) },
        });
        await enrollments.claimEnrollment(GOOGLE_ID, created._json.userCode, undefined, {
          nonce: NONCE,
          deviceId: DEVICE_ID,
          signal: new AbortController().signal,
        });

        const approved = await secondsLeft();
        expect(approved.status).toBe("approved");
        expect(approved.left).toBeGreaterThan(seconds - 30);
        expect(approved.left).toBeLessThanOrEqual(seconds);
      });

      it("leaves the lifetime of a device's own enrollment as it is", async () => {
        const enrollments = await withPairing("604800");
        await call(
          enrollments.Create,
          bodyRequest({ deviceId: DEVICE_ID, secretHash: SECRET_HASH }),
        );
        expect((await secondsLeft()).left).toBeGreaterThan(604_800 - 30);
      });

      it("has a budget of 100 requests in 15 minutes, apart from the others", async () => {
        const enrollments = await withPairing("");
        vi.useFakeTimers({ toFake: ["Date"] });
        try {
          const ask = (body: object) =>
            call(enrollments.Create, {
              body: { deviceId: DEVICE_ID, secretHash: SECRET_HASH, ...body },
              headers: {},
              socket: { remoteAddress: "192.0.2.37" },
            } as unknown as Request);
          const pairing = { pairingNonce: NONCE };
          // A malformed request does not count
          for (let sent = 0; sent < 100; sent++) {
            await rejection(ask({ ...pairing, secretHash: "short" }), 422);
          }
          for (let sent = 0; sent < 100; sent++) await ask(pairing);
          await rejection(ask(pairing), 429);
          const own = { deviceId: "enrollments-test-own" };
          expect((await ask(own))._status).toBe(201);

          vi.advanceTimersByTime(15 * 60_000);
          expect((await ask(pairing))._status).toBe(201);
        } finally {
          vi.useRealTimers();
        }
      });
    });
  });

  describe("wrong codes, per account", () => {
    const DAY = 24 * 60 * 60 * 1000;
    const WRONG = "ZZZZ-ZZZZ";
    const tooMany = { status: 429, name: "TooManyRequestsError", message: "Too many requests" };
    const routes = {
      claim: [Claim, (userCode: string, sub: string) => sessionRequest({ userCode }, sub)],
      reject: [Reject, (userCode: string, sub: string) => sessionRequest({ userCode }, sub)],
      lookup: [Lookup, (userCode: string, sub: string) => queryRequest({ userCode }, sub)],
      screen: [Screen, (userCode: string, sub: string) => queryRequest({ userCode }, sub)],
    } as const;
    const names = Object.keys(routes) as (keyof typeof routes)[];
    // Each request has a session of its own, as after a new login
    const ask = (route: keyof typeof routes, userCode: string, sub: string) =>
      call(routes[route][0], routes[route][1](userCode, sub));

    beforeEach(() => {
      vi.useFakeTimers({ toFake: ["Date"] });
    });
    afterEach(() => {
      vi.useRealTimers();
    });

    it("are 100 in any 24 hours over all four routes, and then a right code is refused as well", async () => {
      const code = (await create({ screen: jpeg().toString("base64") }))._json.userCode;
      // Of its own, with no miss from another test
      const sub = "enrollments-test-guesser";
      await testPrisma.user.create({ data: { googleId: sub } });
      for (let n = 0; n < 100; n++) {
        if (n === 50) vi.advanceTimersByTime(DAY / 2);
        await rejection(ask(names[n % 4], WRONG, sub), 404);
      }

      for (const route of names) {
        for (const userCode of [WRONG, code]) {
          const res = mockResponse();
          const [handler, request] = routes[route];
          await expect(handler(request(userCode, sub), res)).rejects.toMatchObject(tooMany);
          expect(res.set, route).toHaveBeenCalledWith("Retry-After", String(DAY / 2000));
        }
      }
      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);

      // Half of them are a day old: 50 more, and not another 100
      vi.advanceTimersByTime(DAY / 2);
      for (let n = 0; n < 50; n++) await rejection(ask("lookup", WRONG, sub), 404);
      await rejection(ask("lookup", code, sub), 429);

      // Another account is not held up
      expect((await ask("lookup", code, "enrollments-test-third"))._status).toBe(200);
    });

    it("do not include codes that exist, also when what is asked for does not", async () => {
      // No screen image, which is a 404 for a right code
      const code = await enrol();
      const sub = "enrollments-test-admin";
      for (let n = 0; n < 150; n++) await ask("lookup", code, sub);
      for (let n = 0; n < 150; n++) await rejection(ask("screen", code, sub), 404);

      await rejection(ask("lookup", WRONG, sub), 404);
      expect((await ask("lookup", code, sub))._status).toBe(200);
    });
  });

  describe("a device with 3 pending enrollments", () => {
    it("is logged once an hour at warning level, with the device id quoted", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        const deviceId = "enrollments-test-full\nforged line";
        const ask = (hash: string) => create({ deviceId, secretHash: hash.repeat(64) });
        for (const hash of ["a", "b", "c"]) await ask(hash);
        expect(warn).not.toHaveBeenCalled();

        for (const hash of ["d", "e", "f"]) {
          await expect(ask(hash)).rejects.toMatchObject({
            status: 429,
            error: "too_many_pending",
          });
        }
        expect(warn.mock.calls).toEqual([
          [`Refused an enrollment: device ${JSON.stringify(deviceId)} already has 3 pending`],
        ]);

        vi.advanceTimersByTime(60 * 60 * 1000);
        await rejection(ask("d"), 429);
        expect(warn).toHaveBeenCalledTimes(2);
      } finally {
        vi.useRealTimers();
      }
    });
  });

  describe("an expired enrollment while the login provider cannot be reached", () => {
    it("answers its poll 404, and a pending one with the error", async () => {
      vi.resetModules();
      // A module loaded again has not discovered the provider yet
      const { Issuer: FreshIssuer } = await import("openid-client");
      const discover = vi
        .spyOn(FreshIssuer, "discover")
        .mockRejectedValue(new Error("provider unreachable"));
      vi.spyOn(Issuer, "discover").mockRejectedValue(new Error("provider unreachable"));
      const fresh = await import("../src/enrollments");
      try {
        await enrol();
        const pollRequest = () => bodyRequest({ deviceId: DEVICE_ID, secret: SECRET });
        await expect(call(fresh.Poll, pollRequest())).rejects.toThrow("provider unreachable");

        await testPrisma.deviceEnrollment.updateMany({
          where: { deviceId: DEVICE_ID },
          data: { expiresAt: new Date(Date.now() - 1000) },
        });
        await rejection(call(fresh.Poll, pollRequest()), 404);
        expect(
          await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
        ).toBe(0);
        discover.mockRestore();
      } finally {
        const { prisma } = await import("../src/db");
        await prisma.$disconnect();
        vi.resetModules();
      }
    });
  });

  describe("what the database does", () => {
    type Plan = {
      "Node Type": string;
      "Index Name"?: string;
      "Index Cond"?: string;
      Plans?: Plan[];
    };
    const nodes = (plan: Plan): Plan[] => [plan, ...(plan.Plans ?? []).flatMap(nodes)];

    /** The statements a call sends, and the plan of each on a table of 10000 rows. */
    const statements = async (work: (handlers: typeof import("../src/enrollments")) => Promise<unknown>) => {
      vi.resetModules();
      const seen: { query: string; params: string }[] = [];
      const { PrismaClient } = await import("@prisma/client");
      const client = new PrismaClient({ log: [{ emit: "event", level: "query" }] });
      client.$on("query", ({ query, params }) => seen.push({ query, params }));
      vi.doMock("../src/db", () => ({ prisma: client }));
      try {
        await work(await import("../src/enrollments"));
        await vi.waitFor(() => expect(seen.length).toBeGreaterThan(0));
        await new Promise(resolve => setTimeout(resolve, 50));
      } finally {
        vi.doUnmock("../src/db");
        await client.$disconnect();
        vi.resetModules();
      }
      return seen;
    };
    const plan = async (query: string, params: string) => {
      const literals = JSON.parse(params) as (string | number)[];
      const sql = query.replace(/\$(\d+)/g, (_, n) => {
        const value = literals[Number(n) - 1];
        return typeof value === "number" ? `${value}` : `'${String(value).replace(/'/g, "''")}'`;
      });
      // Whether an index can answer it, and not whether that is cheaper just now:
      // to count all rows, reading the table can be
      const [, [row]] = await testPrisma.$transaction([
        testPrisma.$executeRaw`SET LOCAL enable_seqscan = off`,
        testPrisma.$queryRawUnsafe<{ "QUERY PLAN": { Plan: Plan }[] }[]>(
          `EXPLAIN (FORMAT JSON) ${sql}`,
        ),
      ]);
      return nodes(row["QUERY PLAN"][0].Plan);
    };

    beforeEach(async () => {
      await testPrisma.deviceEnrollment.createMany({
        data: Array.from({ length: 9000 }, (_, n) => ({
          deviceId: `enrollments-test-plan-${n}`,
          secretHash: SECRET_HASH,
          userCode: `plan-${n}`,
          clientHash: `client-${n % 20}`,
          expiresAt: new Date(Date.now() + 3_600_000),
        })),
      });
      await testPrisma.$executeRawUnsafe(`VACUUM ANALYZE "DeviceEnrollment"`);
    });

    it("is one lookup by an index for a poll that finds nothing", async () => {
      const seen = await statements(({ Poll }) =>
        rejection(call(Poll, bodyRequest({ deviceId: "enrollments-test-nobody", secret: "s" })), 404),
      );

      expect(seen).toHaveLength(1);
      const used = await plan(seen[0].query, seen[0].params);
      expect(used).toMatchObject([
        {
          "Index Name": "DeviceEnrollment_deviceId_secretHash_key",
          "Index Cond": expect.stringContaining("deviceId"),
        },
      ]);
    });

    it("finds by an index what to clean up and what to count, for a new enrollment", async () => {
      const seen = await statements(({ Create }) =>
        call(Create, bodyRequest({ deviceId: DEVICE_ID, secretHash: SECRET_HASH })),
      );

      // The cleanup, the rows of the address, and all rows. The others are for
      // one device.
      const reads = seen.filter(
        ({ query }) => /"expiresAt" (<=|>)/.test(query) && !/"deviceId" =/.test(query),
      );
      expect(reads).toHaveLength(3);
      for (const { query, params } of reads) {
        const conditions = (await plan(query, params)).map(node => node["Index Cond"]);
        expect(conditions.join(), query).toContain("expiresAt");
      }
    });
  });

  describe("removing a device", () => {
    const deleteRequest = (headers: Record<string, string> = {}): Request =>
      ({
        headers,
        params: { id: DEVICE_ID },
        session: {
          id_token: unsignedJwt({
            iss: "https://accounts.google.com",
            sub: GOOGLE_ID,
            exp: Math.floor(Date.now() / 1000) + 600,
          }),
        },
      }) as unknown as Request;

    const approvedAndCollected = async () => {
      await claim({ userCode: await enrol() });
      return (await poll())._json.secretToken as string;
    };

    it("removes the device's enrollments when the owner deletes it", async () => {
      await approvedAndCollected();

      await call(Delete, deleteRequest());

      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
    });

    it("removes the device's enrollments when the device deletes itself", async () => {
      const secretToken = await approvedAndCollected();

      await call(Delete, deleteRequest({ authorization: `Bearer ${secretToken}` }));

      expect(await testPrisma.device.count({ where: { id: DEVICE_ID } })).toBe(0);
      expect(
        await testPrisma.deviceEnrollment.count({ where: { deviceId: DEVICE_ID } }),
      ).toBe(0);
    });
  });
});
