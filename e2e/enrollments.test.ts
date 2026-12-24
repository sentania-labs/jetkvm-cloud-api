import { spawnSync } from "node:child_process";
import { beforeEach, describe, expect, inject, it } from "vitest";
import { api, db, sha256 } from "./helpers";

beforeEach(async () => {
  await db.deviceEnrollment.deleteMany({
    where: { deviceId: { startsWith: "e2e-enroll-" } },
  });
});

function post(path: string, body: object, address = "192.0.2.10") {
  return api(path, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": address },
    body: JSON.stringify(body),
  });
}

describe("device enrollment", () => {
  it("answers a device that asks to be enrolled and polls with its secret", async () => {
    const created = await post("/devices/enrollments", {
      deviceId: "e2e-enroll-1",
      secretHash: sha256(Buffer.from("secret-1")),
    });
    expect(created.status).toBe(201);
    expect(await created.json()).toMatchObject({
      userCode: expect.stringMatching(
        /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/,
      ),
      interval: 5,
    });

    const pending = await post("/devices/enrollments/poll", {
      deviceId: "e2e-enroll-1",
      secret: "secret-1",
    });
    expect(pending.status).toBe(200);
    expect(await pending.json()).toEqual({ status: "pending" });

    const wrong = await post("/devices/enrollments/poll", {
      deviceId: "e2e-enroll-1",
      secret: "secret-2",
    });
    expect(wrong.status).toBe(404);
  });

  it("gives an enrollment the lifetime set in ENROLLMENT_TTL_SECONDS", async () => {
    const seconds = inject("enrollmentTtlSeconds");

    const created = await post("/devices/enrollments", {
      deviceId: "e2e-enroll-4",
      secretHash: sha256(Buffer.from("secret-4")),
    });

    const { expiresAt } = await created.json();
    const expiresIn = new Date(expiresAt).getTime() - Date.now();
    expect(expiresIn).toBeGreaterThan((seconds - 30) * 1000);
    expect(expiresIn).toBeLessThanOrEqual(seconds * 1000 + 1000);
  });

  it.each(["59", "86401", "15m"])(
    "does not start with ENROLLMENT_TTL_SECONDS=%s",
    value => {
      const run = spawnSync(process.execPath, ["dist/index.js"], {
        env: {
          PATH: process.env.PATH,
          DOTENV_CONFIG_PATH: "/dev/null",
          NODE_ENV: "production",
          // Any free port, should it start after all
          PORT: "0",
          DATABASE_URL: inject("databaseUrl"),
          COOKIE_SECRET: inject("cookieSecret"),
          ENROLLMENT_TTL_SECONDS: value,
        },
        encoding: "utf8",
        timeout: 10_000,
      });

      expect(run.status).toBe(1);
      expect(run.stderr).toContain(
        `ENROLLMENT_TTL_SECONDS must be a whole number of seconds from 60 to 86400, got "${value}"`,
      );
    },
  );

  it("stores the screen image a device sends, up to 64 KiB", async () => {
    const image = Buffer.concat([
      Buffer.from([0xff, 0xd8, 0xff, 0xe0]),
      Buffer.alloc(64 * 1024 - 4, 7),
    ]);

    const created = await post("/devices/enrollments", {
      deviceId: "e2e-enroll-5",
      secretHash: sha256(Buffer.from("secret-5")),
      screen: image.toString("base64"),
    });

    expect(created.status).toBe(201);
    const row = await db.deviceEnrollment.findFirstOrThrow({
      where: { deviceId: "e2e-enroll-5" },
    });
    expect(Buffer.from(row.screen!).equals(image)).toBe(true);
  });

  it.each([
    ["larger than 64 KiB", Buffer.concat([Buffer.from([0xff, 0xd8, 0xff]), Buffer.alloc(64 * 1024)])],
    ["not a JPEG", Buffer.from("<html><script>alert(1)</script></html>")],
  ])("answers 422 for a screen image that is %s", async (_label, image) => {
    const created = await post("/devices/enrollments", {
      deviceId: "e2e-enroll-6",
      secretHash: sha256(Buffer.from("secret-6")),
      screen: image.toString("base64"),
    });

    expect(created.status).toBe(422);
    expect(await db.deviceEnrollment.count({ where: { deviceId: "e2e-enroll-6" } })).toBe(0);
  });

  describe("a device that withdraws its enrollment", () => {
    const image = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(100, 7)]);
    // Each from an address of its own: an address may ask 10 times a minute
    let address = 100;
    const enrol = (deviceId: string, secret: string) =>
      post(
        "/devices/enrollments",
        {
          deviceId,
          secretHash: sha256(Buffer.from(secret)),
          screen: image.toString("base64"),
        },
        `192.0.2.${++address}`,
      );
    const cancel = (deviceId: string, secret: string, address?: string) =>
      post("/devices/enrollments/cancel", { deviceId, secret }, address);
    const rows = (deviceId: string) =>
      db.deviceEnrollment.findMany({ where: { deviceId }, orderBy: { id: "asc" } });

    it("answers 204 and removes the enrollment with its image, and only that one", async () => {
      const deviceId = "e2e-enroll-cancel-1";
      expect((await enrol(deviceId, "secret-a")).status).toBe(201);
      expect((await enrol(deviceId, "secret-b")).status).toBe(201);
      expect((await enrol("e2e-enroll-cancel-2", "secret-a")).status).toBe(201);

      const cancelled = await cancel(deviceId, "secret-a");

      expect(cancelled.status).toBe(204);
      expect(await cancelled.text()).toBe("");
      // Its code is in no row any more, so there is nothing to look up, see, claim or list
      expect((await rows(deviceId)).map(r => r.secretHash)).toEqual([
        sha256(Buffer.from("secret-b")),
      ]);
      expect(await rows("e2e-enroll-cancel-2")).toHaveLength(1);

      const gone = await post("/devices/enrollments/poll", { deviceId, secret: "secret-a" });
      expect(gone.status).toBe(404);
      const other = await post("/devices/enrollments/poll", { deviceId, secret: "secret-b" });
      expect(await other.json()).toEqual({ status: "pending" });
      expect((await cancel(deviceId, "secret-a")).status).toBe(404);
    });

    it("answers 204 for a rejected enrollment and 409 for an approved one, which it keeps", async () => {
      const deviceId = "e2e-enroll-cancel-3";
      await enrol(deviceId, "secret-a");
      await enrol(deviceId, "secret-b");
      // As reject and claim leave the rows; both need a session, which no e2e request has
      await db.deviceEnrollment.updateMany({
        where: { deviceId, secretHash: sha256(Buffer.from("secret-a")) },
        data: { status: "rejected", screen: null },
      });
      await db.deviceEnrollment.updateMany({
        where: { deviceId, secretHash: sha256(Buffer.from("secret-b")) },
        data: { status: "approved", screen: null },
      });

      expect((await cancel(deviceId, "secret-a")).status).toBe(204);
      const approved = await cancel(deviceId, "secret-b");

      expect(approved.status).toBe(409);
      expect(await approved.json()).toEqual({
        name: "ConflictError",
        message: "Enrollment already approved",
      });
      expect((await rows(deviceId)).map(r => r.status)).toEqual(["approved"]);
    });

    it("answers the same 404 for an unknown device, a wrong secret and an expired enrollment", async () => {
      const deviceId = "e2e-enroll-cancel-4";
      await enrol(deviceId, "secret-a");

      const unknown = await cancel("e2e-enroll-cancel-nobody", "secret-a");
      const wrong = await cancel(deviceId, "secret-b");
      expect(await rows(deviceId)).toHaveLength(1);
      await db.deviceEnrollment.updateMany({
        where: { deviceId },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      const expired = await cancel(deviceId, "secret-a");

      const answers = [];
      for (const response of [unknown, wrong, expired]) {
        answers.push([response.status, await response.text()]);
      }
      expect(answers[0]).toEqual([
        404,
        JSON.stringify({ name: "NotFoundError", message: "Enrollment not found" }),
      ]);
      expect(answers[1]).toEqual(answers[0]);
      expect(answers[2]).toEqual(answers[0]);
    });

    it("answers 422 for a malformed request", async () => {
      const response = await post("/devices/enrollments/cancel", {
        deviceId: "e2e-enroll-cancel-5",
      });
      expect(response.status).toBe(422);
    });

    it("limits requests per client address, apart from its polls", async () => {
      const deviceId = "e2e-enroll-cancel-6";
      const from = "192.0.2.30";
      await enrol(deviceId, "secret-a");

      // 60 a minute are allowed for an address; the 61st is not
      for (let i = 0; i < 60; i++) {
        expect((await cancel(deviceId, "wrong", from)).status).toBe(404);
      }
      const limited = await cancel(deviceId, "secret-a", from);
      expect(limited.status).toBe(429);
      expect(limited.headers.get("retry-after")).toMatch(/^\d+$/);
      expect(await rows(deviceId)).toHaveLength(1);

      // The address can still poll, and another address can cancel
      const poll = await post(
        "/devices/enrollments/poll",
        { deviceId, secret: "secret-a" },
        from,
      );
      expect(poll.status).toBe(200);
      expect((await cancel(deviceId, "secret-a", "192.0.2.31")).status).toBe(204);
    });
  });

  it("answers 422 for a malformed request", async () => {
    const response = await post("/devices/enrollments", { deviceId: "e2e-enroll-2" });
    expect(response.status).toBe(422);
  });

  it("asks for a session on the routes that need one, not for a device id", async () => {
    for (const [method, path] of [
      ["GET", "/devices/enrollments"],
      ["GET", "/devices/enrollments/settings"],
      ["GET", "/devices/enrollments/lookup?userCode=BCDF-GHJK"],
      ["GET", "/devices/enrollments/screen?userCode=BCDF-GHJK"],
      ["POST", "/devices/enrollments/claim"],
      ["POST", "/devices/enrollments/reject"],
    ]) {
      expect((await api(path, { method })).status, `${method} ${path}`).toBe(401);
    }
  });

  it("limits requests per client address, as the proxy reports it", async () => {
    const poll = (address: string) =>
      post(
        "/devices/enrollments/poll",
        { deviceId: "e2e-enroll-3", secret: "s" },
        address,
      );

    // 60 polls a minute are allowed for an address; the 61st is not
    for (let i = 0; i < 60; i++) expect((await poll("192.0.2.20")).status).toBe(404);
    const limited = await poll("192.0.2.20");
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toMatch(/^\d+$/);

    expect((await poll("192.0.2.21")).status).toBe(404);
  });
});
