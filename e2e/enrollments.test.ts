import { afterAll, beforeEach, describe, expect, inject, it } from "vitest";
import {
  api,
  db,
  ownApiEnv,
  sessionCookie,
  sha256,
  signIn,
  unsignedIdToken,
} from "./helpers";
import { spawnApi } from "./support";

// The APIs that a test starts to see them stop, should one start after all
const started: { server: { kill(): void } }[] = [];
afterAll(() => started.forEach(own => own.server.kill()));

beforeEach(async () => {
  await db.deviceEnrollment.deleteMany({
    where: { deviceId: { startsWith: "e2e-enroll-" } },
  });
  await db.user.deleteMany({ where: { googleId: { startsWith: "e2e-enroll-" } } });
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
    async value => {
      // An API of its own, with the run's settings and this lifetime
      const own = await spawnApi(ownApiEnv({ ENROLLMENT_TTL_SECONDS: value }));
      started.push(own);

      expect(await own.exited).toBe(1);
      expect(own.output()).toContain(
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

  it("answers lookup and screen for a session of the login provider, and for no other", async () => {
    const image = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(60, 7)]);
    const created = await post("/devices/enrollments", {
      deviceId: "e2e-enroll-7",
      secretHash: sha256(Buffer.from("secret-7")),
      screen: image.toString("base64"),
    });
    const { userCode } = await created.json();
    const get = (path: string, cookie: string) =>
      api(`/devices/enrollments/${path}?userCode=${userCode}`, { headers: { cookie } });

    // A session whose ID token the provider did not sign
    const forged = sessionCookie({ id_token: unsignedIdToken({ sub: "e2e-enroll-user" }) });
    expect((await get("lookup", forged)).status).toBe(401);
    expect((await get("screen", forged)).status).toBe(401);

    const { cookie } = await signIn({ sub: "e2e-enroll-user", email: "enroll@e2e.test" });

    const lookup = await get("lookup", cookie);
    expect(lookup.status).toBe(200);
    expect(await lookup.json()).toMatchObject({ deviceId: "e2e-enroll-7", hasScreen: true });

    const screen = await get("screen", cookie);
    expect(screen.status).toBe(200);
    expect(screen.headers.get("content-type")).toBe("image/jpeg");
    expect(Buffer.from(await screen.arrayBuffer()).equals(image)).toBe(true);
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
