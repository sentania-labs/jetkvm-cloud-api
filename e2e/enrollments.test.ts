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

  it("answers 422 for a malformed request", async () => {
    const response = await post("/devices/enrollments", { deviceId: "e2e-enroll-2" });
    expect(response.status).toBe(422);
  });

  it("asks for a session on the routes that need one, not for a device id", async () => {
    for (const [method, path] of [
      ["GET", "/devices/enrollments"],
      ["GET", "/devices/enrollments/settings"],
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
