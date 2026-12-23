import { createHash, randomBytes } from "crypto";
import { once } from "events";
import type { Server } from "http";
import type { AddressInfo } from "net";
import { inspect } from "util";
import express from "express";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { stubGoogleLogin, testPrisma, unsignedJwt } from "./setup";

// The enrollment routes as src/index.ts wires them, over HTTP: the body parser,
// the session check, the rate limits and the headers are the real ones. Only
// what reaches outside is replaced: the login provider's check of the ID
// token, the signaling server and the scheduled release sync.
vi.mock("../src/webrtc-signaling", () => ({
  activeConnections: new Map(),
  initializeWebRTCSignaling: () => {},
}));

vi.mock("../src/release-sync", async importOriginal => ({
  ...(await importOriginal<typeof import("../src/release-sync")>()),
  scheduleReleaseSync: () => {},
}));

// A request is signed in as the user named in x-test-user
vi.mock("../src/auth", async importOriginal => {
  const { UnauthorizedError } = await import("../src/errors");
  return {
    ...(await importOriginal<typeof import("../src/auth")>()),
    authenticated: (req: express.Request, res: express.Response, next: () => void) => {
      const sub = req.headers["x-test-user"];
      if (!sub) throw new UnauthorizedError();
      req.session = { id_token: unsignedJwt({ sub }) };
      next();
    },
  };
});

const DEVICE_PREFIX = "enrollment-routes-test-";
const USER_PREFIX = "enrollment-routes-test-user-";
const MAX_SCREEN_BYTES = 64 * 1024;

const jpeg = (size: number) =>
  Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(size - 4, 7)]);

let server: Server;
let apiUrl: string;
let address = 0;

/** A device asks to be enrolled; each call comes from an address of its own. */
function enrol(deviceId: string, screen?: Buffer) {
  return fetch(`${apiUrl}/devices/enrollments`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-real-ip": `192.0.2.${++address}` },
    body: JSON.stringify({
      deviceId,
      secretHash: createHash("sha256").update(deviceId).digest("hex"),
      screen: screen?.toString("base64"),
    }),
  });
}

function as(user: string, method: string, path: string, body?: object) {
  return fetch(`${apiUrl}/devices/enrollments/${path}`, {
    method,
    headers: { "content-type": "application/json", "x-test-user": USER_PREFIX + user },
    body: body && JSON.stringify(body),
  });
}

beforeAll(async () => {
  vi.stubEnv("PORT", "0");
  vi.stubEnv("COOKIE_SECRET", "enrollment-routes-test-cookie-secret");
  // The settings the API does not start without; no request here reaches them
  vi.stubEnv("API_HOSTNAME", "https://api.example.test");
  vi.stubEnv("APP_HOSTNAME", "https://app.example.test");
  stubGoogleLogin("enrollment-routes-test-client", "enrollment-routes-test-secret");
  vi.stubEnv("REAL_IP_HEADER", "x-real-ip");

  const listen = vi.spyOn(express.application, "listen");
  await import("../src/index");
  server = listen.mock.results[0].value as Server;
  if (!server.listening) await once(server, "listening");
  apiUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  await testPrisma.deviceEnrollment.deleteMany({
    where: { deviceId: { startsWith: DEVICE_PREFIX } },
  });
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
  const { prisma } = await import("../src/db");
  await prisma.$disconnect();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("enrollment routes", () => {
  it("takes the largest screen image within the JSON body limit, with the longest device id", async () => {
    const deviceId = DEVICE_PREFIX.padEnd(128, "d");

    const created = await enrol(deviceId, jpeg(MAX_SCREEN_BYTES));

    expect(created.status).toBe(201);
    const row = await testPrisma.deviceEnrollment.findFirstOrThrow({ where: { deviceId } });
    expect(row.screen!.length).toBe(MAX_SCREEN_BYTES);
  });

  it("answers 422 for a screen image one byte too large", async () => {
    const created = await enrol(`${DEVICE_PREFIX}large`, jpeg(MAX_SCREEN_BYTES + 1));

    expect(created.status).toBe(422);
    expect((await created.json()).name).toBe("UnprocessableEntityError");
  });

  describe("a body the JSON parser refuses", () => {
    // What express.json() takes by default; the create route does not get more
    const JSON_LIMIT = 100 * 1024;
    /** A JSON body of exactly `size` bytes, valid but for what the route asks. */
    const bodyOf = (size: number) => {
      const empty = JSON.stringify({ deviceId: "d", pad: "" });
      return JSON.stringify({ deviceId: "d", pad: "p".repeat(size - empty.length) });
    };
    const send = (path: string, body: string) =>
      fetch(`${apiUrl}/devices/enrollments${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-real-ip": `192.0.2.${++address}` },
        body,
      });

    it.each([
      ["the create route", ""],
      ["another JSON route", "/poll"],
    ])("%s takes a body of 100 KiB and refuses one a byte longer", async (_, path) => {
      // Parsed, and then refused for what is missing in it
      const within = await send(path, bodyOf(JSON_LIMIT));
      expect(within.status).toBe(422);

      const over = await send(path, bodyOf(JSON_LIMIT + 1));
      expect(over.ok).toBe(false);
      expect((await over.json()).name).toBe("PayloadTooLargeError");
    });

    it("refuses an enrollment whose body is over the limit and stores nothing", async () => {
      const deviceId = `${DEVICE_PREFIX}oversized`;
      const created = await send(
        "",
        JSON.stringify({
          deviceId,
          secretHash: createHash("sha256").update(deviceId).digest("hex"),
          screen: jpeg(MAX_SCREEN_BYTES).toString("base64"),
          pad: "p".repeat(JSON_LIMIT),
        }),
      );

      expect((await created.json()).name).toBe("PayloadTooLargeError");
      expect(await testPrisma.deviceEnrollment.count({ where: { deviceId } })).toBe(0);
    });

    it.each([
      // The parser's message quotes what is around a token it did not expect
      ["a token out of place before the image", (screen: string) => `{"screen":x"${screen}"}`],
      ["a token out of place after the image", (screen: string) => `{"screen":"${screen}"x}`],
      ["a body cut off inside the image", (screen: string) => `{"deviceId":"d","screen":"${screen}`],
    ])("logs nothing of the screen image for %s", async (_, malformed) => {
      const screen = Buffer.concat([jpeg(4), randomBytes(3000)]).toString("base64");
      const logged: string[] = [];
      const spies = (["error", "warn", "log", "info", "debug"] as const).map(level =>
        vi.spyOn(console, level).mockImplementation((...args: unknown[]) => {
          logged.push(args.map(arg => inspect(arg, { depth: 8 })).join(" "));
        }),
      );
      let response: globalThis.Response;
      try {
        response = await send("", malformed(screen));
      } finally {
        spies.forEach(spy => spy.mockRestore());
      }

      expect(response.ok).toBe(false);
      // The failure is still logged, as a parse error
      const log = logged.join("\n");
      expect(log).toContain("entity.parse.failed");
      // No piece of the image, however short
      const pieces = Array.from({ length: screen.length - 5 }, (_, at) => screen.slice(at, at + 6));
      expect(pieces.filter(piece => log.includes(piece))).toEqual([]);
    });
  });

  it("serves the screen image to a signed-in user as an image and nothing else", async () => {
    const image = jpeg(3000);
    const { userCode } = await (await enrol(`${DEVICE_PREFIX}seen`, image)).json();

    const found = await as("viewer", "GET", `lookup?userCode=${userCode}`);
    expect(found.status).toBe(200);
    expect(await found.json()).toMatchObject({
      deviceId: `${DEVICE_PREFIX}seen`,
      hasScreen: true,
    });

    const served = await as("viewer", "GET", `screen?userCode=${userCode}`);
    expect(served.status).toBe(200);
    expect(served.headers.get("content-type")).toBe("image/jpeg");
    expect(served.headers.get("content-length")).toBe(String(image.length));
    expect(served.headers.get("cache-control")).toBe("no-store");
    expect(served.headers.get("x-content-type-options")).toBe("nosniff");
    expect(served.headers.get("content-disposition")).toBe("inline");
    expect(Buffer.from(await served.arrayBuffer()).equals(image)).toBe(true);
  });

  it.each(["lookup", "screen"])("GET %s answers 401 without a session", async path => {
    const response = await fetch(
      `${apiUrl}/devices/enrollments/${path}?userCode=BCDF-GHJK`,
    );

    expect(response.status).toBe(401);
  });

  it.each(["lookup", "screen"])(
    "GET %s is not taken for a device id",
    async path => {
      // /devices/:id would answer 404 "Device not found"
      const response = await as("router", "GET", `${path}?userCode=BCDF-GHJK`);

      expect(response.status).toBe(404);
      expect((await response.json()).message).toBe("Enrollment not found");
    },
  );

  it("counts lookup and screen toward the budget claim and reject share, per user", async () => {
    await testPrisma.user.create({ data: { googleId: `${USER_PREFIX}guesser` } });
    try {
      const guess = { userCode: "BCDF-GHJK" };
      const statuses: number[] = [];
      for (const [method, path, body] of [
        ["GET", "lookup?userCode=BCDF-GHJK"],
        ["GET", "screen?userCode=BCDF-GHJK"],
        ["POST", "claim", guess],
        ["POST", "reject", guess],
        ["GET", "lookup?userCode=BCDF-GHJK"],
        ["GET", "screen?userCode=BCDF-GHJK"],
        ["GET", "lookup?userCode=BCDF-GHJK"],
        ["GET", "screen?userCode=BCDF-GHJK"],
        ["GET", "lookup?userCode=BCDF-GHJK"],
        ["GET", "screen?userCode=BCDF-GHJK"],
      ] as [string, string, object?][]) {
        statuses.push((await as("guesser", method, path, body)).status);
      }
      // 10 guesses a minute, whichever way they are made
      expect(statuses).toEqual(Array(10).fill(404));

      for (const path of ["lookup", "screen"]) {
        const limited = await as("guesser", "GET", `${path}?userCode=BCDF-GHJK`);
        expect(limited.status, path).toBe(429);
        expect(limited.headers.get("retry-after"), path).toMatch(/^\d+$/);
      }
      expect((await as("guesser", "POST", "claim", guess)).status).toBe(429);

      // Another user has a budget of their own
      expect((await as("other", "GET", "lookup?userCode=BCDF-GHJK")).status).toBe(404);
    } finally {
      await testPrisma.user.deleteMany({ where: { googleId: { startsWith: USER_PREFIX } } });
    }
  });
});
