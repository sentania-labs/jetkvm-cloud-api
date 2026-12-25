import { createHash } from "crypto";
import { once } from "events";
import { mkdtempSync, rmSync, writeFileSync } from "fs";
import * as https from "https";
import type { Server } from "http";
import { createRequire } from "module";
import type { AddressInfo } from "net";
import { tmpdir } from "os";
import path from "path";
import { inspect } from "util";
import express from "express";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { certificate, FakeKvm } from "./fake-kvm";
import { stubGoogleLogin, testPrisma, unsignedJwt } from "./setup";

// The routes as src/index.ts wires them, over HTTP, against fake KVMs. As in
// enrollment-routes.test.ts, only the login check, the signaling server and
// the release sync are replaced.
vi.mock("../src/webrtc-signaling", () => ({
  activeConnections: new Map(),
  initializeWebRTCSignaling: () => {},
}));
vi.mock("../src/release-sync", async importOriginal => ({
  ...(await importOriginal<typeof import("../src/release-sync")>()),
  scheduleReleaseSync: () => {},
}));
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

const { routes, calls } = createRequire(import.meta.url)("./kvm-network.cjs") as {
  routes: Map<string, number>;
  calls: string[];
};

const PREFIX = "pairings-test-";
const OWNER = `${PREFIX}owner`;
const APP_URL = "https://app.example.test";
const API_URL = "https://api.example.test";

let server: Server;
let apiUrl: string;
let ca: { key: string; cert: string };
const dir = mkdtempSync(path.join(tmpdir(), "cloud-api-pairings-"));
const kvms: FakeKvm[] = [];

/** A KVM at an address of its own, unless one is given. */
let lastAddress = 0;
async function kvmAt(
  setup: Partial<FakeKvm> = {},
  { address = `192.0.2.${++lastAddress}`, port = 80, tls = false } = {},
) {
  const kvm = new FakeKvm(`${PREFIX}${address}`, () => apiUrl, tls ? ca : undefined);
  Object.assign(kvm, setup);
  kvms.push(kvm);
  routes.set(`${address}:${port}`, await kvm.listen());
  return { kvm, address };
}

function post(path: string, body: unknown, user: string | null = OWNER) {
  return fetch(`${apiUrl}/devices/pairings${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(user && { "x-test-user": user }),
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}
const probe = (addresses: unknown, user?: string) => post("/probe", { addresses }, user);
const complete = (body: object, user?: string) => post("/complete", body, user);

/** A user of its own, for a test that uses up a limit or counts calls. */
let users = 0;
async function newUser() {
  const googleId = `${PREFIX}user-${++users}`;
  await testPrisma.user.create({ data: { googleId } });
  return googleId;
}

beforeAll(async () => {
  ca = certificate(true);
  writeFileSync(path.join(dir, "ca.pem"), ca.cert);
  vi.stubEnv("PORT", "0");
  vi.stubEnv("COOKIE_SECRET", "pairings-test-cookie-secret");
  vi.stubEnv("API_HOSTNAME", API_URL);
  vi.stubEnv("APP_HOSTNAME", APP_URL);
  vi.stubEnv("REAL_IP_HEADER", "x-real-ip");
  vi.stubEnv("ENROLLMENT_BY_ADDRESS", "true");
  vi.stubEnv("ENROLLMENT_ADDRESS_ALLOW", "192.0.2.0/24,127.0.0.0/8");
  vi.stubEnv("ENROLLMENT_PUBLIC_API_URL", `${API_URL}/`);
  vi.stubEnv("ENROLLMENT_PUBLIC_APP_URL", APP_URL);
  vi.stubEnv("ENROLLMENT_CA_FILE", path.join(dir, "ca.pem"));
  stubGoogleLogin("pairings-test-client", "pairings-test-secret");

  const listen = vi.spyOn(express.application, "listen");
  await import("../src/index");
  server = listen.mock.results[0].value as Server;
  if (!server.listening) await once(server, "listening");
  apiUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  await testPrisma.user.create({ data: { googleId: OWNER } });
});

afterEach(async () => {
  kvms.splice(0).forEach(kvm => kvm.close());
  routes.clear();
  calls.length = 0;
  await testPrisma.deviceEnrollment.deleteMany({
    where: { deviceId: { startsWith: PREFIX } },
  });
  await testPrisma.device.deleteMany({ where: { id: { startsWith: PREFIX } } });
});

afterAll(async () => {
  await testPrisma.user.deleteMany({ where: { googleId: { startsWith: PREFIX } } });
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
  const { prisma } = await import("../src/db");
  await prisma.$disconnect();
  rmSync(dir, { recursive: true });
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const nothingKnown = { authMode: null, adopted: null, pending: null, isSetup: null };

it("reports byAddress in the enrollment settings", async () => {
  const response = await fetch(`${apiUrl}/devices/enrollments/settings`, {
    headers: { "x-test-user": OWNER },
  });
  expect(await response.json()).toEqual({ pendingList: false, byAddress: true });
});

it("quotes nothing of a body it cannot parse, on any route", async () => {
  const json = "application/json";
  for (const route of ["/probe", "", "/complete", "/COMPLETE/"]) {
    for (const [body, type] of [
      // The parser's message has what is around the word
      ['{"password":hunter2}', json],
      ['{"setLocalPassword":"x"hunter2', json],
      ["hunter2", json],
      [`{"password":"${"hunter2".repeat(20_000)}"}`, json],
      ["{}", `${json}; charset=hunter2`],
    ]) {
      const response = await fetch(`${apiUrl}/devices/pairings${route}`, {
        method: "POST",
        headers: { "content-type": type, "x-test-user": OWNER },
        body,
      });
      const text = await response.text();
      expect(text).not.toMatch(/hunter/i);
      expect([response.status, JSON.parse(text).message]).toEqual([
        422,
        "Malformed body",
      ]);
    }
  }
});

it("needs a session on each route", async () => {
  for (const route of ["/probe", "", "/complete"]) {
    expect((await post(route, { address: "192.0.2.1" }, null)).status).toBe(401);
  }
  expect(calls).toEqual([]);
});

describe("probe", () => {
  it("tells what is at each address, and why it cannot be paired", async () => {
    const open = await kvmAt();
    const locked = await kvmAt({ authMode: "password" });
    const fresh = await kvmAt({ authMode: "" });
    const adopted = await kvmAt({ adopted: true, pending: true });
    const pending = await kvmAt({ pending: true });
    const old = await kvmAt({
      on: {
        "/cloud/pairing": (_req, res) => res.writeHead(404).end("404 page not found"),
      },
    });

    const response = await probe([
      `${open.address}-${old.address}`,
      "192.0.2.200",
      "203.0.113.1",
      "127.0.0.1",
      // Named twice, answered once
      open.address,
    ]);

    expect(response.status).toBe(200);
    const kvm = {
      reachable: true,
      supported: true,
      adopted: false,
      pending: false,
      isSetup: true,
    };
    const none = { reachable: false, supported: false, ...nothingKnown };
    expect(await response.json()).toEqual([
      { address: open.address, ...kvm, authMode: "noPassword" },
      { address: locked.address, ...kvm, authMode: "password" },
      { address: fresh.address, ...kvm, authMode: "", isSetup: false },
      {
        address: adopted.address,
        ...kvm,
        authMode: "noPassword",
        adopted: true,
        pending: true,
        reason: "adopted",
      },
      {
        address: pending.address,
        ...kvm,
        authMode: "noPassword",
        pending: true,
        reason: "pending",
      },
      {
        address: old.address,
        reachable: true,
        supported: false,
        ...nothingKnown,
        isSetup: true,
        reason: "unsupported",
      },
      { address: "192.0.2.200", ...none, reason: "unreachable" },
      { address: "203.0.113.1", ...none, reason: "not_allowed" },
      { address: "127.0.0.1", ...none, reason: "not_allowed" },
    ]);
    // Only the ports of the settings, and nothing outside the list. Loopback
    // is in the list and refused all the same.
    expect(calls.filter(call => call.startsWith("203."))).toEqual([]);
    expect(new Set(calls.map(call => call.split(":")[1]))).toEqual(
      new Set(["80", "443"]),
    );
    expect(open.kvm.requests).toEqual([
      { method: "GET", url: "/device/status", body: undefined },
      { method: "GET", url: "/cloud/pairing", body: undefined },
    ]);
  });

  it("tells a closed port, another service and a hostile one apart in nothing", async () => {
    const elsewhere = await kvmAt({}, { address: "203.0.113.7" });
    const status = (handler: FakeKvm["on"][string]) =>
      kvmAt({ on: { "/device/status": handler } });
    const trickle: NodeJS.Timeout[] = [];
    const services = {
      redirect: await status((_req, res) =>
        res.writeHead(302, { location: "http://203.0.113.7/device/status" }).end(),
      ),
      "redirect with an answer": await status((_req, res) =>
        res.writeHead(307, { location: "http://203.0.113.7/" }).end('{"isSetup":true}'),
      ),
      "another service": await status((_req, res) => res.end("<h1>router admin</h1>")),
      "wrong types": await status((_req, res) => res.end('{"isSetup":"yes"}')),
      "too large": await status((_req, res) => {
        res.end(JSON.stringify({ isSetup: true, pad: "p".repeat(17 * 1024) }));
      }),
      "too large headers": await status((_req, res) => {
        res.setHeader("x-pad", "p".repeat(9 * 1024));
        res.end('{"isSetup":true}');
      }),
      silent: await status(() => {}),
      "never done": await status((_req, res) => {
        res.write('{"isSetup":true');
        trickle.push(setInterval(() => res.write(" "), 200));
      }),
    };
    const started = Date.now();
    let response: globalThis.Response;
    let took: number;
    try {
      response = await probe(Object.values(services).map(service => service.address));
      took = Date.now() - started;
    } finally {
      trickle.forEach(clearInterval);
    }

    expect(await response.json()).toEqual(
      Object.values(services).map(({ address }) => ({
        address,
        reachable: false,
        supported: false,
        ...nothingKnown,
        reason: "unreachable",
      })),
    );
    expect(took).toBeGreaterThanOrEqual(2990);
    expect(took).toBeLessThan(5000);
    // One look each, and no redirect followed
    for (const { kvm } of Object.values(services)) expect(kvm.requests).toHaveLength(1);
    expect(elsewhere.kvm.requests).toEqual([]);
    expect(calls.filter(call => call.startsWith("203."))).toEqual([]);

    // A port that refuses at once takes as long
    const closed = Date.now();
    await probe(["192.0.2.201"]);
    expect(Date.now() - closed).toBeGreaterThanOrEqual(2990);
  });

  it("keeps its deadline when the clock is set back", { timeout: 10_000 }, async () => {
    const { address } = await kvmAt({
      on: {
        "/device/status": (_req, res) => {
          const now = Date.now.bind(Date);
          vi.spyOn(Date, "now").mockImplementation(() => now() - 60_000);
          res.end('{"isSetup":true}');
        },
        "/cloud/pairing": () => {},
      },
    });
    const started = performance.now();
    try {
      const [found] = await (await probe([address], await newUser())).json();
      expect(found.reason).toBe("unreachable");
    } finally {
      vi.mocked(Date.now).mockRestore();
    }
    expect(performance.now() - started).toBeLessThan(5000);
  });

  it("passes on the fields it knows and nothing else of an answer", async () => {
    const { address } = await kvmAt({
      on: {
        "/device/status": (_req, res) => res.end('{"isSetup":true,"secret":"s3cret"}'),
        "/cloud/pairing": (_req, res) =>
          res.end(
            '{"supported":true,"authMode":"password","adopted":false,"pending":false,"address":"x","reason":"s3cret","secret":"s3cret"}',
          ),
      },
    });
    const text = await (await probe([address])).text();
    expect(text).not.toContain("s3cret");
    expect(JSON.parse(text)).toEqual([
      {
        address,
        reachable: true,
        supported: true,
        authMode: "password",
        adopted: false,
        pending: false,
        isSetup: true,
      },
    ]);
  });

  it("calls a KVM that serves TLS on 443, with a certificate nobody can verify", async () => {
    const { kvm, address } = await kvmAt();
    const { kvm: secure } = await kvmAt(
      { authMode: "password" },
      { address, port: 443, tls: true },
    );

    const [found] = await (await probe([address])).json();
    expect(found).toMatchObject({ reachable: true, authMode: "password" });

    // What follows goes over TLS alone
    const paired = await complete({ address, password: secure.password });
    expect(paired.status).toBe(200);
    expect(secure.asked("/cloud/pairing/complete")).toHaveLength(1);
    expect(kvm.asked("/cloud/pairing/complete")).toHaveLength(0);

    // Every other request of this process still verifies certificates
    const port = routes.get(`${address}:443`);
    await expect(
      new Promise((resolve, reject) =>
        https.get(`https://127.0.0.1:${port}/device/status`, resolve).on("error", reject),
      ),
    ).rejects.toThrow(/self-signed/);
  });

  it.each([
    ["nothing", undefined],
    ["an empty list", []],
    ["a string", "192.0.2.1"],
    ["a name", ["localhost"]],
    ["a number", [3221225985]],
    ["a decimal address", ["3221225985"]],
    ["a mapped address", ["::ffff:192.0.2.1"]],
    ["a URL", ["http://192.0.2.1/"]],
    ["a long string", ["1".repeat(50_000)]],
    ["more than 256 in a CIDR", ["192.0.2.0/23"]],
    ["all of IPv6", ["::/0"]],
    ["more than 256 in all", ["192.0.2.0/24", "198.51.100.1"]],
    ["more than 256 entries", Array(257).fill("192.0.2.1")],
  ])("answers 422 for %s, at once and without a call", async (_, addresses) => {
    const started = Date.now();
    expect((await probe(addresses)).status).toBe(422);
    expect(Date.now() - started).toBeLessThan(1000);
    expect(calls).toEqual([]);
  });

  it("calls 8 addresses at a time for all users, one probe for each user", async () => {
    let open = 0;
    let most = 0;
    const slow = await kvmAt({
      on: {
        "/device/status": (_req, res) => {
          most = Math.max(most, ++open);
          setTimeout(() => {
            open--;
            res.end('{"isSetup":true}');
          }, 100);
        },
      },
    });
    const port = routes.get(`${slow.address}:80`)!;
    for (let i = 100; i < 148; i++) routes.set(`192.0.2.${i}:80`, port);
    const [one, two] = [await newUser(), await newUser()];

    const first = probe(["192.0.2.100-192.0.2.123"], one);
    const second = probe(["192.0.2.124-192.0.2.147"], two);
    await vi.waitFor(() => expect(open).toBe(8));
    const again = await probe(["192.0.2.100"], one);

    expect(again.status).toBe(429);
    expect((await again.json()).error).toBe("busy");
    for (const response of [await first, await second]) {
      const answers: { reachable: boolean }[] = await response.json();
      expect(answers.filter(answer => answer.reachable)).toHaveLength(24);
    }
    expect(most).toBe(8);
    // And the user can probe again
    expect((await probe(["203.0.113.1"], one)).status).toBe(200);
  });

  it("lets another user's one address in while a user probes many", async () => {
    const [one, two] = [await newUser(), await newUser()];
    const { kvm, address } = await kvmAt({ on: { "/device/status": () => {} } });
    const port = routes.get(`${address}:80`)!;
    for (let i = 100; i < 200; i++) routes.set(`192.0.2.${i}:80`, port);
    const quick = await kvmAt();

    const leave = new AbortController();
    const many = fetch(`${apiUrl}/devices/pairings/probe`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-test-user": one },
      body: JSON.stringify({ addresses: ["192.0.2.100-192.0.2.199"] }),
      signal: leave.signal,
    }).catch(() => {});
    await vi.waitFor(() => expect(kvm.requests).toHaveLength(8));
    const started = performance.now();
    const [found] = await (await probe([quick.address], two)).json();
    const took = performance.now() - started;
    leave.abort();
    await many;

    expect(found).toMatchObject({ supported: true });
    // The first 8 silent addresses take 3 seconds, all 100 take 39
    expect(took).toBeLessThan(5000);
  });

  it("stops when the user goes away", async () => {
    const user = await newUser();
    const { kvm, address } = await kvmAt({ on: { "/device/status": () => {} } });
    const port = routes.get(`${address}:80`)!;
    for (let i = 100; i < 150; i++) routes.set(`192.0.2.${i}:80`, port);

    const leave = new AbortController();
    const left = fetch(`${apiUrl}/devices/pairings/probe`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-test-user": user },
      body: JSON.stringify({ addresses: ["192.0.2.100-192.0.2.149"] }),
      signal: leave.signal,
    }).catch(() => {});
    await vi.waitFor(() => expect(kvm.requests).toHaveLength(8));
    leave.abort();
    await left;

    // The 8 calls that ran are hung up on, and the user can probe again
    await vi.waitFor(() => expect(kvm.hungUp).toBe(8));
    expect((await probe(["203.0.113.1"], user)).status).toBe(200);
    expect(kvm.requests).toHaveLength(8);
  });

  it("limits a user to 1024 addresses a minute", async () => {
    const user = await newUser();
    for (let i = 0; i < 4; i++) {
      expect((await probe(["203.0.113.0/24"], user)).status).toBe(200);
    }
    const over = await probe(["203.0.113.1"], user);
    expect(over.status).toBe(429);
    expect(over.headers.get("retry-after")).toMatch(/^\d+$/);
    expect(calls).toEqual([]);
  });
});

describe("start", () => {
  it.each(["noPassword", ""] as const)(
    "asks a KVM in mode '%s' for a code",
    async authMode => {
      const { kvm, address } = await kvmAt({ authMode });
      const response = await post("", { address });
      expect(response.status).toBe(201);
      expect(await response.json()).toEqual({
        pairingId: "pairing-1",
        mode: "code",
        expiresAt: expect.stringMatching(/^\d{4}-.*Z$/),
      });
      expect(kvm.asked("/cloud/pairing/start")).toEqual([
        { method: "POST", url: "/cloud/pairing/start", body: {} },
      ]);
    },
  );

  it("starts nothing on a KVM with a password", async () => {
    const { kvm, address } = await kvmAt({ authMode: "password" });
    const response = await post("", { address });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ mode: "password" });
    expect(kvm.asked("/cloud/pairing/start")).toEqual([]);
  });

  it("refuses with a code for the UI", async () => {
    const refused = async (setup: Partial<FakeKvm>) => {
      const { address } = await kvmAt(setup);
      const response = await post("", { address });
      return [response.status, (await response.json()).error];
    };
    const start = (status: number, body: string) => ({
      on: {
        "/cloud/pairing/start": ((_req, res) =>
          res.writeHead(status).end(body)) as FakeKvm["on"][string],
      },
    });

    expect(await refused({ adopted: true, authMode: "password" })).toEqual([
      409,
      "adopted",
    ]);
    expect(await refused({ pending: true })).toEqual([409, "pending"]);
    expect(await refused(start(409, '{"error":"adopted"}'))).toEqual([409, "adopted"]);
    expect(await refused(start(409, '{"error":"s3cret"}'))).toEqual([502, "unreachable"]);
    expect(await refused(start(429, "{}"))).toEqual([429, "rate_limited"]);
    expect(await refused(start(500, "s3cret"))).toEqual([502, "unreachable"]);
    expect(
      await refused(
        start(201, '{"pairingId":"<b>s3cret</b>","expiresAt":"2030-01-01T00:00:00Z"}'),
      ),
    ).toEqual([502, "unreachable"]);
    expect(await refused(start(201, '{"pairingId":"a","expiresAt":"s3cret"}'))).toEqual([
      502,
      "unreachable",
    ]);
    const old = {
      "/cloud/pairing": ((_req, res) => res.end("<html>")) as FakeKvm["on"][string],
    };
    expect(await refused({ on: old })).toEqual([409, "unsupported"]);
  });

  it("calls nothing outside the allow list, nor an address it cannot read", async () => {
    for (const address of ["203.0.113.1", "127.0.0.1", "2001:db8::1"]) {
      const response = await post("", { address });
      expect(response.status).toBe(403);
      expect((await response.json()).error).toBe("not_allowed");
    }
    for (const address of [undefined, 1, "", "localhost", "192.0.2.01", "192.0.2.0/24"]) {
      expect((await post("", { address })).status).toBe(422);
    }
    expect(calls).toEqual([]);
  });

  it("limits a user to 10 calls a minute for one address", async () => {
    const user = await newUser();
    for (let i = 0; i < 10; i++) {
      expect((await post("", { address: "203.0.113.1" }, user)).status).toBe(403);
    }
    expect((await post("", { address: "203.0.113.1" }, user)).status).toBe(429);
    const guess = { address: "203.0.113.1", password: "x" };
    expect((await complete(guess, user)).status).toBe(429);
    expect((await post("", { address: "203.0.113.2" }, user)).status).toBe(403);
  });
});

describe("complete", () => {
  const deviceOf = (kvm: FakeKvm) =>
    testPrisma.device.findUnique({
      where: { id: kvm.deviceId },
      include: { user: true },
    });

  it("adopts a KVM for the user with the code it shows", async () => {
    const { kvm, address } = await kvmAt();
    const { pairingId } = await (await post("", { address })).json();

    const response = await complete({
      address,
      pairingId,
      code: kvm.code,
      name: "Rack 1",
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ deviceId: kvm.deviceId, name: "Rack 1" });
    expect(await deviceOf(kvm)).toMatchObject({
      name: "Rack 1",
      user: { googleId: OWNER },
    });
  });

  it("tells the KVM where this cloud is from the settings, not from the request", async () => {
    const { kvm, address } = await kvmAt({ authMode: "" });
    const proof = {
      pairingId: "pairing-1",
      code: kvm.code,
      setLocalPassword: "new password",
    };
    const response = await complete({
      address,
      ...proof,
      cloudApiUrl: "https://evil.example.test",
      cloudAppUrl: "https://evil.example.test",
      extraCaPem: "evil",
      sendScreen: true,
    });
    expect(response.status).toBe(200);
    expect(kvm.asked("/cloud/pairing/complete").map(({ body }) => body)).toEqual([
      {
        ...proof,
        cloudApiUrl: API_URL,
        cloudAppUrl: APP_URL,
        extraCaPem: ca.cert,
        pairingNonce: expect.stringMatching(/^[0-9a-f]{64}$/),
        sendScreen: false,
      },
    ]);
  });

  it("gives a password only to a KVM that asks for one", async () => {
    const open = await kvmAt();
    const locked = await kvmAt({ authMode: "password" });
    const code = { pairingId: "pairing-1", code: "BCDF-GHJK" };
    const refused = async (body: object) => {
      const response = await complete(body);
      return [response.status, (await response.json()).error];
    };

    expect(await refused({ address: open.address, password: "x" })).toEqual([
      403,
      "wrong_proof",
    ]);
    expect(await refused({ address: locked.address, ...code })).toEqual([
      403,
      "wrong_proof",
    ]);
    expect(
      await refused({ address: open.address, ...code, setLocalPassword: "new password" }),
    ).toEqual([422, "invalid"]);
    for (const { kvm } of [open, locked]) {
      expect(kvm.asked("/cloud/pairing/complete")).toEqual([]);
    }
  });

  it.each([
    ["no proof", {}],
    ["a code without its pairing", { code: "BCDF-GHJK" }],
    ["a pairing without its code", { pairingId: "pairing-1" }],
    ["both proofs", { pairingId: "p", code: "BCDF-GHJK", password: "x" }],
    ["a password that is not text", { password: { a: 1 } }],
    ["an empty password", { password: "" }],
    ["an endless password", { password: "x".repeat(257) }],
    [
      "a new password that is not text",
      { pairingId: "p", code: "c", setLocalPassword: 1 },
    ],
    ["a pairing that is a path", { pairingId: "../x", code: "BCDF-GHJK" }],
    ["a name that is not text", { password: "x", name: 1 }],
  ])("answers 422 for %s before any call", async (_, body) => {
    const response = await complete({ address: "192.0.2.1", ...body }, await newUser());
    expect(response.status).toBe(422);
    expect(calls).toEqual([]);
  });

  it("answers 401 for a user it does not know before any call", async () => {
    const response = await complete(
      { address: "192.0.2.1", password: "x" },
      `${PREFIX}nobody`,
    );
    expect(response.status).toBe(401);
    expect(calls).toEqual([]);
  });

  it("passes on the KVM's refusals, in its own words", async () => {
    const refused = async (status: number, body: object) => {
      const { address } = await kvmAt({
        authMode: "password",
        on: {
          "/cloud/pairing/complete": (_req, res) =>
            res
              .writeHead(status, { location: "http://203.0.113.7/" })
              .end(JSON.stringify(body)),
        },
      });
      const response = await complete({ address, password: "x" });
      const text = await response.text();
      expect(text).not.toContain("s3cret");
      return [response.status, JSON.parse(text).error];
    };
    const detail = "s3cret";

    expect(await refused(403, { error: detail })).toEqual([403, "wrong_proof"]);
    expect(await refused(409, { error: "adopted", detail })).toEqual([409, "adopted"]);
    expect(await refused(409, { error: "pending", detail })).toEqual([409, "pending"]);
    expect(await refused(422, { error: detail })).toEqual([422, "invalid"]);
    expect(await refused(429, { error: detail })).toEqual([429, "rate_limited"]);
    expect(await refused(502, { error: "cloud_unreachable", detail })).toEqual([
      502,
      "cloud_unreachable",
    ]);
    expect(await refused(502, { error: "cloud_tls", detail })).toEqual([
      502,
      "cloud_tls",
    ]);
    expect(await refused(502, { error: detail })).toEqual([502, "unreachable"]);
    expect(await refused(307, {})).toEqual([502, "unreachable"]);
    expect(await refused(200, { deviceId: detail })).toEqual([502, "unreachable"]);
    expect(await refused(200, { deviceId: 1, userCode: "BCDF-GHJK" })).toEqual([
      502,
      "unreachable",
    ]);
    expect(await refused(200, { deviceId: "\0", userCode: "BCDF-GHJK" })).toEqual([
      502,
      "unreachable",
    ]);
    expect(await refused(200, { deviceId: "d", userCode: "s3cret" })).toEqual([
      502,
      "claim_failed",
    ]);
    expect(calls.filter(call => call.startsWith("203."))).toEqual([]);
  });

  it("claims no other device's enrollment that a hostile KVM names", async () => {
    // Asked to be enrolled before the call
    const earlier = (await kvmAt()).kvm;
    const { userCode } = await earlier.enroll();
    // Asks during the call
    const meanwhile = (await kvmAt()).kvm;
    const second = (await kvmAt()).kvm;

    const answers = [
      // The id and the code of one and the same device, asked for meanwhile
      async () => ({ ...(await second.enroll()), deviceId: second.deviceId }),
      async (kvm: FakeKvm, nonce: string) => {
        await kvm.enroll(nonce);
        return { deviceId: second.deviceId, userCode: (await second.enroll()).userCode };
      },
      async () => ({ deviceId: earlier.deviceId, userCode }),
      async (kvm: FakeKvm) => ({ deviceId: kvm.deviceId, userCode }),
      async (kvm: FakeKvm, nonce: string) => {
        await kvm.enroll(nonce);
        return { deviceId: kvm.deviceId, userCode };
      },
      async (kvm: FakeKvm) => ({ ...(await meanwhile.enroll()), deviceId: kvm.deviceId }),
    ];
    for (const answer of answers) {
      const { kvm, address } = await kvmAt({ authMode: "password" });
      kvm.on["/cloud/pairing/complete"] = async (_req, res, body) =>
        res.end(JSON.stringify(await answer(kvm, JSON.parse(body).pairingNonce)));
      const response = await complete({ address, password: kvm.password });
      expect(response.status).toBe(502);
      expect((await response.json()).error).toBe("claim_failed");
    }

    expect(await testPrisma.device.count({ where: { id: { startsWith: PREFIX } } })).toBe(
      0,
    );
    for (const { deviceId } of [earlier, meanwhile, second]) {
      const rows = await testPrisma.deviceEnrollment.findMany({ where: { deviceId } });
      expect(rows.map(row => row.status)).toEqual(["pending"]);
    }
  });

  it("gives each of two users at one address only what their own call led to", async () => {
    const [one, two] = [await newUser(), await newUser()];
    const { kvm, address } = await kvmAt({ authMode: "password" });
    const { password } = kvm;
    // Two devices behind the address, one for each call. The answers wait for
    // each other, and with `crossed` each names what the other call led to.
    const both = async (crossed: boolean) => {
      const made: { deviceId: string; userCode: string }[] = [];
      kvm.on["/cloud/pairing/complete"] = async (_req, res, body) => {
        const { pairingNonce } = JSON.parse(body);
        const at = made.push({ deviceId: "", userCode: "" }) - 1;
        const device = new FakeKvm(`${PREFIX}${crossed}-${at}`, () => apiUrl);
        const { userCode } = await device.enroll(pairingNonce);
        made[at] = { deviceId: device.deviceId, userCode };
        await vi.waitFor(() => {
          expect(made.filter(({ userCode }) => userCode)).toHaveLength(2);
        });
        res.end(JSON.stringify(made[crossed ? 1 - at : at]));
      };
      const responses = await Promise.all(
        [one, two].map(user => complete({ address, password }, user)),
      );
      return Promise.all(
        responses.map(async res => ({ status: res.status, body: await res.json() })),
      );
    };

    for (const { status, body } of await both(true)) {
      expect([status, body.error]).toEqual([502, "claim_failed"]);
    }
    expect(await testPrisma.device.count({ where: { id: { startsWith: PREFIX } } })).toBe(
      0,
    );

    const answers = await both(false);
    expect(new Set(answers.map(({ body }) => body.deviceId)).size).toBe(2);
    for (const [at, user] of [one, two].entries()) {
      const { deviceId } = answers[at].body;
      const device = await testPrisma.device.findUnique({
        where: { id: deviceId },
        include: { user: true },
      });
      expect(device?.user.googleId).toBe(user);
    }
  });

  describe("whose client goes away", () => {
    /** A complete call that the client can leave. */
    const leaving = (body: object) => {
      const leave = new AbortController();
      const left = fetch(`${apiUrl}/devices/pairings/complete`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-test-user": OWNER },
        body: JSON.stringify(body),
        signal: leave.signal,
      }).then(
        () => "answered",
        () => "left",
      );
      return async () => {
        leave.abort();
        expect(await left).toBe("left");
      };
    };
    const expectNothingLeft = async (kvm: FakeKvm) => {
      const { deviceId } = kvm;
      expect(await deviceOf(kvm)).toBeNull();
      expect(await testPrisma.deviceEnrollment.count({ where: { deviceId } })).toBe(0);
    };

    it("sends no proof when that is while it looks for the KVM", async () => {
      const { kvm, address } = await kvmAt({ authMode: "password" });
      kvm.on["/device/status"] = (_req, res) =>
        void setTimeout(() => res.end('{"isSetup":true}'), 500);
      const leave = leaving({ address, password: kvm.password });
      await vi.waitFor(() => expect(kvm.requests).toHaveLength(1));
      await leave();

      await vi.waitFor(() => expect(kvm.hungUp).toBe(1));
      await new Promise(done => setTimeout(done, 800));
      expect(kvm.requests.map(({ url }) => url)).toEqual(["/device/status"]);
    });

    it("hangs up on the KVM and withdraws what it asked for", async () => {
      const { kvm, address } = await kvmAt({ authMode: "password", slowMs: 5000 });
      const { deviceId, password } = kvm;
      const leave = leaving({ address, password });
      await vi.waitFor(async () =>
        expect(await testPrisma.deviceEnrollment.count({ where: { deviceId } })).toBe(1),
      );
      await leave();

      await vi.waitFor(() => expect(kvm.hungUp).toBe(1), { timeout: 1000 });
      await vi.waitFor(() => expectNothingLeft(kvm), { timeout: 1000 });

      // The user tries again, and the KVM asks with a new secret
      Object.assign(kvm, { slowMs: 0, secret: "another" });
      expect((await complete({ address, password })).status).toBe(200);
      expect(await deviceOf(kvm)).toMatchObject({ user: { googleId: OWNER } });
    });

    it("does not claim when the KVM has answered already", async () => {
      const { kvm, address } = await kvmAt({ authMode: "password" });
      const { deviceId, password } = kvm;
      // The claim waits for this lock, as for a request of the same device
      let release!: () => void;
      const released = new Promise<void>(resolve => (release = resolve));
      let holding!: Promise<unknown>;
      kvm.on["/cloud/pairing/complete"] = async (_req, res, body) => {
        const { userCode } = await kvm.enroll(JSON.parse(body).pairingNonce);
        await new Promise<void>(locked => {
          holding = testPrisma.$transaction(
            async tx => {
              await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${deviceId}, 0))`;
              locked();
              await released;
            },
            { timeout: 10_000 },
          );
        });
        res.end(JSON.stringify({ deviceId, userCode }));
      };
      const leave = leaving({ address, password });
      await vi.waitFor(async () => {
        const [{ waiting }] = await testPrisma.$queryRaw<{ waiting: bigint }[]>`
          SELECT count(*) AS waiting FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`;
        expect(waiting).toBe(1n);
      });
      await leave();
      // Until the server has seen the connection close
      await new Promise(done => setTimeout(done, 200));
      release();
      await holding;

      await vi.waitFor(() => expectNothingLeft(kvm));
    });
  });

  it("never logs a password or returns it in an error", async () => {
    const secret = "hunter2-hunter2";
    const logged: string[] = [];
    const spies = (["error", "warn", "log", "info", "debug"] as const).map(level =>
      vi.spyOn(console, level).mockImplementation((...args: unknown[]) => {
        logged.push(args.map(arg => inspect(arg, { depth: 8 })).join(" "));
      }),
    );
    const echo: FakeKvm["on"][string] = (_req, res, body) =>
      res.writeHead(403).end(JSON.stringify({ error: body, detail: body }));
    const hostile = await kvmAt({
      authMode: "password",
      on: { "/cloud/pairing/complete": echo },
    });
    const gone = await kvmAt({
      authMode: "password",
      on: { "/cloud/pairing/complete": (_req, res) => res.destroy() },
    });
    const good = await kvmAt({ authMode: "password", password: secret });
    const fresh = await kvmAt({ authMode: "" });
    const { address } = good;
    const answers: string[] = [];
    try {
      const code = {
        pairingId: "pairing-1",
        code: fresh.kvm.code,
        setLocalPassword: secret,
      };
      for (const body of [
        { address: hostile.address, password: secret },
        { address: gone.address, password: secret },
        { address: "203.0.113.1", password: secret },
        { address: "192.0.2.202", password: secret },
        { address, password: secret.repeat(20) },
        { address, password: [secret] },
        { address, password: secret, name: 1 },
        { address, password: secret, setLocalPassword: secret },
        { address: fresh.address, ...code, code: "wrong" },
        `{"address":"${address}","password":"${secret}"x}`,
        `{"password":"${secret}`,
        { address, password: secret },
        { address: fresh.address, ...code },
      ]) {
        const response = await post("/complete", body);
        answers.push(`${response.status} ${await response.text()}`);
      }
    } finally {
      spies.forEach(spy => spy.mockRestore());
    }

    expect(answers.map(answer => Number(answer.slice(0, 3)))).toEqual([
      403, 502, 403, 502, 422, 422, 422, 422, 403, 422, 422, 200, 200,
    ]);
    // Something was logged, and no piece of the password
    expect(logged.join("\n")).toContain("Adopted device");
    expect([...answers, ...logged].filter(text => text.includes("hunter"))).toEqual([]);
    const rows = await testPrisma.$queryRaw<{ row: string }[]>`
      SELECT "DeviceEnrollment"::text AS row FROM "DeviceEnrollment"
      UNION ALL SELECT "Device"::text FROM "Device"`;
    expect(rows.filter(({ row }) => row.includes("hunter"))).toEqual([]);
  });

  it("waits for a KVM that takes longer than a probe may", async () => {
    const { kvm, address } = await kvmAt({ authMode: "password", slowMs: 4000 });
    const response = await complete({ address, password: kvm.password });
    expect(response.status).toBe(200);
    expect(await deviceOf(kvm)).toMatchObject({ user: { googleId: OWNER } });
  });

  it(
    "gives up after 20 seconds, and serves others until then",
    { timeout: 40_000 },
    async () => {
      const user = await newUser();
      const stuck: Awaited<ReturnType<typeof kvmAt>>[] = [];
      for (let i = 0; i < 4; i++) {
        stuck.push(
          await kvmAt({
            authMode: "password",
            on: { "/cloud/pairing/complete": () => {} },
          }),
        );
      }
      const quick = await kvmAt({ authMode: "password" });

      const started = Date.now();
      const waiting = stuck.map(({ address }) =>
        complete({ address, password: "x" }, user),
      );
      await vi.waitFor(() =>
        stuck.forEach(({ kvm }) =>
          expect(kvm.asked("/cloud/pairing/complete")).toHaveLength(1),
        ),
      );

      // Four of one user's calls run; the fifth is refused, however long they last
      const body = { address: quick.address, password: quick.kvm.password };
      const fifth = await complete(body, user);
      expect(fifth.status).toBe(429);
      expect((await fifth.json()).error).toBe("busy");
      // Another user pairs meanwhile
      expect((await complete(body)).status).toBe(200);
      expect(Date.now() - started).toBeLessThan(10_000);

      for (const response of await Promise.all(waiting)) {
        expect(response.status).toBe(504);
        expect(await response.json()).toMatchObject({
          error: "timeout",
          retryable: true,
        });
      }
      const took = Date.now() - started;
      expect(took).toBeGreaterThanOrEqual(19_990);
      expect(took).toBeLessThan(24_000);
      // The KVM sees the connection close, which is what makes it give up
      await vi.waitFor(() => stuck.forEach(({ kvm }) => expect(kvm.hungUp).toBe(1)));

      // The same call can be made again
      const [{ kvm, address }] = stuck;
      kvm.on = {};
      expect((await complete({ address, password: kvm.password }, user)).status).toBe(
        200,
      );
    },
  );
});

describe("an enrollment that carries a pairing nonce", () => {
  const NONCE = "0123456789abcdef".repeat(4);
  const enrollments = (route: string, body?: object) =>
    fetch(`${apiUrl}/devices/enrollments${route}`, {
      method: body ? "POST" : "GET",
      headers: { "content-type": "application/json", "x-test-user": OWNER },
      body: body && JSON.stringify(body),
    });
  const device = () => new FakeKvm(`${PREFIX}nonce-${++lastAddress}`, () => apiUrl);

  it("is out of reach of every route that takes a code, and of the list", async () => {
    vi.stubEnv("ENROLLMENT_PENDING_LIST", "true");
    try {
      const paired = device();
      const own = device();
      const { userCode } = await paired.enroll(NONCE);
      const { userCode: ownCode } = await own.enroll();
      expect(userCode).toMatch(/^[A-Z]{4}-[A-Z]{4}$/);

      expect((await enrollments("/claim", { userCode })).status).toBe(404);
      expect((await enrollments("/reject", { userCode })).status).toBe(404);
      expect((await enrollments(`/lookup?userCode=${userCode}`)).status).toBe(404);
      expect((await enrollments(`/screen?userCode=${userCode}`)).status).toBe(404);
      const list: { userCode: string }[] = await (await enrollments("")).json();
      const codes = list.map(entry => entry.userCode);
      expect(codes).toContain(ownCode);
      expect(codes).not.toContain(userCode);
      expect(JSON.stringify(list)).not.toMatch(/nonce(?!-)/i);

      // It is still there for its call, and the device's own is as before
      const { deviceId } = paired;
      expect(
        await testPrisma.deviceEnrollment.findFirst({ where: { deviceId } }),
      ).toMatchObject({
        status: "pending",
        // Not the nonce itself
        pairingNonceHash: createHash("sha256").update(NONCE).digest("hex"),
      });
      expect((await enrollments("/claim", { userCode: ownCode })).status).toBe(200);
      expect(await testPrisma.device.count({ where: { id: deviceId } })).toBe(0);
    } finally {
      vi.stubEnv("ENROLLMENT_PENDING_LIST", undefined);
    }
  });

  it("answers 422 for a nonce that is not 64 lower-case hex characters", async () => {
    const deviceId = `${PREFIX}malformed`;
    const secretHash = createHash("sha256").update(deviceId).digest("hex");
    for (const pairingNonce of [
      "",
      NONCE.slice(1),
      `${NONCE}0`,
      NONCE.toUpperCase(),
      `${NONCE}\n`,
      "g".repeat(64),
      1,
      null,
      [NONCE],
    ]) {
      // Each from an address of its own, as an address may ask 10 times a minute
      const response = await fetch(`${apiUrl}/devices/enrollments`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-real-ip": `nonce-${Math.random()}`,
        },
        body: JSON.stringify({ deviceId, secretHash, pairingNonce }),
      });
      expect([pairingNonce, response.status]).toEqual([pairingNonce, 422]);
    }
    expect(await testPrisma.deviceEnrollment.count({ where: { deviceId } })).toBe(0);
  });

  it("is one for each nonce, and does not change how it was asked for", async () => {
    const first = device();
    expect((await first.enroll(NONCE)).userCode).toBeTruthy();
    // The device repeats its request
    expect((await first.enroll(NONCE)).userCode).toBeTruthy();
    // The same request on its own, and another device with the nonce
    expect(await first.enroll()).toMatchObject({ name: "ConflictError" });
    expect(await device().enroll(NONCE)).toMatchObject({ name: "ConflictError" });
    expect(
      await testPrisma.deviceEnrollment.count({
        where: { deviceId: { startsWith: PREFIX } },
      }),
    ).toBe(1);
  });
});
