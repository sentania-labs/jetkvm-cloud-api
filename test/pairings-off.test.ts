import { once } from "events";
import type { Server } from "http";
import { createRequire } from "module";
import type { AddressInfo } from "net";
import express from "express";
import { afterAll, beforeAll, expect, it, vi } from "vitest";

import { stubGoogleLogin, unsignedJwt } from "./setup";

vi.mock("../src/webrtc-signaling", () => ({
  activeConnections: new Map(),
  initializeWebRTCSignaling: () => {},
}));
vi.mock("../src/release-sync", async importOriginal => ({
  ...(await importOriginal<typeof import("../src/release-sync")>()),
  scheduleReleaseSync: () => {},
}));
vi.mock("../src/auth", async importOriginal => ({
  ...(await importOriginal<typeof import("../src/auth")>()),
  authenticated: (req: express.Request, _res: express.Response, next: () => void) => {
    req.session = { id_token: unsignedJwt({ sub: "pairings-off-test" }) };
    next();
  },
}));

const { calls } = createRequire(import.meta.url)("./kvm-network.cjs") as {
  calls: string[];
};
let server: Server;
let apiUrl: string;

beforeAll(async () => {
  vi.stubEnv("PORT", "0");
  vi.stubEnv("COOKIE_SECRET", "pairings-off-test-cookie-secret");
  vi.stubEnv("API_HOSTNAME", "https://api.example.test");
  vi.stubEnv("APP_HOSTNAME", "https://app.example.test");
  // Everything but the switch
  vi.stubEnv("ENROLLMENT_ADDRESS_ALLOW", "192.0.2.0/24");
  vi.stubEnv("ENROLLMENT_PUBLIC_API_URL", "https://api.example.test");
  vi.stubEnv("ENROLLMENT_PUBLIC_APP_URL", "https://app.example.test");
  stubGoogleLogin("pairings-off-test-client", "pairings-off-test-secret");
  const listen = vi.spyOn(express.application, "listen");
  await import("../src/index");
  server = listen.mock.results[0].value as Server;
  if (!server.listening) await once(server, "listening");
  apiUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

it("has no route, says nothing in the settings and makes no call", async () => {
  for (const [route, body] of [
    ["/probe", { addresses: ["192.0.2.1"] }],
    ["", { address: "192.0.2.1" }],
    ["/complete", { address: "192.0.2.1", password: "x" }],
  ] as const) {
    const response = await fetch(`${apiUrl}/devices/pairings${route}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    expect(response.status).toBe(404);
  }
  const settings = await fetch(`${apiUrl}/devices/enrollments/settings`);
  expect(await settings.text()).toBe('{"pendingList":false}');

  const { startPairing } = await import("../src/kvm-client");
  await expect(
    startPairing(
      { address: "192.0.2.1", port: 80, isSetup: true },
      new AbortController().signal,
    ),
  ).rejects.toThrow("not allowed");
  expect(calls).toEqual([]);
});
