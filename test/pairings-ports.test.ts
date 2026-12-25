import { EventEmitter, once } from "events";
import { createRequire } from "module";
import { createServer, type AddressInfo, type Server, type Socket } from "net";
import type { Request, Response } from "express";
import { afterAll, beforeAll, expect, it, vi } from "vitest";

import { testPrisma, unsignedJwt } from "./setup";

const { routes } = createRequire(import.meta.url)("./kvm-network.cjs") as {
  routes: Map<string, number>;
};
const PORTS = [80, 443, 8080, 8443];

// Takes connections on every address and port, and never says anything
let server: Server;
const open = new Set<Socket>();
let most = 0;

beforeAll(async () => {
  server = createServer(socket => {
    open.add(socket);
    most = Math.max(most, open.size);
    socket.on("error", () => {});
    socket.on("close", () => open.delete(socket));
    // Reads, so that it sees the connection close
    socket.resume();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  for (let i = 1; i < 64; i++) {
    for (const port of PORTS) {
      routes.set(`192.0.2.${i}:${port}`, (server.address() as AddressInfo).port);
    }
  }
  vi.stubEnv("ENROLLMENT_BY_ADDRESS", "true");
  vi.stubEnv("ENROLLMENT_ADDRESS_ALLOW", "192.0.2.0/24");
  vi.stubEnv("ENROLLMENT_ADDRESS_PORTS", PORTS.join(","));
  vi.stubEnv("ENROLLMENT_PUBLIC_API_URL", "https://api.example.test");
  vi.stubEnv("ENROLLMENT_PUBLIC_APP_URL", "https://app.example.test");
});

afterAll(async () => {
  open.forEach(socket => socket.destroy());
  server.close();
  vi.unstubAllEnvs();
  await testPrisma.$disconnect();
});

it("opens at most 16 connections to probe and 16 to pair, whatever the ports", async () => {
  const { Probe, Start } = await import("../src/pairings");
  const clients: EventEmitter[] = [];
  const call = (handler: typeof Probe | typeof Start, sub: string, body: object) => {
    const res = Object.assign(new EventEmitter(), {
      closed: false,
      status: () => res,
      json: () => res,
    });
    clients.push(res);
    return handler(
      { body, session: { id_token: unsignedJwt({ sub }) } } as unknown as Request,
      res as unknown as Response,
    );
  };

  const calls: Promise<unknown>[] = [
    call(Probe, "ports-one", { addresses: ["192.0.2.1-192.0.2.20"] }),
    call(Probe, "ports-two", { addresses: ["192.0.2.21-192.0.2.40"] }),
  ];
  await vi.waitFor(() => expect(open.size).toBeGreaterThanOrEqual(16));
  await new Promise(done => setTimeout(done, 300));
  expect(most).toBe(16);

  for (let i = 0; i < 8; i++) {
    calls.push(call(Start, `ports-${i % 2}`, { address: `192.0.2.${41 + i}` }));
  }
  await vi.waitFor(() => expect(open.size).toBeGreaterThanOrEqual(32));
  await new Promise(done => setTimeout(done, 300));
  expect(most).toBe(32);

  clients.forEach(client => client.emit("close"));
  await Promise.all(calls);
  await vi.waitFor(() => expect(open.size).toBe(0));
});
