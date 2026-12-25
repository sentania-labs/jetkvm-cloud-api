import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from "vitest";
import { FakeKvm } from "../test/fake-kvm";
import { api, db, ownApiEnv, sessionCookie, providerIdToken, signIn } from "./helpers";
import { spawnApi, startApi } from "./support";

/*
 * Enrollment by address: an API of its own with the feature on, and fake KVMs.
 * test/kvm-network.cjs, loaded into that API, leads the documentation addresses
 * to them, as the API never calls loopback. The run's main API has the feature
 * off, so the rest of the suite checks that nothing changed there.
 */

const PUBLIC = {
  ENROLLMENT_PUBLIC_API_URL: "https://api.e2e.test",
  ENROLLMENT_PUBLIC_APP_URL: "https://app.e2e.test",
};

const OPEN = "192.0.2.10";
const LOCKED = "192.0.2.11";
const SLOW = "192.0.2.12";
const REDIRECTING = "192.0.2.13";
const OUTSIDE = "198.51.100.10";

let own: Awaited<ReturnType<typeof startApi>>;
let kvms: Record<string, FakeKvm>;
const started: { server: { kill(): void } }[] = [];

beforeAll(async () => {
  kvms = Object.fromEntries(
    [OPEN, LOCKED, SLOW, REDIRECTING, OUTSIDE].map(address => [
      address,
      new FakeKvm(`e2e-pair-${address}`, () => own.url),
    ]),
  );
  kvms[LOCKED].authMode = "password";
  Object.assign(kvms[SLOW], { authMode: "password", slowMs: 4000 });
  kvms[REDIRECTING].on["/device/status"] = (_req, res) =>
    res.writeHead(302, { location: `http://${OUTSIDE}/device/status` }).end();

  const network: Record<string, number> = {};
  for (const [address, kvm] of Object.entries(kvms)) {
    network[`${address}:80`] = await kvm.listen();
  }
  // With one database connection, a complete call that kept it while the KVM is
  // asked would leave none for the KVM's own request, and never end
  const database = new URL(inject("databaseUrl"));
  database.searchParams.set("connection_limit", "1");
  own = await startApi(
    ownApiEnv({
      ...PUBLIC,
      DATABASE_URL: database.toString(),
      ENROLLMENT_BY_ADDRESS: "true",
      ENROLLMENT_ADDRESS_ALLOW: "192.0.2.0/24",
      KVM_NETWORK: JSON.stringify(network),
    }),
    ["-r", "./test/kvm-network.cjs"],
  );
});

afterAll(() => {
  own?.server.kill();
  started.forEach(api => api.server.kill());
  Object.values(kvms ?? {}).forEach(kvm => kvm.close());
});

beforeEach(async () => {
  await db.deviceEnrollment.deleteMany({
    where: { deviceId: { startsWith: "e2e-pair-" } },
  });
  await db.device.deleteMany({ where: { id: { startsWith: "e2e-pair-" } } });
  await db.user.deleteMany({ where: { googleId: { startsWith: "e2e-pair-" } } });
});

/** A signed-in user's calls. */
async function user(sub: string) {
  const { cookie } = await signIn({ sub, email: `${sub}@e2e.test` }, {}, own.url);
  return async (path: string, body?: object) => {
    const response = await fetch(`${own.url}/devices${path}`, {
      method: body ? "POST" : "GET",
      headers: { "content-type": "application/json", cookie },
      body: body && JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };
}

const ownerOf = async (address: string) => {
  const device = await db.device.findUnique({
    where: { id: kvms[address].deviceId },
    include: { user: true },
  });
  return device?.user.googleId;
};

describe("enrollment by address", () => {
  it("probes a range, and pairs one KVM with its code and one with its password", async () => {
    const call = await user("e2e-pair-alice");
    expect((await call("/enrollments/settings")).body).toEqual({
      pendingList: false,
      byAddress: true,
    });

    const probed = await call("/pairings/probe", {
      addresses: [`${OPEN}-${LOCKED}`, OUTSIDE],
    });
    expect(probed.status).toBe(200);
    expect(probed.body).toMatchObject([
      { address: OPEN, supported: true, authMode: "noPassword" },
      { address: LOCKED, supported: true, authMode: "password" },
      { address: OUTSIDE, reachable: false, reason: "not_allowed" },
    ]);

    const pairing = await call("/pairings", { address: OPEN });
    expect(pairing).toMatchObject({ status: 201, body: { mode: "code" } });
    const { pairingId } = pairing.body;
    const wrong = await call("/pairings/complete", {
      address: OPEN,
      pairingId,
      code: "ZZZZ-ZZZZ",
    });
    expect(wrong).toMatchObject({ status: 403, body: { error: "wrong_proof" } });
    expect(await ownerOf(OPEN)).toBeUndefined();
    const { code } = kvms[OPEN];
    expect(
      await call("/pairings/complete", {
        address: OPEN,
        pairingId,
        code,
        name: "Rack 1",
      }),
    ).toEqual({ status: 200, body: { deviceId: kvms[OPEN].deviceId, name: "Rack 1" } });
    expect(await ownerOf(OPEN)).toBe("e2e-pair-alice");

    expect(await call("/pairings", { address: LOCKED })).toEqual({
      status: 200,
      body: { mode: "password" },
    });
    const { password, deviceId, secret } = kvms[LOCKED];
    expect(await call("/pairings/complete", { address: LOCKED, password })).toEqual({
      status: 200,
      body: { deviceId, name: null },
    });
    expect(await ownerOf(LOCKED)).toBe("e2e-pair-alice");
    expect(own.output()).not.toContain(password);

    // The KVM collects its credential as after any other claim
    const poll = await fetch(`${own.url}/devices/enrollments/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ deviceId, secret }),
    });
    expect(await poll.json()).toMatchObject({
      status: "approved",
      secretToken: expect.stringMatching(/^[0-9a-f]{40}$/),
    });
  });

  it("takes the KVM's own request while a slow complete call is open", async () => {
    const call = await user("e2e-pair-bob");
    const { password } = kvms[SLOW];
    const completing = call("/pairings/complete", { address: SLOW, password });
    const other = await call("/enrollments/settings");
    expect(other.status).toBe(200);
    expect((await completing).status).toBe(200);
    expect(await ownerOf(SLOW)).toBe("e2e-pair-bob");
  });

  it("follows no redirect and calls nothing outside the allow list", async () => {
    const call = await user("e2e-pair-carol");
    const { body } = await call("/pairings/probe", { addresses: [REDIRECTING] });
    expect(body).toMatchObject([{ reachable: false, reason: "unreachable" }]);
    for (const [path, proof] of [
      ["/pairings", {}],
      ["/pairings/complete", { password: "x" }],
    ] as const) {
      expect(await call(path, { address: OUTSIDE, ...proof })).toMatchObject({
        status: 403,
        body: { error: "not_allowed" },
      });
    }
    expect(kvms[OUTSIDE].requests).toEqual([]);
  });

  it("needs a session", async () => {
    const response = await fetch(`${own.url}/devices/pairings/probe`, { method: "POST" });
    expect(response.status).toBe(401);
  });

  it("is off by default: the routes do not exist", async () => {
    const cookie = sessionCookie({
      id_token: await providerIdToken({ sub: "e2e-pair-dave" }),
    });
    for (const path of ["/probe", "", "/complete"]) {
      const response = await api(`/devices/pairings${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", cookie },
        body: JSON.stringify({ address: OPEN, addresses: [OPEN], password: "x" }),
      });
      expect(response.status).toBe(404);
    }
  });

  it.each([
    [{}, "ENROLLMENT_BY_ADDRESS needs ENROLLMENT_ADDRESS_ALLOW"],
    [
      { ENROLLMENT_ADDRESS_ALLOW: "kvm.example.test" },
      "ENROLLMENT_ADDRESS_ALLOW must be",
    ],
    [
      {
        ENROLLMENT_ADDRESS_ALLOW: "192.0.2.0/24",
        ENROLLMENT_PUBLIC_API_URL: "http://a.test",
      },
      "ENROLLMENT_PUBLIC_API_URL must be",
    ],
  ])("does not start with %j", async (env, message) => {
    const refused = await spawnApi(
      ownApiEnv({ ...PUBLIC, ENROLLMENT_BY_ADDRESS: "true", ...env }),
    );
    started.push(refused);
    expect(await refused.exited).toBe(1);
    expect(refused.output()).toContain(message);
  });
});
