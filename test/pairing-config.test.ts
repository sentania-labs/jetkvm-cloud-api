import { mkdtempSync, rmSync, writeFileSync } from "fs";
import { networkInterfaces, tmpdir } from "os";
import path from "path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { parseIp, parseRange } from "../src/ip";
import { isCallable, PAIRING, pairingSettings } from "../src/pairing-config";
import { certificate } from "./fake-kvm";

const ENV = {
  ENROLLMENT_BY_ADDRESS: "true",
  ENROLLMENT_ADDRESS_ALLOW: "192.0.2.0/24",
  ENROLLMENT_PUBLIC_API_URL: "https://api.example.test",
  ENROLLMENT_PUBLIC_APP_URL: "https://app.example.test",
} as unknown as NodeJS.ProcessEnv;
const settings = (env: Record<string, string | undefined> = {}) =>
  pairingSettings({ ...ENV, ...env });

describe("parseIp", () => {
  it.each([
    "192.0.2.1",
    "0.0.0.0",
    "255.255.255.255",
    "2001:db8::1",
    "::",
    "::1",
    "fe80::1",
  ])("reads %s", text => expect(parseIp(text)?.text).toBe(text));

  it.each([
    ["a name", "kvm.example.test"],
    ["localhost", "localhost"],
    ["nothing", ""],
    ["IPv4 as one decimal", "3221225985"],
    ["IPv4 in hex", "0xc0000201"],
    ["an IPv4 part in hex", "192.0.0x2.1"],
    ["IPv4 in octal", "0300.0.02.01"],
    ["leading zeros", "192.000.002.001"],
    ["shortened IPv4", "192.0.513"],
    ["shortened loopback", "127.1"],
    ["a part over 255", "192.0.2.256"],
    ["a trailing dot", "192.0.2.1."],
    ["a port", "192.0.2.1:80"],
    ["a path", "192.0.2.1/x"],
    ["credentials", "a@192.0.2.1"],
    ["a space", " 192.0.2.1"],
    ["a newline", "192.0.2.1\n"],
    ["other digits", "１92.0.2.1"],
    ["IPv4-mapped, dotted", "::ffff:192.0.2.1"],
    ["a zone ID", "fe80::1%eth0"],
    ["brackets", "[2001:db8::1]"],
    ["IPv6 in capitals", "2001:DB8::1"],
    ["IPv6 with leading zeros", "2001:0db8::1"],
    ["IPv6 not shortened", "2001:db8:0:0:0:0:0:1"],
    ["two gaps", "2001::db8::1"],
    ["a lone colon", ":"],
  ])("refuses %s", (_, text) => expect(parseIp(text)).toBeNull());
});

describe("parseRange", () => {
  it.each([
    ["192.0.2.7", 1n],
    ["192.0.2.7-192.0.2.9", 3n],
    ["192.0.2.0/24", 256n],
    ["0.0.0.0/0", 1n << 32n],
    ["2001:db8::/64", 1n << 64n],
  ])("reads %s", (text, size) => {
    const range = parseRange(text)!;
    expect(range.last - range.first + 1n).toBe(size);
  });

  it.each([
    "192.0.2.9-192.0.2.7",
    "192.0.2.1-2001:db8::1",
    "192.0.2.1-9",
    "192.0.2.1-192.0.2.2-192.0.2.3",
    "192.0.2.1/24",
    "192.0.2.0/33",
    "192.0.2.0/024",
    "192.0.2.0/",
    "2001:db8::/129",
    "192.0.2.0/24-192.0.3.0/24",
    "-",
  ])("refuses %s", text => expect(parseRange(text)).toBeNull());
});

describe("pairingSettings", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "cloud-api-ca-"));
  const file = (content: string) => {
    const name = path.join(dir, "ca.pem");
    writeFileSync(name, content);
    return name;
  };
  let ca: { key: string; cert: string };
  let leaf: { key: string; cert: string };
  beforeAll(() => {
    ca = certificate(true);
    leaf = certificate(false);
  });
  afterAll(() => rmSync(dir, { recursive: true }));

  it("is off unless the switch is true, whatever else is set", () => {
    expect(PAIRING).toBeNull();
    for (const value of [undefined, "", "false", "1", "yes"]) {
      expect(
        settings({ ENROLLMENT_BY_ADDRESS: value, ENROLLMENT_ADDRESS_ALLOW: "x" }),
      ).toBeNull();
    }
  });

  it("has the web ports of a KVM by default, and no CA", () => {
    expect(settings()).toEqual({
      allow: [parseRange("192.0.2.0/24")],
      ports: [80, 443],
      cloudApiUrl: "https://api.example.test",
      cloudAppUrl: "https://app.example.test",
    });
  });

  it.each([
    [
      "no allow list",
      { ENROLLMENT_ADDRESS_ALLOW: undefined },
      "needs ENROLLMENT_ADDRESS_ALLOW",
    ],
    [
      "an empty allow list",
      { ENROLLMENT_ADDRESS_ALLOW: " , " },
      "needs ENROLLMENT_ADDRESS_ALLOW",
    ],
    ["a name in the list", { ENROLLMENT_ADDRESS_ALLOW: "192.0.2.0/24,kvm" }, 'got "kvm"'],
    [
      "host bits in the list",
      { ENROLLMENT_ADDRESS_ALLOW: "192.0.2.1/24" },
      'got "192.0.2.1/24"',
    ],
    [
      "an address in the list",
      { ENROLLMENT_ADDRESS_ALLOW: "192.0.2.1" },
      'got "192.0.2.1"',
    ],
    [
      "a range in the list",
      { ENROLLMENT_ADDRESS_ALLOW: "192.0.2.1-192.0.2.9" },
      'got "192.0.2.1-192.0.2.9"',
    ],
    ...["?", "#", "/?", "/#", "?a=b", "#a"].map(
      end =>
        [
          `a URL that ends in ${end}`,
          { ENROLLMENT_PUBLIC_API_URL: `https://a.test${end}` },
          "ENROLLMENT_PUBLIC_API_URL",
        ] as const,
    ),
    [
      "empty credentials in a URL",
      { ENROLLMENT_PUBLIC_APP_URL: "https://@a.test" },
      "ENROLLMENT_PUBLIC_APP_URL",
    ],
    ["port 0", { ENROLLMENT_ADDRESS_PORTS: "0" }, "ENROLLMENT_ADDRESS_PORTS"],
    ["port 65536", { ENROLLMENT_ADDRESS_PORTS: "80,65536" }, "ENROLLMENT_ADDRESS_PORTS"],
    ["five ports", { ENROLLMENT_ADDRESS_PORTS: "80,443,81,82,83" }, "at most 4 ports"],
    ["no port", { ENROLLMENT_ADDRESS_PORTS: "," }, "ENROLLMENT_ADDRESS_PORTS"],
    ["no API URL", { ENROLLMENT_PUBLIC_API_URL: undefined }, "ENROLLMENT_PUBLIC_API_URL"],
    [
      "an http API URL",
      { ENROLLMENT_PUBLIC_API_URL: "http://a.test" },
      "ENROLLMENT_PUBLIC_API_URL",
    ],
    [
      "credentials in a URL",
      { ENROLLMENT_PUBLIC_APP_URL: "https://a:b@a.test" },
      "ENROLLMENT_PUBLIC_APP_URL",
    ],
    [
      "a CA file that is not there",
      { ENROLLMENT_CA_FILE: "/nonexistent" },
      "cannot be read",
    ],
  ])("does not start with %s", (_, env, message) => {
    expect(() => settings(env)).toThrow(message);
  });

  it("sends the CA certificates of the file, without the text around them", () => {
    const read = settings({ ENROLLMENT_CA_FILE: file(`a note\n${ca.cert}${ca.cert}`) });
    expect(read!.extraCaPem).toBe(ca.cert + ca.cert);
  });

  it("does not start with a CA file that holds anything but CA certificates", () => {
    const start = (content: string) => () =>
      settings({ ENROLLMENT_CA_FILE: file(content) });
    // Above all not with the key, which would go to every device
    expect(start(ca.cert + ca.key)).toThrow("no PEM block of another kind");
    expect(start(leaf.cert)).toThrow("not a CA");
    expect(start("")).toThrow("no PEM block of another kind");
    expect(start(ca.cert.slice(0, 100))).toThrow("complete certificates");
    expect(
      start("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
    ).toThrow("cannot be read");
    expect(start(ca.cert.repeat(17))).toThrow("1 to 16");
    expect(start(ca.cert + " ".repeat(128 * 1024))).toThrow("128 KiB");
  });
});

describe("isCallable", () => {
  const callable = (address: string, allow: string, env = {}) =>
    isCallable(parseIp(address)!, settings({ ENROLLMENT_ADDRESS_ALLOW: allow, ...env })!);

  it("is what the allow list has, to the last address", () => {
    expect(callable("192.0.2.0", "192.0.2.0/25")).toBe(true);
    expect(callable("192.0.2.127", "192.0.2.0/25")).toBe(true);
    expect(callable("192.0.2.128", "192.0.2.0/25")).toBe(false);
    expect(callable("192.0.1.255", "192.0.2.0/25")).toBe(false);
    expect(callable("2001:db8::1", "192.0.2.0/24,2001:db8::/64")).toBe(true);
    expect(callable("2001:db8:0:1::1", "192.0.2.0/24,2001:db8::/64")).toBe(false);
    // The same number in the other family
    expect(callable("::c000:201", "192.0.2.0/24")).toBe(false);
  });

  it.each([
    "0.0.0.0",
    "127.0.0.1",
    "127.255.255.254",
    "169.254.0.1",
    "169.254.169.254",
    "100.100.100.200",
    "168.63.129.16",
    "192.0.0.192",
    "224.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::7f00:1",
    "::ffff:7f00:1",
    "::ffff:c000:201",
    "64:ff9b::7f00:1",
    "2002:7f00:1::",
    "fe80::1",
    "ff02::1",
    "fd00:ec2::254",
    "fd20:ce::254",
  ])("never has %s, even with everything in the list", address => {
    expect(callable(address, "0.0.0.0/0,::/0")).toBe(false);
    expect(callable("192.0.2.1", "0.0.0.0/0,::/0")).toBe(true);
  });

  it("never has an address of this machine, or the one of the cloud's own URL", () => {
    const own = Object.values(networkInterfaces()).flatMap(entries => entries!);
    for (const { address } of own)
      expect(callable(address, "0.0.0.0/0,::/0")).toBe(false);

    const env = { ENROLLMENT_PUBLIC_API_URL: "https://192.0.2.5" };
    expect(callable("192.0.2.5", "192.0.2.0/24", env)).toBe(false);
    expect(callable("192.0.2.6", "192.0.2.0/24", env)).toBe(true);
  });
});
