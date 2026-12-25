import { X509Certificate } from "crypto";
import { readFileSync, statSync } from "fs";
import { networkInterfaces } from "os";
import { inRange, parseIp, parseRange, type Ip, type IpRange } from "./ip";

/**
 * Enrollment by address: the settings, and the one decision about which
 * addresses this server may call. Off unless ENROLLMENT_BY_ADDRESS is "true".
 */

export type PairingSettings = {
  allow: IpRange[];
  ports: number[];
  /** What a KVM is told about this cloud. Never taken from a request. */
  cloudApiUrl: string;
  cloudAppUrl: string;
  extraCaPem?: string;
};

// What a KVM takes: see the extra CA settings of the firmware
const MAX_CA_FILE_BYTES = 128 * 1024;
const MAX_CA_CERTIFICATES = 16;
// Every port is one more connection for each address
export const MAX_PORTS = 4;

const publicUrl = (name: string, value = "") => {
  let url: URL | undefined;
  try {
    url = new URL(value);
  } catch {
    // refused below
  }
  if (
    url?.protocol !== "https:" ||
    // In the text, as the URL parser does not report an empty one of these
    /[?#]|^[^/]*\/\/[^/]*@/.test(value)
  ) {
    throw new Error(
      `${name} must be the https:// address of this cloud, without credentials, query or fragment, when ENROLLMENT_BY_ADDRESS is on`,
    );
  }
  return url.href.replace(/\/+$/, "");
};

/** The CA certificates of a PEM file, and nothing else that is in it. */
const caCertificates = (file: string) => {
  const refuse = (why: string) => new Error(`ENROLLMENT_CA_FILE ${why}`);
  let pem: string;
  try {
    if (statSync(file).size > MAX_CA_FILE_BYTES) throw refuse("is larger than 128 KiB");
    pem = readFileSync(file, "utf8");
  } catch (e) {
    if (e instanceof Error && !("code" in e)) throw e;
    throw refuse("cannot be read");
  }

  // The file is sent to devices, so a private key in it must stop the start
  const labels = [...pem.matchAll(/-----BEGIN ([^-]*)-----/g)].map(([, label]) => label);
  if (labels.length === 0 || labels.some(label => label !== "CERTIFICATE")) {
    throw refuse("must hold CA certificates in PEM, and no PEM block of another kind");
  }
  const blocks =
    pem.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length !== labels.length || blocks.length > MAX_CA_CERTIFICATES) {
    throw refuse(`must hold 1 to ${MAX_CA_CERTIFICATES} complete certificates`);
  }
  return blocks
    .map(block => {
      let certificate: X509Certificate;
      try {
        certificate = new X509Certificate(block);
      } catch {
        throw refuse("holds a certificate that cannot be read");
      }
      if (!certificate.ca) throw refuse("holds a certificate that is not a CA");
      return certificate.toString();
    })
    .join("");
};

const list = (value: string | undefined) =>
  (value ?? "")
    .split(",")
    .map(entry => entry.trim())
    .filter(Boolean);

/** Null when the feature is off. Throws for settings it cannot run with. */
export const pairingSettings = (env = process.env): PairingSettings | null => {
  if (env.ENROLLMENT_BY_ADDRESS !== "true") return null;

  const allow = list(env.ENROLLMENT_ADDRESS_ALLOW).map(entry => {
    const range = entry.includes("/") ? parseRange(entry) : null;
    if (!range) {
      throw new Error(
        `ENROLLMENT_ADDRESS_ALLOW must be a list of CIDRs such as 192.0.2.0/24, with no bits set after the prefix, got "${entry}"`,
      );
    }
    return range;
  });
  if (allow.length === 0) {
    throw new Error(
      "ENROLLMENT_BY_ADDRESS needs ENROLLMENT_ADDRESS_ALLOW, the list of CIDRs this server may call",
    );
  }

  const ports = list(env.ENROLLMENT_ADDRESS_PORTS || "80,443").map(entry => {
    const port = /^[1-9]\d{0,4}$/.test(entry) ? Number(entry) : NaN;
    if (!(port <= 65535)) {
      throw new Error(
        `ENROLLMENT_ADDRESS_PORTS must be a list of ports from 1 to 65535, got "${entry}"`,
      );
    }
    return port;
  });
  if (ports.length === 0) throw new Error("ENROLLMENT_ADDRESS_PORTS has no port in it");
  if (new Set(ports).size > MAX_PORTS) {
    throw new Error(`ENROLLMENT_ADDRESS_PORTS must have at most ${MAX_PORTS} ports`);
  }

  return {
    allow,
    ports: [...new Set(ports)],
    cloudApiUrl: publicUrl("ENROLLMENT_PUBLIC_API_URL", env.ENROLLMENT_PUBLIC_API_URL),
    cloudAppUrl: publicUrl("ENROLLMENT_PUBLIC_APP_URL", env.ENROLLMENT_PUBLIC_APP_URL),
    ...(env.ENROLLMENT_CA_FILE && { extraCaPem: caCertificates(env.ENROLLMENT_CA_FILE) }),
  };
};

// Read once, when the module loads, so a bad value stops the API at startup
export const PAIRING = pairingSettings();

/**
 * Never called, whatever the allow list says: no KVM has these addresses, and
 * a wide CIDR in the list must not open them.
 */
const NEVER = [
  "0.0.0.0/8", // "this host"
  "127.0.0.0/8", // loopback
  "169.254.0.0/16", // link-local, with the metadata service of most clouds
  "224.0.0.0/4", // multicast
  "240.0.0.0/4", // reserved, and broadcast
  "100.100.100.200", // metadata, Alibaba Cloud
  "168.63.129.16", // host services, Azure
  "192.0.0.192", // metadata, Oracle Cloud
  "::/96", // unspecified, loopback and IPv4-compatible
  "fe80::/10", // link-local
  "ff00::/8", // multicast
  "fd00:ec2::/32", // metadata, AWS
  "fd20:ce::/32", // metadata, Google Cloud
  // These carry an IPv4 address that the list would not see
  "::ffff:0:0/96", // IPv4-mapped
  "::ffff:0:0:0/96", // IPv4-translated
  "64:ff9b::/96", // NAT64
  "64:ff9b:1::/48", // NAT64, local use
  "2001::/32", // Teredo
  "2002::/16", // 6to4
].map(text => {
  const range = parseRange(text);
  if (!range) throw new Error(`Not a range: ${text}`);
  return range;
});

/**
 * The addresses of this server: those of its interfaces, read each time as
 * they change, and those of its public URLs when these are addresses. A load
 * balancer or a container host in front of it cannot be seen from here.
 */
const ownAddresses = (settings: PairingSettings) => [
  ...Object.values(networkInterfaces()).flatMap(entries =>
    (entries ?? []).map(entry => entry.address),
  ),
  ...[settings.cloudApiUrl, settings.cloudAppUrl].map(url =>
    new URL(url).hostname.replace(/^\[|\]$/g, ""),
  ),
];

/** Whether this server may call the address. */
export const isCallable = (ip: Ip, settings: PairingSettings) =>
  settings.allow.some(range => inRange(ip, range)) &&
  !NEVER.some(range => inRange(ip, range)) &&
  !ownAddresses(settings).some(own => parseIp(own)?.text === ip.text);
