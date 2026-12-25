import { isIPv6 } from "net";

/** A literal IP address. `text` is its one accepted spelling. */
export type Ip = { family: 4 | 6; value: bigint; text: string };

/** The addresses from `first` to `last`, both included. */
export type IpRange = { family: 4 | 6; first: bigint; last: bigint };

const formatIp = (family: 4 | 6, value: bigint) => {
  if (family === 4) {
    return [24n, 16n, 8n, 0n].map(shift => (value >> shift) & 0xffn).join(".");
  }
  const groups = value.toString(16).padStart(32, "0").match(/.{4}/g)!;
  // The URL parser writes an IPv6 address the way RFC 5952 asks for
  return new URL(`http://[${groups.join(":")}]`).hostname.slice(1, -1);
};

export const toIp = (family: 4 | 6, value: bigint): Ip => ({
  family,
  value,
  text: formatIp(family, value),
});

/**
 * Reads an address in its canonical spelling, and nothing else: no names, no
 * decimal, octal, hex or shortened IPv4, no leading zeros, no zone ID, no IPv6
 * with a dotted IPv4 part, in capitals or not fully shortened. What is
 * compared with the allow list is then what the socket connects to, however
 * the resolver of the system reads the other spellings.
 */
export const parseIp = (text: string): Ip | null => {
  const octets = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text)?.slice(1);
  if (octets) {
    if (octets.some(octet => Number(octet) > 255)) return null;
    const ip = toIp(
      4,
      octets.reduce((value, octet) => value * 256n + BigInt(octet), 0n),
    );
    return ip.text === text ? ip : null;
  }

  if (!/^[0-9a-f:]{2,39}$/.test(text) || !isIPv6(text)) return null;
  const [head, tail] = text.split("::").map(half => half.split(":").filter(Boolean));
  const groups = tail
    ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail]
    : head;
  const ip = toIp(6, BigInt(`0x${groups.map(group => group.padStart(4, "0")).join("")}`));
  return ip.text === text ? ip : null;
};

/** Reads an address, a range "first-last" or a CIDR whose host bits are zero. */
export const parseRange = (text: string): IpRange | null => {
  const cidr = /^([^/]+)\/(0|[1-9]\d{0,2})$/.exec(text);
  if (cidr) {
    const ip = parseIp(cidr[1]);
    const hostBits = ip && (ip.family === 4 ? 32 : 128) - Number(cidr[2]);
    if (!ip || hostBits === null || hostBits < 0) return null;
    const size = 1n << BigInt(hostBits);
    if (ip.value % size !== 0n) return null;
    return { family: ip.family, first: ip.value, last: ip.value + size - 1n };
  }

  const ends = text.split("-");
  if (ends.length > 2) return null;
  const first = parseIp(ends[0]);
  const last = parseIp(ends[ends.length - 1]);
  if (!first || !last || first.family !== last.family || first.value > last.value) {
    return null;
  }
  return { family: first.family, first: first.value, last: last.value };
};

export const inRange = (ip: Ip, range: IpRange) =>
  ip.family === range.family && ip.value >= range.first && ip.value <= range.last;
