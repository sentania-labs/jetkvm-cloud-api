import type { Request, Response } from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { TooManyRequestsError } from "../src/errors";
import { clientAddress, rateLimit } from "../src/rate-limit";

function request(address: string, headers: Record<string, string> = {}): Request {
  return { headers, socket: { remoteAddress: address } } as unknown as Request;
}

const response = () =>
  ({ set: vi.fn() }) as unknown as Response & { set: ReturnType<typeof vi.fn> };

describe("rateLimit", () => {
  const limit = rateLimit({ windowMs: 1000, max: 2, key: req => clientAddress(req) });

  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllEnvs();
  });

  it("lets a key make max requests per window and then refuses with Retry-After", () => {
    const next = vi.fn();
    const res = response();
    limit(request("192.0.2.1"), res, next);
    limit(request("192.0.2.1"), res, next);
    expect(next).toHaveBeenCalledTimes(2);

    expect(() => limit(request("192.0.2.1"), res, next)).toThrow(TooManyRequestsError);
    expect(next).toHaveBeenCalledTimes(2);
    expect(res.set).toHaveBeenCalledWith("Retry-After", "1");
  });

  it("counts each key on its own and starts a new window when the old one ends", () => {
    const next = vi.fn();
    const res = response();
    limit(request("192.0.2.2"), res, next);
    limit(request("192.0.2.2"), res, next);
    limit(request("192.0.2.3"), res, next);
    expect(next).toHaveBeenCalledTimes(3);

    vi.advanceTimersByTime(1001);
    limit(request("192.0.2.2"), res, next);
    expect(next).toHaveBeenCalledTimes(4);
  });

  it("keys on the configured real IP header, and not on X-Forwarded-For", () => {
    vi.stubEnv("REAL_IP_HEADER", "X-Real-IP");
    const proxied = (realIp: string, forwarded: string) =>
      request("198.51.100.1", { "x-real-ip": realIp, "x-forwarded-for": forwarded });

    expect(clientAddress(proxied("192.0.2.4", "203.0.113.9"))).toBe("192.0.2.4");
    expect(clientAddress(request("198.51.100.1", { "x-real-ip": "" }))).toBe(
      "198.51.100.1",
    );

    vi.stubEnv("REAL_IP_HEADER", "");
    expect(clientAddress(proxied("192.0.2.4", "203.0.113.9"))).toBe("198.51.100.1");
  });

  it("tracks at most 10000 keys: when full it sweeps spent windows and then refuses new keys", () => {
    const next = vi.fn();
    const res = response();
    const wide = rateLimit({ windowMs: 1000, max: 5, key: req => clientAddress(req) });
    const fill = (from: number, to: number) => {
      for (let n = from; n < to; n++) wide(request(`key-${n}`), res, next);
    };

    fill(0, 10_000);
    expect(() => wide(request("key-new"), res, next)).toThrow(TooManyRequestsError);
    expect(res.set).toHaveBeenCalledWith("Retry-After", "1");
    // A key that is already tracked is still counted and answered
    expect(() => wide(request("key-0"), res, next)).not.toThrow();

    vi.advanceTimersByTime(1001);
    expect(() => wide(request("key-new"), res, next)).not.toThrow();
    fill(0, 100);
    expect(next).toHaveBeenCalledTimes(10_000 + 1 + 1 + 100);
  });

  it("forgets the window that started first when it is full, if told to", () => {
    const next = vi.fn();
    const wide = rateLimit({
      windowMs: 1000,
      max: 1,
      key: req => clientAddress(req),
      whenFull: "forget-oldest",
    });
    const ask = (key: string) => wide(request(key), response(), next);

    ask("key-0");
    vi.advanceTimersByTime(600);
    for (let n = 1; n < 10_000; n++) ask(`key-${n}`);
    // key-0 starts a window again, so key-1 is now the oldest
    vi.advanceTimersByTime(500);
    ask("key-0");

    expect(() => ask("key-new")).not.toThrow();

    // The others are still counted, and key-1 starts over
    for (const key of ["key-0", "key-2", "key-9999", "key-new"]) {
      expect(() => ask(key), key).toThrow(TooManyRequestsError);
    }
    expect(() => ask("key-1")).not.toThrow();
  });
});
