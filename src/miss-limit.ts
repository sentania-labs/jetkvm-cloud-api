import { TooManyRequestsError } from "./errors";
import type { Response } from "express";

/**
 * At most `max` misses in any `windowMs` for each key, counted in this
 * process's memory. A miss is taken before the work that may turn out to be
 * one, so that requests at the same moment cannot pass the limit together, and
 * `take` returns a function that gives it back. While `maxKeys` keys have
 * misses, a new key is refused: none is forgotten to make room.
 */
export const missLimit = (options: {
  windowMs: number;
  max: number;
  maxKeys: number;
}) => {
  // When each miss was taken, oldest first
  const misses = new Map<string, number[]>();
  let lastSweep = 0;

  const refuse = (res: Response, seconds: number) => {
    res.set?.("Retry-After", String(Math.ceil(seconds)));
    return new TooManyRequestsError("Too many requests");
  };

  return (key: string, res: Response) => {
    const now = Date.now();
    const recent = (times: number[]) => times.filter(at => at > now - options.windowMs);

    if (!misses.has(key) && misses.size >= options.maxKeys) {
      // At most once a second, so a full map does not cost a scan per request
      if (now - lastSweep >= 1000) {
        lastSweep = now;
        for (const [k, times] of misses) {
          if (recent(times).length === 0) misses.delete(k);
        }
      }
      if (misses.size >= options.maxKeys) throw refuse(res, options.windowMs / 1000);
    }

    const times = recent(misses.get(key) ?? []);
    if (times.length >= options.max) {
      throw refuse(res, (times[0] + options.windowMs - now) / 1000);
    }
    misses.set(key, [...times, now]);

    return () => {
      const left = [...(misses.get(key) ?? [])];
      const at = left.indexOf(now);
      if (at >= 0) left.splice(at, 1);
      if (left.length > 0) misses.set(key, left);
      else misses.delete(key);
    };
  };
};
