import { type NextFunction, type Request, type Response } from "express";
import { TooManyRequestsError } from "./errors";

/**
 * The address of the client behind the reverse proxy: the header named by
 * REAL_IP_HEADER when it is set, as the device WebSocket does, and otherwise
 * the socket's peer. X-Forwarded-For is not used, because with `trust proxy`
 * on, a client can put anything in front of what the proxy appends.
 */
export const clientAddress = (req: Request): string => {
  const header = process.env.REAL_IP_HEADER?.toLowerCase();
  const forwarded = header && req.headers?.[header];
  const address = Array.isArray(forwarded) ? forwarded[0] : forwarded;
  return address || req.socket?.remoteAddress || "unknown";
};

// The most keys one limiter tracks; past it, new keys are refused until windows
// end, or the oldest window is forgotten
const MAX_KEYS = 10_000;

/**
 * A fixed-window limit of `max` requests per `windowMs` for each key. Counts
 * live in this process's memory, so with several instances each one enforces
 * the limit on its own. A request counts as one, or as `cost` says.
 * `whenFull` is for windows too long to refuse every new key until one ends.
 */
export const rateLimit = (options: {
  windowMs: number;
  max: number;
  key: (req: Request) => string;
  cost?: (req: Request) => number;
  whenFull?: "refuse" | "forget-oldest";
}) => {
  const windows = new Map<string, { count: number; resetAt: number }>();
  let lastSweep = 0;

  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();

    const key = options.key(req);
    const cost = options.cost?.(req) ?? 1;
    let window = windows.get(key);
    if (!window || window.resetAt <= now) {
      if (!window && windows.size >= MAX_KEYS) {
        // Drop spent windows; if every key is still live, refuse the new one
        // (at most once a second, so a full map does not cost a scan per request)
        if (now - lastSweep >= 1000) {
          lastSweep = now;
          for (const [k, w] of windows) if (w.resetAt <= now) windows.delete(k);
        }
        if (windows.size >= MAX_KEYS && options.whenFull === "forget-oldest") {
          const [oldest] = windows.keys();
          windows.delete(oldest);
        }
        if (windows.size >= MAX_KEYS) {
          res.set?.("Retry-After", String(Math.ceil(options.windowMs / 1000)));
          throw new TooManyRequestsError("Too many requests");
        }
      }
      window = { count: 0, resetAt: now + options.windowMs };
      // Deleted first, so the map stays in the order the windows started
      windows.delete(key);
      windows.set(key, window);
    }

    window.count += cost;
    if (window.count > options.max) {
      res.set?.("Retry-After", String(Math.ceil((window.resetAt - now) / 1000)));
      throw new TooManyRequestsError("Too many requests");
    }
    next();
  };
};
