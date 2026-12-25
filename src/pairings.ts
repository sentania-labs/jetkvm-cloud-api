import { randomBytes } from "crypto";
import { setMaxListeners } from "events";
import express from "express";
import * as jose from "jose";
import {
  claimEnrollment,
  claimingUser,
  deviceName,
  withdrawPairing,
} from "./enrollments";
import {
  ConflictError,
  HttpError,
  InternalServerError,
  NotFoundError,
  UnprocessableEntityError,
} from "./errors";
import { parseIp, parseRange, toIp, type Ip } from "./ip";
import {
  completePairing,
  findKvm,
  startPairing,
  type Kvm,
  type Proof,
  type Refusal,
} from "./kvm-client";
import { isCallable, PAIRING } from "./pairing-config";
import { rateLimit } from "./rate-limit";

/**
 * Enrollment started from the cloud: a signed-in user names the address of a
 * KVM and proves, with the code it shows or its local password, that they may
 * adopt it. The KVM checks the proof and then asks this cloud to be enrolled,
 * as a device does on its own (see enrollments.ts), and that enrollment is
 * claimed for the user. These routes exist only with ENROLLMENT_BY_ADDRESS.
 */

const MAX_ADDRESSES = 256;
// Two IPv6 addresses and a dash
const MAX_ADDRESS_LENGTH = 79;
const MAX_CODE_LENGTH = 16;
const MAX_PASSWORD_LENGTH = 256;

const MAX_CALLS = 8;
// The ports of an address are tried together
const MAX_CONNECTIONS = 16;
const MAX_PAIRS_PER_USER = 4;

const userOf = (req: express.Request) => jose.decodeJwt(req.session?.id_token).sub;

type ErrorCode = Refusal | "not_allowed" | "unsupported" | "claim_failed" | "busy";

const REFUSALS: Record<ErrorCode, [status: number, message: string]> = {
  not_allowed: [403, "This address may not be called"],
  wrong_proof: [403, "The code or the password is wrong"],
  adopted: [409, "The device is already adopted"],
  pending: [409, "The device already has a pending enrollment or pairing"],
  unsupported: [409, "The device's firmware cannot be paired by address"],
  invalid: [422, "The device did not accept the request"],
  rate_limited: [429, "The device allows no more attempts for now"],
  busy: [429, "Too many of your requests are still running"],
  unreachable: [502, "The device cannot be reached"],
  cloud_unreachable: [502, "The device cannot reach this cloud"],
  cloud_tls: [502, "The device does not trust the certificate of this cloud"],
  claim_failed: [502, "The device answered, but its enrollment could not be claimed"],
  timeout: [504, "The device did not answer in time, try again"],
};

/** Answers in the shape of the API's errors, with a code for the UI. */
const refuse = (res: express.Response, error: ErrorCode) => {
  const [status, message] = REFUSALS[error];
  return res.status(status).json({
    name: "PairingError",
    message,
    error,
    ...(error === "timeout" && { retryable: true }),
  });
};

/**
 * For what goes wrong on these routes outside their own checks. The message of
 * the body parser quotes the body, which may hold a password, so none but the
 * fixed messages of the API's own errors goes on to the answer.
 */
export const hideErrors: express.ErrorRequestHandler = (err, req, res, next) => {
  if (err instanceof HttpError) return next(err);
  // The errors of the body parsers have a type, such as "entity.parse.failed"
  if (typeof err?.type === "string") {
    return next(new UnprocessableEntityError("Malformed body"));
  }
  console.error(err);
  return next(new InternalServerError("Internal error"));
};

/** The one address in a body. */
const bodyAddress = (req: express.Request) => {
  const address = (req.body as Record<string, unknown> | undefined)?.address;
  const ip = typeof address === "string" ? parseIp(address) : null;
  if (!ip) throw new UnprocessableEntityError("Invalid address in body");
  return ip;
};

/** The addresses in a body, counted before any of a range is written out. */
const bodyAddresses = (req: express.Request): Ip[] => {
  const invalid = () => new UnprocessableEntityError("Invalid addresses in body");
  const input = (req.body as Record<string, unknown> | undefined)?.addresses;
  if (!Array.isArray(input) || input.length === 0) throw invalid();

  const tooMany = () =>
    new UnprocessableEntityError(`At most ${MAX_ADDRESSES} addresses at a time`);
  if (input.length > MAX_ADDRESSES) throw tooMany();
  const ranges = input.map((entry: unknown) => {
    const range =
      typeof entry === "string" && entry.length <= MAX_ADDRESS_LENGTH
        ? parseRange(entry)
        : null;
    if (!range) throw invalid();
    return range;
  });
  const count = ranges.reduce((sum, { first, last }) => sum + last - first + 1n, 0n);
  if (count > BigInt(MAX_ADDRESSES)) throw tooMany();

  const ips = new Map<string, Ip>();
  for (const { family, first, last } of ranges) {
    for (let value = first; value <= last; value++) {
      const ip = toIp(family, value);
      ips.set(ip.text, ip);
    }
  }
  return [...ips.values()];
};

// By address and not by request, as one request may name 256
export const probeLimit = rateLimit({
  windowMs: 60_000,
  max: 1024,
  key: req => userOf(req) ?? "unknown",
  cost: req => bodyAddresses(req).length,
});

// Room for a whole range of KVMs that share a password, one call for each
const pairPerUser = rateLimit({
  windowMs: 60_000,
  max: 300,
  key: req => userOf(req) ?? "unknown",
});
// Against guessing: next to the limits of the KVM itself
const pairPerAddress = rateLimit({
  windowMs: 60_000,
  max: 10,
  key: req => `${bodyAddress(req).text} ${userOf(req)}`,
});
export const pairLimit: express.RequestHandler = (req, res, next) =>
  pairPerUser(req, res, () => pairPerAddress(req, res, next));

/**
 * Runs at most `max` at a time. The users that wait take turns, one job each,
 * so a user with many jobs does not hold up another with one. A job whose
 * signal aborts before its turn leaves the line and is not run.
 */
export const fairSlots = (max: number) => {
  let running = 0;
  // In the order of their turns: who had one goes to the end
  const lines = new Map<string, (() => void)[]>();
  const fill = () => {
    while (running < max) {
      const [first] = lines;
      if (!first) return;
      const [user, [start, ...rest]] = first;
      lines.delete(user);
      if (rest.length > 0) lines.set(user, rest);
      running++;
      start();
    }
  };

  return async <T>(
    user: string,
    signal: AbortSignal,
    work: () => Promise<T>,
  ): Promise<T | undefined> => {
    if (signal.aborted) return undefined;
    const started = await new Promise<boolean>(resolve => {
      const start = () => {
        signal.removeEventListener("abort", leave);
        resolve(true);
      };
      const leave = () => {
        const rest = (lines.get(user) ?? []).filter(job => job !== start);
        if (rest.length > 0) lines.set(user, rest);
        else lines.delete(user);
        resolve(false);
      };
      signal.addEventListener("abort", leave, { once: true });
      lines.set(user, [...(lines.get(user) ?? []), start]);
      fill();
    });
    if (!started) return undefined;
    try {
      return await work();
    } finally {
      running--;
      fill();
    }
  };
};

// For the whole process, whoever asks. Pairing has its own, so that nobody's
// probe of a large range keeps others from pairing.
// Each opens at most MAX_CONNECTIONS, so both together twice that: with more
// than two ports, fewer addresses are called at a time.
const addressesAtOnce = Math.min(
  MAX_CALLS,
  Math.floor(MAX_CONNECTIONS / (PAIRING?.ports.length ?? 1)),
);
const probeSlot = fairSlots(addressesAtOnce);
const pairSlot = fairSlots(addressesAtOnce);

/**
 * What each user has running. The rate limits count a call when it starts; a
 * call can last 20 seconds, so what still runs is limited as well, or one user
 * could hold every slot.
 */
const running = new Map<string, number>();
const whileCounted = async <T>(key: string, max: number, work: () => Promise<T>) => {
  const count = running.get(key) ?? 0;
  if (count >= max) return "busy" as const;
  running.set(key, count + 1);
  try {
    return await work();
  } finally {
    const left = running.get(key)! - 1;
    if (left > 0) running.set(key, left);
    else running.delete(key);
  }
};

/** Aborts when the client goes away, which ends what was started for it. */
const clientGone = (res: express.Response) => {
  const gone = new AbortController();
  // A probe has a listener for each address
  setMaxListeners(0, gone.signal);
  if (res.closed) gone.abort();
  else res.once("close", () => gone.abort());
  return gone.signal;
};

const probeAnswer = (address: string, kvm: Kvm | undefined, allowed: boolean) => {
  const pairing = kvm?.pairing;
  const reason = !allowed
    ? "not_allowed"
    : !kvm
      ? "unreachable"
      : !pairing
        ? "unsupported"
        : pairing.adopted
          ? "adopted"
          : pairing.pending
            ? "pending"
            : undefined;
  return {
    address,
    reachable: !!kvm,
    supported: !!pairing,
    // Null for what is not known
    authMode: pairing?.authMode ?? null,
    adopted: pairing?.adopted ?? null,
    pending: pairing?.pending ?? null,
    isSetup: kvm?.isSetup ?? null,
    ...(reason && { reason }),
  };
};

export const Probe = async (req: express.Request, res: express.Response) => {
  const ips = bodyAddresses(req);
  const sub = userOf(req);
  const gone = clientGone(res);

  const probed = await whileCounted(`probe ${sub}`, 1, async () => {
    console.log("Probing", ips.length, "addresses for user", sub);
    return Promise.all(
      ips.map(async ip => {
        if (!isCallable(ip, PAIRING!)) return probeAnswer(ip.text, undefined, false);
        // Nobody waits for the rest once the connection is gone
        const kvm = await probeSlot(`${sub}`, gone, () => findKvm(ip.text, gone));
        return probeAnswer(ip.text, kvm, true);
      }),
    );
  });
  return probed === "busy" ? refuse(res, "busy") : res.json(probed);
};

/**
 * Runs `work` with the KVM at the address of the request, or refuses. What
 * `work` returns is why it did not succeed; it answers a success itself.
 */
const withKvm = async (
  req: express.Request,
  res: express.Response,
  work: (
    kvm: Kvm,
    pairing: NonNullable<Kvm["pairing"]>,
    gone: AbortSignal,
  ) => Promise<ErrorCode | void>,
) => {
  const gone = clientGone(res);
  const ip = bodyAddress(req);
  if (!isCallable(ip, PAIRING!)) return refuse(res, "not_allowed");

  const refused = await whileCounted(`pair ${userOf(req)}`, MAX_PAIRS_PER_USER, () =>
    pairSlot(`${userOf(req)}`, gone, async () => {
      const kvm = await findKvm(ip.text, gone);
      if (!kvm) return "unreachable";
      return kvm.pairing ? work(kvm, kvm.pairing, gone) : "unsupported";
    }),
  );
  if (!refused || gone.aborted) return;
  console.log("Pairing", ip.text, "for user", userOf(req), "refused:", refused);
  refuse(res, refused);
};

export const Start = (req: express.Request, res: express.Response) =>
  withKvm(req, res, async (kvm, pairing, gone) => {
    if (pairing.adopted) return "adopted";
    if (pairing.pending) return "pending";
    if (pairing.authMode === "password") {
      res.json({ mode: "password" });
      return;
    }

    const started = await startPairing(kvm, gone);
    // The KVM may be showing a code by now, so this is not one to repeat
    if (started === "timeout") return "unreachable";
    if (typeof started === "string") return started;
    const { pairingId, expiresAt } = started;
    res.status(201).json({ pairingId, mode: "code", expiresAt });
  });

const isText = (value: unknown, max: number): value is string =>
  typeof value === "string" && value.length > 0 && value.length <= max;

/** The proof in a body. No error says what was in it. */
const bodyProof = (body: Record<string, unknown>): Proof => {
  const { pairingId, code, password, setLocalPassword } = body;
  if (password !== undefined) {
    if (
      !isText(password, MAX_PASSWORD_LENGTH) ||
      [pairingId, code, setLocalPassword].some(other => other !== undefined)
    ) {
      throw new UnprocessableEntityError("Invalid password in body");
    }
    return { password };
  }

  if (typeof pairingId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(pairingId)) {
    throw new UnprocessableEntityError("Invalid pairingId in body");
  }
  if (!isText(code, MAX_CODE_LENGTH)) {
    throw new UnprocessableEntityError("Invalid code in body");
  }
  if (setLocalPassword === undefined) return { pairingId, code };
  if (!isText(setLocalPassword, MAX_PASSWORD_LENGTH)) {
    throw new UnprocessableEntityError("Invalid setLocalPassword in body");
  }
  return { pairingId, code, setLocalPassword };
};

export const Complete = async (req: express.Request, res: express.Response) => {
  // All that can be refused here is, before the KVM is asked to do anything
  const body = (req.body ?? {}) as Record<string, unknown>;
  const proof = bodyProof(body);
  const name = deviceName(body.name);
  const { googleId: sub } = await claimingUser(userOf(req));

  return withKvm(req, res, async (kvm, pairing, gone) => {
    if (pairing.adopted) return "adopted";
    // A password goes only to a KVM that asks for one, and a new one only to a
    // KVM that has none yet
    if ("password" in proof !== (pairing.authMode === "password")) return "wrong_proof";
    if ("setLocalPassword" in proof && pairing.authMode !== "") return "invalid";

    // While the KVM is asked, its own request for an enrollment arrives here:
    // nothing is locked and no transaction is open until it has answered
    const nonce = randomBytes(32).toString("hex");
    let claimed: Awaited<ReturnType<typeof claimEnrollment>> | undefined;
    try {
      const enrolled = await completePairing(kvm, proof, nonce, gone);
      if (typeof enrolled === "string") return enrolled;

      // The KVM could name the code of any device. Only the enrollment that was
      // asked for with this call's nonce is claimed, and only for a client that
      // is still there to learn of it.
      const { deviceId, userCode } = enrolled;
      const pairingCall = { nonce, deviceId, signal: gone };
      claimed = await claimEnrollment(sub, userCode, name, pairingCall);
      res.json(claimed);
    } catch (e) {
      if (e instanceof NotFoundError) return "claim_failed";
      if (e instanceof ConflictError) return "adopted";
      throw e;
    } finally {
      // So the KVM learns with its next poll that it can be paired again
      if (!claimed) {
        await withdrawPairing(nonce).catch(e =>
          console.error("Could not withdraw an enrollment by address:", e),
        );
      }
    }
  });
};
