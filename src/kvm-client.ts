import * as http from "http";
import * as https from "https";
import { setTimeout as sleep } from "timers/promises";
import { z } from "zod";
import { parseIp } from "./ip";
import { isCallable, PAIRING } from "./pairing-config";

/**
 * Calls a KVM at an address that a user typed. This is the only code that
 * does, and it is closed by construction: an address of the allow list, a port
 * of the settings, one of four fixed requests, no redirects, and an answer of
 * which only the checked fields leave this file. The KVM is not trusted: it
 * may be anything that listens there.
 */

const REQUESTS = {
  status: { method: "GET", path: "/device/status" },
  pairing: { method: "GET", path: "/cloud/pairing" },
  start: { method: "POST", path: "/cloud/pairing/start" },
  complete: { method: "POST", path: "/cloud/pairing/complete" },
} as const;

const CALL_TIMEOUT_MS = 3_000;
// The KVM answers complete only after its own request to this cloud returned
const COMPLETE_TIMEOUT_MS = 20_000;
const MAX_ANSWER_BYTES = 16 * 1024;
const MAX_HEADER_BYTES = 8 * 1024;

/** `json` is undefined when the body is not JSON. */
type Answer = { status: number; json: unknown };

/**
 * One request. "failed" is every way to get no usable HTTP answer, on purpose
 * without a reason. "timeout" is a KVM that was connected and did not finish
 * its answer in time; its connection is closed, which tells it to give up. So
 * is that of a call whose signal aborts, which is "failed".
 */
const send = (
  address: string,
  port: number,
  request: keyof typeof REQUESTS,
  timeoutMs: number,
  signal: AbortSignal,
  body?: object,
): Promise<Answer | "failed" | "timeout"> => {
  // Checked where the socket is opened, whatever the callers checked before
  const ip = parseIp(address);
  if (!PAIRING || !ip || !isCallable(ip, PAIRING) || !PAIRING.ports.includes(port)) {
    throw new Error("Refused to call an address that is not allowed");
  }

  if (signal.aborted) return Promise.resolve("failed");
  return new Promise(resolve => {
    const payload = body && JSON.stringify(body);
    const options: https.RequestOptions = {
      ...REQUESTS[request],
      host: ip.text,
      port,
      family: ip.family,
      // A connection of its own, so nothing here is shared with other requests
      agent: false,
      maxHeaderSize: MAX_HEADER_BYTES,
      headers: payload
        ? {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(payload),
          }
        : {},
    };
    const tls = port === 443;
    const req = tls
      ? https.request({
          ...options,
          // A KVM signs its own certificate, and the user gave an address, so
          // there is nothing to verify it against. This is for this request
          // only: it must not reach an agent or a request to anything else.
          rejectUnauthorized: false,
        })
      : http.request(options);

    const finish = (result: Answer | "failed" | "timeout") => {
      clearTimeout(connecting);
      clearTimeout(answering);
      signal.removeEventListener("abort", abort);
      resolve(result);
      req.destroy();
    };
    const abort = () => finish("failed");
    signal.addEventListener("abort", abort);
    const connecting = setTimeout(finish, Math.min(CALL_TIMEOUT_MS, timeoutMs), "failed");
    // For the headers and the body together, so a slow trickle does not extend it
    const answering = setTimeout(finish, timeoutMs, "timeout");

    // Stays for the errors that come after the result
    req.on("error", () => finish("failed"));
    req.on("close", () => finish("failed"));
    req.on("upgrade", () => finish("failed"));
    req.on("socket", socket =>
      socket.once(tls ? "secureConnect" : "connect", () => clearTimeout(connecting)),
    );
    req.on("response", res => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("error", () => finish("failed"));
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_ANSWER_BYTES) return finish("failed");
        chunks.push(chunk);
      });
      res.on("end", () => {
        let json: unknown;
        try {
          json = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch {
          // left undefined
        }
        finish({ status: res.statusCode ?? 0, json });
      });
    });
    req.end(payload);
  });
};

const statusAnswer = z.object({ isSetup: z.boolean() });
const pairingAnswer = z.object({
  supported: z.literal(true),
  authMode: z.enum(["", "noPassword", "password"]),
  adopted: z.boolean(),
  pending: z.boolean(),
});
const startAnswer = z.object({
  pairingId: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/),
  expiresAt: z
    .string()
    .max(64)
    .refine(value => !Number.isNaN(Date.parse(value)))
    .transform(value => new Date(value).toISOString()),
});
const completeAnswer = z.object({
  deviceId: z.string().regex(/^[\x20-\x7e]{1,128}$/),
  userCode: z.string().max(16),
});

/** The body of a 200, reduced to the fields of the schema. */
const read = <T>(
  answer: Answer | "failed" | "timeout",
  schema: z.ZodType<T>,
  status = 200,
) => {
  if (typeof answer === "string" || answer.status !== status) return undefined;
  return schema.safeParse(answer.json).data;
};

export type Kvm = {
  address: string;
  port: number;
  isSetup: boolean;
  /** Undefined when the firmware has no pairing routes. */
  pairing?: z.infer<typeof pairingAnswer>;
};

const askPort = async (
  address: string,
  port: number,
  until: number,
  signal: AbortSignal,
) => {
  // Every firmware has this one, so anything else that listens is left alone after it
  const status = read(
    await send(address, port, "status", CALL_TIMEOUT_MS, signal),
    statusAnswer,
  );
  const left = until - performance.now();
  if (!status || left <= 0) return undefined;
  const answer = await send(address, port, "pairing", left, signal);
  if (typeof answer === "string") return undefined;
  const kvm: Kvm = { address, port, ...status, pairing: read(answer, pairingAnswer) };
  return kvm;
};

/**
 * The KVM at the address, on the port to talk to it: 443 when it serves TLS.
 * Undefined for all else, after the same time each time, so neither the
 * answer nor how long it took tells a closed port from a filtered one or from
 * another service.
 */
export const findKvm = async (
  address: string,
  signal: AbortSignal,
): Promise<Kvm | undefined> => {
  // Not the wall clock, which can be set back meanwhile
  const until = performance.now() + CALL_TIMEOUT_MS;
  const found = (
    await Promise.all(PAIRING!.ports.map(port => askPort(address, port, until, signal)))
  ).filter((kvm): kvm is Kvm => kvm !== undefined);
  const rank = (kvm: Kvm) => (kvm.pairing ? 2 : 0) + (kvm.port === 443 ? 1 : 0);
  const [best] = found.sort((a, b) => rank(b) - rank(a));
  if (!best) {
    const left = Math.max(0, until - performance.now());
    // Rejects when the signal aborts: nobody is left to hide the time from
    await sleep(left, undefined, { signal }).catch(() => {});
  }
  return best;
};

export type Refusal =
  | "adopted"
  | "pending"
  | "wrong_proof"
  | "rate_limited"
  | "invalid"
  | "cloud_unreachable"
  | "cloud_tls"
  | "timeout"
  | "unreachable";

/** Why a KVM did not do what it was asked: one of ours, never its own words. */
const refusal = (answer: Answer | "failed" | "timeout"): Refusal => {
  if (answer === "timeout") return "timeout";
  if (answer === "failed") return "unreachable";
  const error = z.object({ error: z.string() }).safeParse(answer.json).data?.error;
  switch (answer.status) {
    case 400:
    case 422:
      return "invalid";
    case 403:
      return "wrong_proof";
    case 409:
      return error === "adopted" || error === "pending" ? error : "unreachable";
    case 429:
      return "rate_limited";
    case 502:
      return error === "cloud_unreachable" || error === "cloud_tls"
        ? error
        : "unreachable";
    default:
      return "unreachable";
  }
};

export const startPairing = async ({ address, port }: Kvm, signal: AbortSignal) => {
  const answer = await send(address, port, "start", CALL_TIMEOUT_MS, signal, {});
  return read(answer, startAnswer, 201) ?? refusal(answer);
};

export type Proof =
  | { password: string }
  | { pairingId: string; code: string; setLocalPassword?: string };

export const completePairing = async (
  { address, port }: Kvm,
  proof: Proof,
  pairingNonce: string,
  signal: AbortSignal,
) => {
  const { cloudApiUrl, cloudAppUrl, extraCaPem } = PAIRING!;
  const answer = await send(address, port, "complete", COMPLETE_TIMEOUT_MS, signal, {
    ...proof,
    cloudApiUrl,
    cloudAppUrl,
    extraCaPem,
    // The KVM sends it on with its own request, which ties that to this call
    pairingNonce,
    // The enrollment is claimed at once, so nobody would look at the image
    sendScreen: false,
  });
  return read(answer, completeAnswer) ?? refusal(answer);
};
