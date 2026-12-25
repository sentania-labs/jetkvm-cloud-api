import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";

/** A new self-signed certificate and its key, in PEM. */
export function certificate(ca: boolean) {
  const dir = mkdtempSync(path.join(tmpdir(), "cloud-api-cert-"));
  try {
    const [key, cert] = [path.join(dir, "key.pem"), path.join(dir, "cert.pem")];
    execFileSync(
      "openssl",
      [
        ...["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
        ...["-nodes", "-days", "1", "-subj", "/CN=test", "-keyout", key, "-out", cert],
        ...["-addext", `basicConstraints=critical,CA:${ca ? "TRUE" : "FALSE"}`],
      ],
      { stdio: "ignore" },
    );
    return { key: readFileSync(key, "utf8"), cert: readFileSync(cert, "utf8") };
  } finally {
    rmSync(dir, { recursive: true });
  }
}

type Handler = (req: IncomingMessage, res: ServerResponse, body: string) => void;

/**
 * A KVM that plays its side of enrollment by address: it checks the proof, asks
 * the cloud to be enrolled and answers with the code it got. `on` replaces what
 * it does for a path, for a KVM that does not keep to the contract.
 */
export class FakeKvm {
  authMode: "" | "noPassword" | "password" = "noPassword";
  adopted = false;
  pending = false;
  code = "BCDF-GHJK";
  password = "correct horse";
  /** How long it takes to answer complete, after the cloud took its request. */
  slowMs = 0;
  on: Record<string, Handler> = {};
  requests: { method: string; url: string; body: any }[] = [];
  /** Requests whose connection the caller closed before the answer. */
  hungUp = 0;
  secret = randomBytes(16).toString("hex");
  private server;

  constructor(
    readonly deviceId: string,
    private cloud: () => string,
    tls?: { key: string; cert: string },
  ) {
    const listener = (req: IncomingMessage, res: ServerResponse) => {
      let body = "";
      req.on("data", chunk => (body += chunk));
      req.on("end", () => {
        this.requests.push({
          method: req.method!,
          url: req.url!,
          body: body ? JSON.parse(body) : undefined,
        });
        res.on("close", () => {
          if (!res.writableFinished) this.hungUp++;
        });
        const handler = this.on[req.url!] ?? this.contract;
        handler.call(this, req, res, body);
      });
    };
    this.server = tls ? createTlsServer(tls, listener) : createServer(listener);
  }

  async listen() {
    this.server.listen(0, "127.0.0.1");
    await once(this.server, "listening");
    return (this.server.address() as AddressInfo).port;
  }

  close() {
    this.server.closeAllConnections();
    this.server.close();
  }

  asked(url: string) {
    return this.requests.filter(request => request.url === url);
  }

  /**
   * Asks the cloud to enrol the device, as the firmware does: with the nonce of
   * the complete call that led to it, or without one when it asks on its own.
   */
  async enroll(pairingNonce?: string, secret = this.secret) {
    const response = await fetch(`${this.cloud()}/devices/enrollments`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-real-ip": this.deviceId },
      body: JSON.stringify({
        deviceId: this.deviceId,
        secretHash: createHash("sha256").update(secret).digest("hex"),
        pairingNonce,
      }),
    });
    return (await response.json()) as { userCode: string; expiresAt: string };
  }

  private contract: Handler = async (req, res, body) => {
    const answer = (status: number, json: object) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(json));
    };
    switch (`${req.method} ${req.url}`) {
      case "GET /device/status":
        return answer(200, { isSetup: this.authMode !== "", sku: "jetkvm-v2" });
      case "GET /cloud/pairing": {
        const { authMode, adopted, pending } = this;
        return answer(200, { supported: true, authMode, adopted, pending });
      }
      case "POST /cloud/pairing/start":
        if (this.pending) return answer(409, { error: "pending" });
        this.pending = true;
        return answer(201, {
          pairingId: "pairing-1",
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
        });
      case "POST /cloud/pairing/complete": {
        const proof = JSON.parse(body);
        const proven =
          this.authMode === "password"
            ? proof.password === this.password
            : proof.pairingId === "pairing-1" && proof.code === this.code;
        if (!proven) return answer(403, { error: "wrong proof" });
        const { userCode, expiresAt } = await this.enroll(proof.pairingNonce);
        if (this.slowMs) await new Promise(done => setTimeout(done, this.slowMs));
        return answer(200, { deviceId: this.deviceId, userCode, expiresAt });
      }
      default:
        return answer(404, { error: "not found" });
    }
  };
}
