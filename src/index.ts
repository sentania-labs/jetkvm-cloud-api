import express from "express";
import cors from "cors";
import cookieSession from "cookie-session";
import * as jose from "jose";
import helmet from "helmet";
import 'dotenv/config';
import "./env";

import * as Devices from "./devices";
import * as Enrollments from "./enrollments";
import * as Pairings from "./pairings";
import * as OIDC from "./oidc";
import * as Webrtc from "./webrtc";
import * as Releases from "./releases";

import { HttpError } from "./errors";
import { authenticated, bearerToken } from "./auth";
import { prisma } from "./db";
import { oidcSettings } from "./oidc-config";
import { baseUrl, bucketName, r2Configured, s3Client } from "./s3";
import { createReleaseSyncRunner, scheduleReleaseSync } from "./release-sync";
import { initializeWebRTCSignaling } from "./webrtc-signaling";
import { cloudUi } from "./ui";
import { PAIRING } from "./pairing-config";

declare global {
  namespace NodeJS {
    interface ProcessEnv {
      NODE_ENV: "development" | "production";
      PORT: string;

      API_HOSTNAME: string;
      APP_HOSTNAME: string;
      COOKIE_SECRET: string;

      // The login provider: any OIDC provider, or Google when OIDC_* is not
      // set. See src/oidc-config.ts and docs/login-providers.md.
      OIDC_ISSUER?: string;
      OIDC_CLIENT_ID?: string;
      OIDC_CLIENT_SECRET?: string;
      GOOGLE_CLIENT_ID?: string;
      GOOGLE_CLIENT_SECRET?: string;

      // We use Cloudflare STUN & TURN server for cloud users
      CLOUDFLARE_TURN_ID: string;
      CLOUDFLARE_TURN_TOKEN: string;

      // We use R2 for storing releases
      R2_ENDPOINT: string;
      R2_ACCESS_KEY_ID: string;
      R2_SECRET_ACCESS_KEY: string;
      R2_BUCKET: string;
      R2_CDN_URL: string;

      CORS_ORIGINS: string;

      // Real IP
      REAL_IP_HEADER: string;
      ICE_SERVERS: string;

      ALLOWED_IDENTITIES?: string;
      RELEASE_SYNC_TOKEN?: string;
      ENROLLMENT_PENDING_LIST?: string;
      ENROLLMENT_TTL_SECONDS?: string;

      // Enrollment by address. See src/pairing-config.ts and the README.
      ENROLLMENT_BY_ADDRESS?: string;
      ENROLLMENT_ADDRESS_ALLOW?: string;
      ENROLLMENT_ADDRESS_PORTS?: string;
      ENROLLMENT_PUBLIC_API_URL?: string;
      ENROLLMENT_PUBLIC_APP_URL?: string;
      ENROLLMENT_CA_FILE?: string;
    }
  }
}

const PORT = process.env.PORT || 3000;

const app = express();
app.use(helmet());
app.disable("x-powered-by");

const ui = cloudUi();
if (ui) app.use(ui);

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(
  cors({
    origin: process.env.CORS_ORIGINS?.split(",") || [
      "https://app.jetkvm.com",
      "http://localhost:5173",
    ],
    credentials: true,
  }),
);
export const cookieSessionMiddleware = cookieSession({
  name: "session",
  path: "/",
  httpOnly: true,
  keys: [process.env.COOKIE_SECRET],
  secure: process.env.NODE_ENV === "production",
  sameSite: "strict",
  maxAge: 24 * 60 * 60 * 1000, // 24 hours
});

app.use(cookieSessionMiddleware);

// express-session won't sent the cookie, as it's `secure` and `secureProxy` is set to true
// DO Apps doesn't send a X-Forwarded-Proto header, so we simply need to make a blanket trust
app.set("trust proxy", true);

app.get("/", (req, res) => {
  return res.status(200).send("OK");
});

app.get("/healthz", (req, res) => {
  return res.status(200).send({
    ready: true,
    time: new Date()
  })
});

app.get(
  "/me",
  authenticated,
  async (req: express.Request, res: express.Response) => {
    const idToken = req.session?.id_token;
    const { sub } = jose.decodeJwt(idToken);

    const user = await prisma.user.findUnique({
      where: { googleId: sub },
      select: { picture: true, email: true },
    });

    return res.json({ ...user, sub });
  },
);

if (r2Configured) {
  // One sync at a time, shared by the scheduled tick and the upload script's
  // POST /releases/sync. The route exists only with a token configured.
  const releaseSync = createReleaseSyncRunner({ prisma, s3Client }, { bucketName, baseUrl });

  app.get("/releases", Releases.Retrieve);
  app.get(
    "/releases/system_recovery/latest",
    Releases.RetrieveLatestSystemRecovery,
  );
  app.get("/releases/app/latest", Releases.RetrieveLatestApp);
  if (process.env.RELEASE_SYNC_TOKEN) {
    app.post(
      "/releases/sync",
      bearerToken(process.env.RELEASE_SYNC_TOKEN),
      Releases.Sync(releaseSync),
    );
  }

  // Register new R2 releases at the default rollout, now and every 30 minutes.
  scheduleReleaseSync(releaseSync);
} else {
  console.log("R2 is not configured: no /releases routes and no release sync");
}

app.get("/devices", authenticated, Devices.List);
// Before /devices/:id, which would take "enrollments" for a device id
app.post("/devices/enrollments", Enrollments.createLimit, Enrollments.Create);
app.post("/devices/enrollments/poll", Enrollments.pollLimit, Enrollments.Poll);
app.post("/devices/enrollments/cancel", Enrollments.cancelLimit, Enrollments.Cancel);
app.post("/devices/enrollments/claim", authenticated, Enrollments.userLimit, Enrollments.Claim);
app.post("/devices/enrollments/reject", authenticated, Enrollments.userLimit, Enrollments.Reject);
app.get("/devices/enrollments/lookup", authenticated, Enrollments.userLimit, Enrollments.Lookup);
app.get("/devices/enrollments/screen", authenticated, Enrollments.userLimit, Enrollments.Screen);
app.get("/devices/enrollments/settings", authenticated, Enrollments.Settings);
app.get("/devices/enrollments", authenticated, Enrollments.List);
if (PAIRING) {
  app.post("/devices/pairings/probe", authenticated, Pairings.probeLimit, Pairings.Probe);
  app.post("/devices/pairings", authenticated, Pairings.pairLimit, Pairings.Start);
  app.post("/devices/pairings/complete", authenticated, Pairings.pairLimit, Pairings.Complete);
  // Also gets the errors of the body parsers above for these paths
  app.use("/devices/pairings", Pairings.hideErrors);
}
app.get("/devices/:id", authenticated, Devices.Retrieve);
app.post("/devices/token", Devices.Token);
app.put("/devices/:id", authenticated, Devices.Update);
app.delete("/devices/:id", Devices.Delete);

app.post("/webrtc/session", authenticated, Webrtc.CreateSession);
app.post("/webrtc/ice_config", authenticated, Webrtc.CreateIceCredentials);
app.post(
  "/webrtc/turn_activity",
  authenticated,
  Webrtc.CreateTurnActivity,
);

app.get("/oidc/config", OIDC.Config);
app.post("/oidc/google", OIDC.Google);
app.get("/oidc/callback_o", OIDC.Callback);
app.get("/oidc/callback", (req, res) => {
  /*
   * We set the session cookie in the /oidc/google route as a part of 302 redirect to the OIDC login page
   * When the OIDC provider redirects back to the /oidc/callback route, the session cookie won't be sent as it seen by the browser as a new session,
   * and SameSite=Lax|Strict doesn't regard it as a same-site request.
   *
   * One solution, is to simply to use SameSite=None; Secure. Not nice for CSRF, and safari doesn't like it.
   * Another solution is to simply return 200 and then redirect with HTML to the /oidc/callback_o route, which will have the session cookie.
   * We went with the latter, and now we can have SameSite=Strict cookies:
   * https://stackoverflow.com/questions/42216700/how-can-i-redirect-after-oauth2-with-samesite-strict-and-still-get-my-cookies
   * */
  const callbackUrl = req.url.replace("/oidc/callback", "/oidc/callback_o");
  return res.send(
    `<html>
      <head>
        <meta http-equiv="refresh" content="0; URL='${callbackUrl}'"/>
        <script>
          // Initial theme setup
          document.documentElement.classList.toggle(
            "dark",
            localStorage.theme === "dark" ||
              (!("theme" in localStorage) &&
                window.matchMedia("(prefers-color-scheme: dark)").matches),
          );

          // Listen for system theme changes
          window
            .matchMedia("(prefers-color-scheme: dark)")
            .addEventListener("change", ({ matches }) => {
              if (!("theme" in localStorage)) {
                // Only auto-switch if user hasn't manually set a theme
                document.documentElement.classList.toggle("dark", matches);
              }
            });
        </script>
        <style>
          body {background-color: #0f172a;}
        </style>
      </head>
      <body></body>
    </html>`,
  );
});

app.post(
  "/logout",
  (req: express.Request, res: express.Response) => {
    req.session = null;
    return res.json({ message: "Logged out" });
  }
);

// Error-handling middleware
app.use(
  (
    err: HttpError | Error,
    req: express.Request,
    res: express.Response,
    next: express.NextFunction,
  ): void => {
    const isProduction = process.env.NODE_ENV === "production";
    const statusCode = err instanceof HttpError ? err.status : 500;

    // Build the error response payload
    const payload = {
      name: err.name,
      message: err.message,
      ...(err instanceof HttpError && err.error && { error: err.error }),
      ...(isProduction ? {} : { stack: err.stack }),
    };

    // body-parser attaches the request body to its errors, and the message of
    // a JSON syntax error quotes a piece of it: neither goes to the log
    console.error("body" in err ? `${err.name}: ${(err as { type?: string }).type}` : err);

    res.status(statusCode).json(payload);
  },
);

try {
  oidcSettings();
} catch (error) {
  console.error((error as Error).message);
  process.exit(1);
}

const server = app.listen(PORT, () => {
  console.log("Server started on port " + PORT);
});

initializeWebRTCSignaling(server);
