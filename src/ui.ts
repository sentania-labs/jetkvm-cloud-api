import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, rmSync } from "node:fs";
import { mkdir, mkdtemp, rename, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { gunzip as gunzipCallback } from "node:zlib";
import type { NextFunction, Request, RequestHandler, Response } from "express";
import { LRUCache } from "lru-cache";
import semver from "semver";

/*
 * Serves the cloud web UI on the API's own origin, for a self-hosted cloud.
 * As on the hosted cloud, there is one build per firmware version under
 * /v/<version>/, and the UI picks the version for the device it connects to.
 *
 *   UI_DIR           builds that come with the image, in <UI_DIR>/v/<version>/; read only
 *   UI_DOWNLOAD_DIR  where a version that is not on disk is downloaded to
 *   UI_DOWNLOAD_URL  where it is downloaded from, the kvm GitHub releases by default
 *   UI_DEFAULT_VERSION  the version that a page load outside /v/ goes to, fetched at start
 *
 * Without UI_DEFAULT_VERSION, such a page load goes to the newest stable version
 * on disk, or to the newest prerelease when there is no stable one.
 *
 * The hosted cloud sets none of them and serves no UI.
 */

const MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 256 * 1024 * 1024;
const MAX_PARALLEL_DOWNLOADS = 2;
const RETRY_FAILED_DOWNLOAD_MS = 10 * 60 * 1000;
// How long a page load waits for UI_DEFAULT_VERSION when there is no other version
const DEFAULT_WAIT_MS = 10 * 1000;
// Paths that a browser opens, but that belong to the API only; in any case of
// letters, as the API's routes match
const API_ONLY = /^\/(oidc|healthz|releases)(\/|$)/i;

const gunzip = promisify(gunzipCallback);

/** A plain version, such as 0.5.13 or 0.5.13-dev.1: semver.valid also accepts "v0.5.13" or "0.5.13+b", but changes them. */
function isUiVersion(version: string): boolean {
  return version.length <= 64 && semver.valid(version) === version;
}

/** The highest stable version, else the highest prerelease; undefined if there is none. */
function newest(versions: Iterable<string>): string | undefined {
  const sorted = semver.rsort([...versions]);
  return sorted.find(v => !semver.prerelease(v)) ?? sorted[0];
}

/**
 * The part of a request's path that a redirect to a version carries over, without
 * any /v/<version> before it. Undefined unless it is plain, so that it means the
 * same to every reader: no backslash, no empty or dot segment, no encoded slash
 * or backslash.
 */
function carriedPath(url: string): string | undefined {
  const rest = url.split("?", 1)[0].replace(/^\/v\/[^/]*/, "") || "/";
  const plain =
    rest.startsWith("/") &&
    !/\\|\/\/|%2f|%5c/i.test(rest) &&
    !rest.split("/").some(segment => /^(\.|%2e){1,2}$/i.test(segment));
  return plain ? rest : undefined;
}

/**
 * Redirects a request to its carried path under /v/<version>/, with its query as
 * it is. False, with no answer sent, if there is no plain path to carry or the
 * result would leave that folder.
 */
function redirectToVersion(req: Request, res: Response, version: string): boolean {
  const rest = carriedPath(req.url);
  if (rest === undefined) return false;
  const target = `/v/${version}${rest}`;
  if (!new URL(target, "http://localhost").pathname.startsWith(`/v/${version}/`)) {
    return false;
  }
  const query = req.url.indexOf("?");
  res.redirect(302, query < 0 ? target : target + req.url.slice(query));
  return true;
}

/**
 * Adds the versions in <dir>/v/. In the download folder, it also removes the
 * folders of an unpack that did not finish; UI_DIR is read only.
 */
function scan(dir: string, found: Map<string, string>, removeUnfinished: boolean) {
  let entries: string[];
  try {
    entries = readdirSync(path.join(dir, "v"));
  } catch {
    return;
  }
  for (const entry of entries) {
    const folder = path.join(dir, "v", entry);
    if (entry.startsWith(".tmp-")) {
      if (removeUnfinished) rmSync(folder, { recursive: true, force: true });
    } else if (isUiVersion(entry) && !found.has(entry)) found.set(entry, folder);
  }
}

async function fetchAtMost(url: string, maxBytes: number): Promise<Buffer> {
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000) });
  if (!response.ok || !response.body) throw new Error(`${url}: HTTP ${response.status}`);
  const tooLarge = new Error(`${url}: larger than ${maxBytes} bytes`);
  if (Number(response.headers.get("content-length")) > maxBytes) throw tooLarge;
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > maxBytes) throw tooLarge;
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

/**
 * Writes the files and folders of a tar archive under `dir`. Throws on any
 * other kind of entry (links, devices) and on a name that is absolute or has
 * a ".." part.
 */
async function untar(tar: Buffer, dir: string) {
  let longName: string | undefined; // from a GNU long name entry or a pax header
  for (let offset = 0; offset + 512 <= tar.length; ) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every(byte => byte === 0)) break;
    const text = (start: number, length: number) =>
      header
        .subarray(start, start + length)
        .toString("utf8")
        .replace(/\0.*$/s, "");
    const size = parseInt(text(124, 12).trim() || "0", 8);
    // A negative size would not move on to the next header, so the loop would not end
    if (!Number.isSafeInteger(size) || size < 0 || offset + 512 + size > tar.length) {
      throw new Error("Broken tar header");
    }
    const type = text(156, 1) || "0";
    const body = tar.subarray(offset + 512, offset + 512 + size);
    offset += 512 + Math.ceil(size / 512) * 512;

    if (type === "L") {
      longName = body.toString("utf8").replace(/\0.*$/s, "");
      continue;
    }
    if (type === "x") {
      longName =
        /(?:^|\n)\d+ path=([^\n]*)\n/.exec(body.toString("utf8"))?.[1] ?? longName;
      continue;
    }
    if (type === "g") continue;

    // Only the POSIX format has a name prefix; the GNU format keeps other fields there
    const prefix =
      header.toString("latin1", 257, 263) === "ustar\0" ? text(345, 155) : "";
    const name = longName ?? (prefix ? `${prefix}/${text(0, 100)}` : text(0, 100));
    longName = undefined;

    const parts = name.split("/").filter(part => part !== "" && part !== ".");
    if (name.startsWith("/") || parts.includes(".."))
      throw new Error(`Unsafe path in tar: ${name}`);
    if (type !== "0" && type !== "5")
      throw new Error(`Tar entry of type ${type}: ${name}`);
    if (parts.length === 0) continue;

    const target = path.join(dir, ...parts);
    if (type === "5") {
      await mkdir(target, { recursive: true });
    } else {
      await mkdir(path.dirname(target), { recursive: true });
      await writeFile(target, body, { flag: "wx" });
    }
  }
}

/** The handler that serves the UI, or undefined when there is no UI to serve. */
export function cloudUi(): RequestHandler | undefined {
  const env = process.env;
  const downloadDir = env.UI_DOWNLOAD_DIR || undefined;
  const downloadUrl = (
    env.UI_DOWNLOAD_URL || "https://github.com/jetkvm/kvm/releases/download"
  ).replace(/\/+$/, "");

  let defaultVersion = env.UI_DEFAULT_VERSION || undefined;
  if (defaultVersion && !isUiVersion(defaultVersion)) {
    console.warn(
      `[ui] Ignoring UI_DEFAULT_VERSION: ${JSON.stringify(defaultVersion)} is not a version such as 0.5.13`,
    );
    defaultVersion = undefined;
  }

  const versions = new Map<string, string>(); // version → its folder
  if (env.UI_DIR) scan(env.UI_DIR, versions, false);
  if (downloadDir) {
    mkdirSync(path.join(downloadDir, "v"), { recursive: true });
    scan(downloadDir, versions, true);
  }
  if (defaultVersion && !downloadDir && !versions.has(defaultVersion)) {
    console.warn(
      `[ui] No UI for UI_DEFAULT_VERSION ${defaultVersion}: it is not in UI_DIR, and UI_DOWNLOAD_DIR is not set`,
    );
  }
  if (versions.size === 0 && !downloadDir) return undefined;
  let latest = newest(versions.keys());
  console.log(
    `[ui] Serving the cloud UI. Versions on disk: ${semver.sort([...versions.keys()]).join(", ") || "none"}`,
  );

  const downloads = new Map<string, Promise<void>>();
  const failed = new LRUCache<string, true>({ max: 1000, ttl: RETRY_FAILED_DOWNLOAD_MS });
  // Kept apart from `failed`, which requests for other versions can fill up
  let retryDefaultAt = 0;

  async function download(version: string, dir: string) {
    const name = `jetkvm-cloud-ui-${version}.tar.gz`;
    const url = `${downloadUrl}/release/${version}/${name}`;
    const sums = await fetchAtMost(`${url}.sha256`, 1024);
    const expected = sums.toString("utf8").trim().split(/\s+/)[0];
    const archive = await fetchAtMost(url, MAX_DOWNLOAD_BYTES);
    if (createHash("sha256").update(archive).digest("hex") !== expected) {
      throw new Error(`${name} does not match its SHA-256`);
    }

    // Unpacked next to its final place, then renamed: a half-written build is never served
    const temp = await mkdtemp(path.join(dir, "v", ".tmp-"));
    try {
      await untar(await gunzip(archive, { maxOutputLength: MAX_UNPACKED_BYTES }), temp);
      if (!(await stat(path.join(temp, "index.html")).catch(() => null))?.isFile()) {
        throw new Error(`${name} has no index.html`);
      }
      await rename(temp, path.join(dir, "v", version));
    } catch (error) {
      await rm(temp, { recursive: true, force: true });
      throw error;
    }
  }

  /** The folder of the version's build, downloaded first if needed; undefined if there is none. */
  async function folder(version: string): Promise<string | undefined> {
    if (!isUiVersion(version)) return undefined;
    const known = versions.get(version);
    const isDefault = version === defaultVersion;
    const coolingDown = isDefault ? Date.now() < retryDefaultAt : failed.has(version);
    if (known || !downloadDir || coolingDown) return known;

    let pending = downloads.get(version);
    if (!pending) {
      // The default is not held back by the downloads that requests ask for
      if (!isDefault && downloads.size >= MAX_PARALLEL_DOWNLOADS) return undefined;
      pending = download(version, downloadDir)
        .then(() => {
          versions.set(version, path.join(downloadDir, "v", version));
          latest = newest(versions.keys());
          console.log(`[ui] Downloaded the UI of ${version}`);
        })
        .catch(error => {
          if (isDefault) retryDefaultAt = Date.now() + RETRY_FAILED_DOWNLOAD_MS;
          else failed.set(version, true);
          // fetch puts the network error, such as ENOTFOUND, in the cause
          const cause = error.cause
            ? ` (${error.cause.code ?? error.cause.message})`
            : "";
          const setting = isDefault ? "UI_DEFAULT_VERSION " : "";
          console.warn(`[ui] No UI for ${setting}${version}: ${error.message}${cause}`);
        })
        .finally(() => downloads.delete(version));
      downloads.set(version, pending);
    }
    await pending;
    return versions.get(version);
  }

  /**
   * Answers a page load with a redirect to a version that is on disk. A default
   * that is not on disk is downloaded, again after a failure. It is waited for
   * only when there is no other version, and not for long: the answer is then
   * 503 and the download carries on. False, with no answer sent, if there is no
   * version to go to or the path is not plain.
   */
  async function openUi(req: Request, res: Response): Promise<boolean> {
    if (carriedPath(req.url) === undefined) return false;
    if (defaultVersion && !versions.has(defaultVersion)) {
      const loading = folder(defaultVersion);
      if (!latest) {
        let timer: NodeJS.Timeout | undefined;
        const timeout = new Promise(resolve => {
          timer = setTimeout(resolve, DEFAULT_WAIT_MS);
        });
        await Promise.race([loading, timeout]);
        clearTimeout(timer);
        if (downloads.has(defaultVersion) && !latest) {
          res.set({ "Retry-After": "10", "Cache-Control": "no-store" });
          res.status(503).type("text").send("The web UI is downloading. Try again soon.");
          return true;
        }
      }
    }
    const version =
      defaultVersion && versions.has(defaultVersion) ? defaultVersion : latest;
    return version !== undefined && redirectToVersion(req, res, version);
  }

  // In the background: the server does not wait for it to start
  if (defaultVersion) void folder(defaultVersion);

  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.method !== "GET" && req.method !== "HEAD") return next();
    const navigation = (req.headers.accept ?? "").includes("text/html");

    const versioned = /^\/v\/([^/]*)(\/.*)?$/.exec(req.path);
    if (!versioned) {
      // The UI and the API share /, /devices and /devices/:id: a page load gets the UI
      if (req.method === "GET" && navigation && !API_ONLY.test(req.path)) {
        if (await openUi(req, res)) return;
      }
      return next();
    }

    const [, version, rest] = versioned;
    const dir = await folder(version);
    if (!dir) {
      // The UI sends HEAD /v/<version>/ to ask if a version is published: it must get 404.
      // A page load goes to a version that is on disk, so it is not redirected again.
      if (req.method === "GET" && navigation) {
        if (await openUi(req, res)) return;
        // Not a plain path: no redirect
        if (carriedPath(req.url) === undefined) return next();
      }
      return res.sendStatus(404);
    }
    if (rest === undefined) {
      if (!redirectToVersion(req, res, version)) next();
      return;
    }

    // Helmet's Content-Security-Policy blocks the UI's inline script. The hosted cloud sends none.
    res.removeHeader("Content-Security-Policy");
    const sendIndex = () =>
      res.sendFile(
        "index.html",
        { root: dir, headers: { "Cache-Control": "no-cache" } },
        error => {
          if (error && !res.headersSent) res.sendStatus(404);
        },
      );
    if (rest === "/") return sendIndex();

    // Only the files in assets/ have a content hash in their names
    const cacheControl = rest.startsWith("/assets/")
      ? "public, max-age=31536000, immutable"
      : "no-cache";
    res.sendFile(
      rest.slice(1),
      { root: dir, headers: { "Cache-Control": cacheControl } },
      error => {
        if (!error || res.headersSent) return;
        const status =
          (error as any).code === "EISDIR" ? 404 : (error as any).status ?? 500;
        // A path of the single-page app, such as /v/<version>/devices/<id>
        if (status === 404 && navigation) return sendIndex();
        if (status >= 500) return next(error);
        res.sendStatus(status);
      },
    );
  };
}
