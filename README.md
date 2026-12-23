<div align="center">
    <img alt="JetKVM logo" src="https://jetkvm.com/logo-blue.png" height="28">

### Cloud API

[Discord](https://jetkvm.com/discord) | [Website](https://jetkvm.com) | [Issues](https://github.com/jetkvm/cloud-api/issues) | [Docs](https://jetkvm.com/docs)

[![Twitter](https://img.shields.io/twitter/url/https/twitter.com/jetkvm.svg?style=social&label=Follow%20%40JetKVM)](https://twitter.com/jetkvm)

</div>

JetKVM is a high-performance, open-source KVM over IP (Keyboard, Video, Mouse) solution designed for efficient remote management of computers, servers, and workstations. Whether you're dealing with boot failures, installing a new operating system, adjusting BIOS settings, or simply taking control of a machine from afar, JetKVM provides the tools to get it done effectively.

## Contributing

We welcome contributions from the community! Whether it's improving the firmware, adding new features, or enhancing documentation, your input is valuable. We also have some rules and taboos here, so please read this page and our [Code of Conduct](/CODE_OF_CONDUCT.md) carefully.

## I need help

The best place to search for answers is our [Documentation](https://jetkvm.com/docs). If you can't find the answer there, check our [Discord Server](https://discord.gg/8MaAhua7NW).

## I want to report an issue

If you've found an issue and want to report it, please check our [Issues](https://github.com/jetkvm/cloud-api/issues) page. Make sure the description contains information about the firmware version you're using, your platform, and a clear explanation of the steps to reproduce the issue.

## Development

This project is built with Node.js, Prisma, and Express.

```bash
# Start the database and the S3-compatible store the e2e tests use
docker compose -f compose.development.yaml up -d

# Copy and configure environment variables
cp .env.example .env

# Install dependencies
npm install

# Run database migrations
npm run prisma-dev-migrate

# Seed development data (optional)
npm run seed

# Start the development server with hot reload
npm run dev

# Run tests
npm test
```

### End-to-end tests

`npm run test:e2e` builds the API and starts it as the container does, against a
database (`jetkvm_e2e`) and a bucket that only the e2e run uses. It needs the
services from `compose.development.yaml`. Override them with `E2E_DATABASE_URL`
and `E2E_S3_ENDPOINT`.

### Comparing two deployments

`npm run compare` sends the same requests to two deployments of the API and
reports where the answers differ, grouped by cause. In a terminal it asks you to
mark each group as expected or not, and exits with 0 only when you mark them all:

```bash
npm run compare -- --candidate local
npm run compare -- --candidate staging --only releases,redirects
npm run compare -- --help
```

The reference defaults to `https://api.jetkvm.com`. Update checks that depend
on the rollout table differ unless both databases have the same rollout
percentages.

### Device enrollment

A device with no browser can ask to be enrolled. It shows a short user code, a signed-in user claims the code in the web app, and the device collects its credential by polling with a secret that only it knows.

| Route | Auth | |
| --- | --- | --- |
| `POST /devices/enrollments` | none | Body `{ deviceId, secretHash }`, the hash being the hex SHA-256 of the device's secret. Answers `201 { userCode, expiresAt, interval }`; `409` if the device exists, `422` for a malformed body, `429` past 3 pending enrollments for the device or 10000 live enrollments in all. |
| `POST /devices/enrollments/poll` | none | Body `{ deviceId, secret }`. Answers `{ status: "pending" }`, then `{ status: "approved", secretToken, googleClientId, oidcIssuer, googleIdentity }` or `{ status: "rejected" }`. `googleClientId` and `oidcIssuer` are those of the cloud's login provider, as `POST /devices/token` answers them, and `googleIdentity` is `<googleClientId>:<googleId of the claiming user>`, the device's owner identity. The provider is discovered before the token is created, so an unreachable provider answers an error and loses nothing. The token is created on the first approved poll, and every later poll with the secret gets the same answer until the enrollment expires, so a device that lost the response can ask again. `404` for an unknown or expired enrollment or a wrong secret. |
| `POST /devices/enrollments/claim` | session | Body `{ userCode, name? }`. Adds the device to the caller's account and answers `{ deviceId, name }`; the same user repeating the claim gets the same answer. `404` for an unknown or expired code, or one another user already claimed; `409` if the device is adopted. |
| `POST /devices/enrollments/reject` | session | Body `{ userCode }`. Answers `204`; `404` as for claim. |
| `GET /devices/enrollments/settings` | session | Answers `{ pendingList }`. |
| `GET /devices/enrollments` | session | The pending enrollments, `{ deviceId, userCode, createdAt, expiresAt }` each. `404` unless `ENROLLMENT_PENDING_LIST=true`. |

Enrollments expire after 15 minutes by default (an approved or rejected one is kept for as long again from the claim or the rejection, so the device can collect the answer, and both are removed with the device when it is deleted). Codes are not case-sensitive and the dash is optional. Requests are limited per client address, and claim and reject per user, with `429`. A client address can ask for an enrollment 10 times a minute and 100 times per enrollment lifetime (15 minutes by default), so one address cannot fill the 10000 live enrollments on its own.

- The address is the one named by `REAL_IP_HEADER`, as for the device WebSocket. Behind a reverse proxy, set it to a header the proxy sets itself and overwrites on every request; without it every client shares the proxy's address and one budget, and a header the client can set makes the limit meaningless.
- The limits are per process. The counts are kept in memory (up to 10000 keys per limiter), so with several instances each one limits on its own, and a restart clears them.

`ENROLLMENT_TTL_SECONDS` sets that lifetime: how long a code can be claimed, and how long the device then has to collect its credential or learn that it was rejected. It takes a whole number of seconds from 60 to 86400 (24 hours) and defaults to 900; unset or empty means the default, and with any other value the API does not start. `expiresAt` in the answers follows it, and so does the window of the 100 requests per client address.

`ENROLLMENT_PENDING_LIST` is off by default. When it is on, every signed-in user can see the device id and code of every pending enrollment, so turn it on only where every user is trusted, such as a self-hosted install.

## Self-Hosting

You can run your own JetKVM cloud. One container serves the API and the web
UI on one address, and a second container runs the database. You need Docker
with Compose, a public HTTPS address, and a login provider.

```bash
mkdir jetkvm-cloud && cd jetkvm-cloud
curl -fLO https://github.com/jetkvm/cloud-api/releases/latest/download/compose.yaml
curl -fL -o .env https://github.com/jetkvm/cloud-api/releases/latest/download/env.example

# Set PUBLIC_URL, POSTGRES_PASSWORD, COOKIE_SECRET and the login settings
nano .env

docker compose up -d
```

The server listens on port 3000. Put a reverse proxy with TLS in front of it,
or start the included Caddy proxy with `docker compose --profile caddy up -d`.
Then, on each JetKVM, open **Settings > JetKVM Cloud**, select the **Custom**
cloud provider, and enter your `PUBLIC_URL` as both the Cloud API URL and the
Cloud app URL.

For the settings, updates, backups and the reverse proxy, see
[docs/self-hosting.md](docs/self-hosting.md).
