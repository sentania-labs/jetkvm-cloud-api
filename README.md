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
| `POST /devices/enrollments` | none | Body `{ deviceId, secretHash, screen?, pairingNonce? }`, the hash being the hex SHA-256 of the device's secret and `screen` a base64 JPEG of at most 64 KiB; for `pairingNonce` see [enrollment by address](#enrollment-by-address). Answers `201 { userCode, expiresAt, interval }`; `409` if the device exists, `422` for a malformed body, `429` past 3 pending enrollments for the device, with `error: "too_many_pending"` in the answer, 1000 live enrollments for the client address or 10000 in all. |
| `POST /devices/enrollments/poll` | none | Body `{ deviceId, secret }`. Answers `{ status: "pending" }`, then `{ status: "approved", secretToken, googleClientId, oidcIssuer, googleIdentity }` or `{ status: "rejected" }`. `googleClientId` and `oidcIssuer` are those of the cloud's login provider, as `POST /devices/token` answers them, and `googleIdentity` is `<googleClientId>:<googleId of the claiming user>`, the device's owner identity. The provider is discovered before the token is created, so an unreachable provider answers an error and loses nothing. The token is created on the first approved poll, and every later poll with the secret gets the same answer until the enrollment expires, so a device that lost the response can ask again. `404` for an unknown or expired enrollment or a wrong secret. |
| `POST /devices/enrollments/cancel` | none | Body `{ deviceId, secret }`, as for poll. The device withdraws its enrollment: a pending or rejected one is deleted, with its screen image, and the answer is `204`. `409` if it is already approved, and the device should poll to collect its token; `404` as for poll; `422` for a malformed body. |
| `POST /devices/enrollments/claim` | session | Body `{ userCode, name? }`. Adds the device to the caller's account, removes the device's other enrollments and answers `{ deviceId, name }`; the same user repeating the claim gets the same answer. `404` for an unknown or expired code, or one another user already claimed; `409` if the device is adopted. |
| `POST /devices/enrollments/reject` | session | Body `{ userCode }`. Answers `204`; `404` as for claim. |
| `GET /devices/enrollments/lookup?userCode=` | session | What a pending code stands for, `{ deviceId, createdAt, expiresAt, hasScreen }`, without claiming it. `404` as for claim, and when the device has been adopted meanwhile. |
| `GET /devices/enrollments/screen?userCode=` | session | The screen image of a pending code, as `image/jpeg`. `404` as for lookup, and when the enrollment has no image. |
| `GET /devices/enrollments/settings` | session | Answers `{ pendingList }`, and `byAddress: true` with it when [enrollment by address](#enrollment-by-address) is on. |
| `GET /devices/enrollments` | session | The pending enrollments, `{ deviceId, userCode, createdAt, expiresAt, hasScreen }` each. `404` unless `ENROLLMENT_PENDING_LIST=true`. |

Enrollments expire after 48 hours by default (one made [by address](#enrollment-by-address) after 15 minutes at most; an approved or rejected one is kept for as long again from the claim or the rejection, so the device can collect the answer, and both are removed with the device when it is deleted). A device that gives up tells the cloud with cancel, so its code stops answering lookup, screen, claim and the pending list at once, not only when it expires; its other enrollments, made with other secrets, stay. Codes are not case-sensitive and the dash is optional. Requests are limited per client address, and claim, reject, lookup and screen together per user, with `429`. Per client address, poll allows 7500 requests a minute, enough for 500 devices that each poll every 5 seconds, and cancel 60; they are counted apart, so the polls of the devices behind one address do not keep one of them from cancelling. A client address can ask for an enrollment 10 times a minute and have 1000 live ones, pending or decided, so one address cannot fill the 10000 live enrollments on its own. The 1000 are counted in the database, by a hash of the address that is keyed with `COOKIE_SECRET` and deleted with the enrollment, so a restart or a second instance does not change them.

The limit on polls is high because every device behind one address shares it: 500 devices that were just installed ask 6000 times a minute, and the rest is room for polls that bunch up. A poll with an unknown device id or a wrong secret counts too, and costs the database one lookup by an index.

Codes live for days, so there is a second limit for guesses: an account can send 100 wrong codes in any 24 hours to claim, reject, lookup and screen together. After that these four answer `429` with `Retry-After` for every code, right or wrong, until the oldest wrong one is a day old. A code that is pending does not count, so claiming many devices is not slowed down; one that has expired or that another user claimed does.

- The address is the one named by `REAL_IP_HEADER`, as for the device WebSocket. Behind a reverse proxy, set it to a header the proxy sets itself and overwrites on every request; without it every client shares the proxy's address and one budget, and a header the client can set makes the limit meaningless.
- The limits are per process. The counts are kept in memory (up to 10000 keys per limiter, 100000 accounts for wrong codes; past that, new ones are refused), so with several instances each one limits on its own, and a restart clears them.

`ENROLLMENT_TTL_SECONDS` sets that lifetime: how long a code can be claimed, and how long the device then has to collect its credential or learn that it was rejected. It takes a whole number of seconds from 60 to 604800 (7 days) and defaults to 172800 (48 hours); unset or empty means the default, and with any other value the API does not start. `expiresAt` in the answers follows it. A longer lifetime also keeps the screen images of unclaimed enrollments, and a place among the 10000, for longer.

A device may send `screen`, a still image of the screen of the computer it is plugged into, so the user can tell which device a code belongs to before claiming it. It must be standard base64 of a JPEG of at most 64 KiB, or the request is refused with `422`. The image is stored with the enrollment, served only while the code is pending and the device is not adopted, dropped when the code is claimed or rejected, and deleted with the enrollment; a claim deletes the device's other enrollments, so their images go with them. A request body that cannot be parsed is not written to the log, with or without an image in it. Repeating a request with the same secret hash keeps the image of the first. The largest image fits the 100 kB that the JSON body parser takes, and a larger body is refused by the parser before the image is looked at. If every one of the 10000 live enrollments carries an image, they take up to 640 MiB in the database. The count is read before the new row is written, so requests that arrive at the same moment can pass 10000 by as many as are in flight, and no further. The image comes from a device nobody has vouched for yet, so it is served with `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and `Content-Disposition: inline`; a web app on another origin has to fetch it with credentials, since an `<img>` pointing at the API is refused by the `Cross-Origin-Resource-Policy` the API sends.

`ENROLLMENT_PENDING_LIST` is off by default. When it is on, every signed-in user can see the device id, the code and, through the code, the screen image of every pending enrollment, so turn it on only where every user is trusted, such as a self-hosted install.

#### When a device is refused for its pending enrollments

A device may have 3 pending enrollments. One that was lost without being cancelled, or that somebody else asked for with that device id, counts until it expires, which is days with the default lifetime. The next request then gets `429` with `error: "too_many_pending"`, and the log has a warning, `Refused an enrollment: device "<device id>" already has 3 pending`, once an hour for each device. An older one is not replaced on its own, because then anyone who knows a device id could remove the enrollment that waits for its user.

To clear it, either:

- reject the codes of that device from the pending list. Only `ENROLLMENT_PENDING_LIST=true` makes this possible from the web app: without the list nobody can see a code that the device no longer shows. Compare the code on the device first, so that you keep the right one.
- or delete the rows in the database. The device then has to ask again:

  ```sql
  DELETE FROM "DeviceEnrollment" WHERE "deviceId" = '<device id>' AND "status" = 'pending';
  ```

### Enrollment by address

A signed-in user can also add a JetKVM from the web app by its IP address. The cloud calls the device on its own web port and passes on a proof that the user may adopt it: the code that the device then shows, or its local password. The device checks the proof, asks this cloud to be enrolled as above, and the cloud claims that enrollment for the user. The device's credential still only travels from the device's own poll. This needs firmware that has the pairing routes, and a cloud that can reach the devices.

It is off by default, and the routes below then do not exist. With it on, every signed-in user can make this server send requests inside the allow list, so keep the list to the networks that hold your devices.

| Setting | |
| --- | --- |
| `ENROLLMENT_BY_ADDRESS` | `true` turns it on. |
| `ENROLLMENT_ADDRESS_ALLOW` | Required. The CIDRs the server may call, separated by commas, such as `192.0.2.0/24`. |
| `ENROLLMENT_ADDRESS_PORTS` | The ports it may call, at most 4, `80,443` by default. It speaks TLS on 443 and plain HTTP on every other port. |
| `ENROLLMENT_PUBLIC_API_URL`, `ENROLLMENT_PUBLIC_APP_URL` | Required. The `https://` addresses of this cloud that a device is told to use. |
| `ENROLLMENT_CA_FILE` | A PEM file with up to 16 CA certificates that a device needs to verify these addresses. It is sent to the devices, so the server does not start if it holds another kind of PEM block, such as a private key, or a certificate that is not a CA. |

The API does not start if one of these is missing or malformed.

| Route (session) | |
| --- | --- |
| `POST /devices/pairings/probe` | Body `{ addresses }`, a list of addresses, ranges such as `192.0.2.1-192.0.2.9` and CIDRs, 256 addresses at most. Answers `[{ address, reachable, supported, authMode, adopted, pending, isSetup, reason? }]`, with `null` for what is not known. `reason` says why the device cannot be paired: `adopted`, `pending`, `unreachable`, `unsupported` or `not_allowed`. |
| `POST /devices/pairings` | Body `{ address }`. Answers `201 { pairingId, mode: "code", expiresAt }` when the device now shows a code, or `200 { mode: "password" }` when it has a local password; nothing was started then. |
| `POST /devices/pairings/complete` | Body `{ address, pairingId, code, setLocalPassword?, name? }` or `{ address, password, name? }`. Answers `{ deviceId, name }`. `setLocalPassword` is for a device that was never set up. |

Errors of these routes have an `error` next to `name` and `message`: `403` `not_allowed` or `wrong_proof`; `409` `adopted`, `pending` or `unsupported`; `422` `invalid` when the device did not accept the request; `429` `rate_limited` by the device or `busy`; `502` `unreachable`, `cloud_unreachable`, `cloud_tls` or `claim_failed`; `504` `timeout`, with `retryable: true`. A malformed body gets `422`, and a limit of this server `429`, without `error`.

- Each complete call sends the device a random `pairingNonce`, 64 lower-case hex characters, which the device repeats in its own `POST /devices/enrollments`. The call claims only the enrollment that carries its nonce, and only if the device id and the code the device answered match it. Such an enrollment cannot be found, claimed or rejected with its code, nor is it in the pending list, and a call cannot claim an enrollment without the nonce. It lives 15 minutes, or `ENROLLMENT_TTL_SECONDS` if that is shorter, before the claim and again after it, and a client address can ask for 100 of them in that time. They also count toward its 1000 live enrollments. The cloud stores a hash of the nonce and no route returns it.
- Addresses are literal IPs in their canonical spelling only. Loopback, link-local, multicast, cloud metadata and the server's own addresses are refused even inside the allow list. The server cannot know the address of a proxy or container host in front of it, so leave those out of the list.
- No redirect is followed. What does not answer like a JetKVM is `unreachable`, after the same 3 seconds, whatever the cause. A complete call waits up to 20 seconds, because the device first makes its own request to this cloud; a reverse proxy in front of the API must allow that.
- When the client goes away, the server hangs up on the device and claims nothing. A complete call that ends without a claim, for whatever reason, removes the enrollment it led to, so the user can start again. If the device asks only after that, its enrollment stays until it expires and nobody can claim it.
- 8 addresses are probed at a time, for all users together, who take turns address by address, so 256 addresses with nothing on them take about 96 seconds. A web app should send a large range in parts. 8 pairing calls run at a time as well. The ports of an address are tried together, over at most 16 connections for probes and 16 for pairing calls, so with 3 or 4 ports fewer addresses are called at a time.
- For each user: one probe and 4 pairing calls at a time, 1024 probed addresses and 300 pairing calls a minute, and 10 pairing calls a minute for one address. The limits are per process: with several instances of the API, each one counts on its own, so a user gets the full limits, and the 8 addresses at a time, from every instance. Each device's own request for an enrollment counts toward the limit of its client address, so set `REAL_IP_HEADER` if devices reach the API through a proxy, or no more than 10 can be paired a minute.
- A device's certificate cannot be verified, since it signs its own, and without TLS on the device the code or the password crosses the network as it does for a local login. Passwords are not stored or logged.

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
