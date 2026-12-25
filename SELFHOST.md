# Selfhost build of the JetKVM cloud

This fork builds a container image of [jetkvm/cloud-api](https://github.com/jetkvm/cloud-api)
`dev` plus the upstream pull requests that are still open, plus the fork's own
patches. Its only code of its own is in `.github/selfhost/patches/`; the rest is
the build, in `.github/selfhost/` and `.github/workflows/selfhost-image.yml`.

- `.github/selfhost/prs.txt` names the PRs merged on top of `dev`, in order.
- `.github/selfhost/patches/` holds `git format-patch` files, named
  `0001-what-it-does.patch`, applied with `git am` after the PRs, in file name
  order. Anything else in that folder fails the run.
- The workflow runs daily and on demand. The `build` job merges and builds the
  image the Dockerfile defines (linux/amd64) with read-only permissions and no
  registry login, and hands over a tarball. The `publish` job, which never runs
  the merged code, runs only on this fork's `selfhost` branch. It checks that the
  PR heads and `selfhost` itself have not moved, then pushes
  `ghcr.io/sentania-labs/jetkvm-cloud` with
  the tags `dev-<dev sha>-<date>-<inputs hash>`, `latest` and, last,
  `inputs-<inputs hash>` (the SHA-256 of the inputs). The job summary prints the
  digest; pin that. The inputs are the `dev` commit, each PR head and the
  SHA-256 of each patch, and the job summary lists them.
- A conflict, a PR that is gone, closed or already in dev, a patch that does
  not apply, or a failed build fails the run and publishes nothing. If
  `inputs-<hash>` exists and `latest` is on it, nothing is published; if
  `latest` has moved elsewhere since, it is moved back.
- A pull request to this fork builds without publishing.

## Things to know

- Tags cannot be pushed in one step. A run that stops half way can leave the
  dated tag or `latest` updated without `inputs-<hash>`; run it again and it
  publishes the same inputs again.
- Listing a PR trusts its future commits: whatever the PR head and upstream
  `dev` contain at build time is in the image. Deployments should pin the
  digest and move it on purpose.
- GitHub turns off scheduled workflows in a public repository after 60 days
  without activity. If the daily run stops, enable the workflow again on the
  Actions tab (or push any commit) and check now and then that the last
  successful run is recent.

The image bundles no cloud UI. The firmware build of the matching kvm fork
publishes the UI of each firmware version; point the server at it with
`UI_DOWNLOAD_URL=https://github.com/sentania-labs/jetkvm-kvm/releases/download`
and give `UI_DOWNLOAD_DIR` a volume (`compose.yaml` from PR 109 does the
latter).

## The fork's patches

`0001-feat-ui-add-UI_DEFAULT_VERSION-and-fall-back-to-a-pr.patch` changes PR
109's UI server, so it applies only after 108 and 109. A browser address
without `/v/<version>/`, such as the `/signup` a device opens to be adopted,
goes to a UI version. PR 109 picks only a stable one and answers 404 when there
is none, and the kvm fork publishes only prereleases. With the patch:

- `UI_DEFAULT_VERSION` (for example `0.5.13-dev202601020000`, the version of
  the firmware you run) is downloaded at start and used for those addresses,
  also when a newer stable version is on disk. Change it when you update the
  firmware.
- Without it, the newest stable version on disk is used, else the newest
  prerelease. A new server with an empty `UI_DOWNLOAD_DIR` has neither until a
  `/v/<version>/` address is opened, so set it.

`0002-feat-devices-enroll-a-device-with-a-user-code.patch` lets a device with
no browser ask to be enrolled. It posts the hash of a secret and shows the user
code it gets back; a signed-in user claims the code in the web app, which adds
the device to their account; the device polls with its secret and collects its
token, client ID, OIDC issuer and owner identity. The routes are under
`/devices/enrollments`, and the README the patch changes describes them.
Enrollments live in a new table (a migration comes with the patch) and expire
after 15 minutes. The unauthenticated routes are limited per client address, so
behind a reverse proxy set `REAL_IP_HEADER` as the README says.

- `ENROLLMENT_PENDING_LIST=true` lets every signed-in user list the pending
  enrollments with `GET /devices/enrollments`. It is off unless set; turn it on
  only where every user is trusted.
- It needs PR 108, whose login provider it uses. It does not need 0001: the two
  touch different files and apply in either order.

`0003-feat-devices-make-the-enrollment-lifetime-configurable.patch` makes the
15 minutes of 0002 a setting.

- `ENROLLMENT_TTL_SECONDS` is how long a code can be claimed, and how long the
  device then has to collect its token or learn that it was rejected, counted
  from the claim or the rejection. A whole number of seconds from 60 to 86400,
  900 when unset or empty; with any other value the server does not start and
  says why.
- A client address can ask for an enrollment 100 times per lifetime, on top of
  the 10 times a minute of 0002, so a long lifetime does not let one address
  use up every enrollment.
- It needs 0002, whose code it changes.

`0004-feat-devices-send-a-screen-image-with-an-enrollment.patch` lets a device
send a still image of the screen of the computer it is plugged into, so the
user can tell which device a code belongs to before claiming it.

- `POST /devices/enrollments` takes it as `screen`, the base64 of a JPEG of at
  most 64 KiB. `GET /devices/enrollments/lookup` says what a pending code
  stands for without claiming it, and `GET /devices/enrollments/screen` serves
  the image. Both need a session and share the per-user limit of claim and
  reject.
- The image is kept in a new column (a second migration comes with the patch),
  only while the code is pending: a claim or a rejection drops it, and a claim
  also removes the device's other enrollments.
- It has no setting. It needs 0003, and so 0002.

`0005-feat-devices-withdraw-a-pending-enrollment.patch` lets a device that
gives up withdraw its enrollment, so its code stops answering at once and not
only when it expires.

- `POST /devices/enrollments/cancel` takes `{ deviceId, secret }`, as poll
  does, and needs no session. A pending or rejected enrollment is deleted,
  with its screen image, and the answer is `204`; an approved one is kept and
  answers `409`, as its token is the device's to collect by polling. The
  device's other enrollments stay.
- An address can cancel 60 times a minute, counted apart from its polls.
- It has no setting. It needs 0004, and so 0003 and 0002.

`0006-feat-devices-add-a-device-by-its-address.patch` lets a signed-in user
add a JetKVM from the web app by its IP address. The cloud calls the device on
its own web port and passes on a proof that the user may adopt it: the code
that the device then shows on its display, or its local password. The device
checks the proof, takes this cloud's address and CA, and enrolls itself as
with a user code; the cloud claims that enrollment for the user at once. It
needs a device firmware with the matching patch.

- Off by default: without `ENROLLMENT_BY_ADDRESS=true` the three routes
  `POST /devices/pairings/probe`, `/devices/pairings` and
  `/devices/pairings/complete` do not exist and nothing else changes.
- With it on, `ENROLLMENT_ADDRESS_ALLOW` (CIDRs, an address is written as
  `/32`), `ENROLLMENT_PUBLIC_API_URL` and `ENROLLMENT_PUBLIC_APP_URL` are
  required, and the API does not start when a setting is missing or malformed.
  `ENROLLMENT_ADDRESS_PORTS` (at most 4, `80,443` by default) and
  `ENROLLMENT_CA_FILE` (the CA a device needs for this cloud) are optional.
  See the README.
- Every signed-in user can then make this server send requests to the
  addresses in the allow list, so keep the list to the networks that hold the
  devices. The server calls only those addresses and ports, follows no
  redirect, holds at most 32 connections for this, and lets users take turns.
- A complete call claims only the enrollment that carries its own nonce. Such
  an enrollment cannot be claimed, listed or looked up by its code.
- It adds one migration, a nullable column with a unique index. The limits are
  per process: with several instances each one counts for itself.
- The enrollment by user code and the adoption from the device's page are
  unchanged. It needs 0005, and so 0004, 0003 and 0002.

`0007-feat-devices-keep-a-device-enrollment-for-48-hours-b.patch` makes the
long wait the default: a device is racked and shows its code, and an admin
claims it when they get to it.

- `ENROLLMENT_TTL_SECONDS` is 172800 (48 hours) when unset and may be 60 to
  604800 (7 days). Set it to shorten the wait. An enrollment made by address
  (0006) keeps 15 minutes, or the setting if that is shorter.
- An account can send 100 wrong codes in any 24 hours to claim, reject, lookup
  and screen together; a code that exists does not count. The count is kept in
  memory: a restart clears it and each instance has its own.
- A client address can have 1000 live enrollments at a time. This is counted
  in the database and replaces the 100 per lifetime of 0003; a keyed hash of
  the address is stored with each row (one migration, a nullable column and an
  index; the key is `COOKIE_SECRET`, and changing it starts the counts again).
  The 10,000 live enrollments in all stay, so ten addresses can still use
  them up, now for days: keep the API behind what limits who can reach it.
- A client address can poll 7500 times a minute (was 60): 500 devices behind
  one address, each every 5 seconds.
- A device may have 3 pending enrollments, as before, and anyone who knows a
  device's id can ask for them. With the long lifetime that keeps the device
  out for days. The refusal now says `error: "too_many_pending"`, the server
  logs a warning once per device id and hour, and the README says how to clear
  it: reject the codes from the pending list (`ENROLLMENT_PENDING_LIST`) or
  delete the rows.
- It needs 0006, and so 0005 to 0002. A device firmware without the matching
  patch refuses an enrollment that lives longer than a day, so update the
  devices first or set `ENROLLMENT_TTL_SECONDS=900` until they are.

To check a patch against a new `dev` or new PR heads, run
`bash .github/selfhost/merge-prs.sh /tmp/inputs.txt` in a clean throwaway clone
of the fork: it leaves the merged and patched tree checked out. To change the
patch, fix it there and write it again with `git format-patch -1`.

To drop one (upstream does the same, or you no longer want it): delete its file.
Without 0001, upstream ignores `UI_DEFAULT_VERSION`; without 0002, the
`/devices/enrollments` routes are gone and the migration is not applied;
without 0003, enrollments live 15 minutes whatever `ENROLLMENT_TTL_SECONDS`
says; without 0004, `screen` in a request is ignored, and the lookup and
screen routes and the second migration are gone; without 0005, the cancel
route is gone and a withdrawn enrollment stays until it expires; without 0006,
the pairing routes and the third migration are gone; without 0007,
enrollments live 15 minutes by default and a day at most, with the limits of
0003, and the fourth migration is gone. A patch that
another needs goes only together with that other one.

## Retiring it

When upstream merges a PR, the run fails and says so: delete its line from
`prs.txt`, and check that the patches still apply. When `prs.txt` is empty and
no patch is needed, use the upstream image `ghcr.io/jetkvm/cloud-api` and delete
`.github/selfhost/`, the workflow and this file. Keep this fork's `selfhost`
branch equal to upstream `dev` plus these files.
