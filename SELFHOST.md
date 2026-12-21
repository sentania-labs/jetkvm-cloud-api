# Selfhost build of the JetKVM cloud

This fork builds a container image of [jetkvm/cloud-api](https://github.com/jetkvm/cloud-api)
`dev` plus the upstream pull requests that are still open. It holds no code of
its own: only the build, in `.github/selfhost/` and
`.github/workflows/selfhost-image.yml`.

- `.github/selfhost/prs.txt` names the PRs merged on top of `dev`, in order.
- The workflow runs daily and on demand. The `build` job merges and builds the
  image the Dockerfile defines (linux/amd64) with read-only permissions and no
  registry login, and hands over a tarball. The `publish` job, which never runs
  the merged code, runs only on this fork's `selfhost` branch. It checks that the
  PR heads have not moved, then pushes `ghcr.io/sentania-labs/jetkvm-cloud` with
  the tags `dev-<dev sha>-<date>-<inputs hash>`, `latest` and, last,
  `inputs-<inputs hash>` (the SHA-256 of the inputs). The job summary prints the
  digest; pin that.
- A conflict, a PR that is gone, closed or already in dev, or a failed build
  fails the run and publishes nothing. If `inputs-<hash>` exists and `latest`
  is on it, nothing is published; if `latest` has moved elsewhere since, it is
  moved back.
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

## Retiring it

When upstream merges a PR, the run fails and says so: delete its line from
`prs.txt`. When `prs.txt` is empty, use the upstream image
`ghcr.io/jetkvm/cloud-api` and delete this folder, the workflow and this file.
Keep this fork's `selfhost` branch equal to upstream `dev` plus these files.
