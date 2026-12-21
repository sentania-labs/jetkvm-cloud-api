# Selfhost build of the JetKVM cloud

This fork builds a container image of [jetkvm/cloud-api](https://github.com/jetkvm/cloud-api)
`dev` plus the upstream pull requests that are still open. It holds no code of
its own: only the build, in `.github/selfhost/` and
`.github/workflows/selfhost-image.yml`.

- `.github/selfhost/prs.txt` names the PRs merged on top of `dev`, in order.
- The workflow runs daily and on demand. It merges, builds the image the
  Dockerfile defines (linux/amd64) and pushes `ghcr.io/sentania-labs/jetkvm-cloud`
  with the tags `dev-<dev sha>-<date>-<inputs hash>`, `inputs-<inputs hash>` and
  `latest`. The job summary prints the digest; pin that.
- A conflict, a PR that is gone or closed, or a failed build fails the run and
  publishes nothing. If the dev sha and the PR heads are those of the last
  published image, nothing is built again.
- A pull request to this fork builds without publishing.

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
