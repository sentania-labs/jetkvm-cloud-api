#!/bin/bash
# Merges upstream dev and then each PR in prs.txt into the current checkout,
# detached. Prints the inputs (dev sha, PR head shas) in $1 if given.
# Needs git and gh (GH_TOKEN for rate limits). Run from a clone of the fork.
set -euo pipefail

UPSTREAM_REPO=jetkvm/cloud-api
LIST=$(dirname "$0")/prs.txt
INPUTS=${1:-/dev/null}

git remote get-url upstream > /dev/null 2>&1 ||
  git remote add upstream "https://github.com/$UPSTREAM_REPO.git"
git fetch --no-tags upstream dev
dev=$(git rev-parse FETCH_HEAD)
git checkout -q --detach "$dev"
git config user.name selfhost-build
git config user.email selfhost-build@users.noreply.github.com
echo "dev $dev" > "$INPUTS"

while read -r pr; do
  info=$(gh api "repos/$UPSTREAM_REPO/pulls/$pr" 2>&1) || {
    echo "::error::PR $pr cannot be read from $UPSTREAM_REPO (gone?): $info"
    exit 1
  }
  state=$(jq -r 'if .merged then "merged" else .state end' <<< "$info")
  if [ "$state" = merged ]; then
    echo "::error::PR $pr is already merged upstream: drop it from .github/selfhost/prs.txt"
    exit 1
  elif [ "$state" != open ]; then
    echo "::error::PR $pr is closed without a merge: drop it from .github/selfhost/prs.txt"
    exit 1
  fi
  git fetch --no-tags upstream "pull/$pr/head"
  head=$(git rev-parse FETCH_HEAD)
  if ! git merge --no-ff --no-edit -m "Merge upstream PR $pr" "$head"; then
    echo "::error::PR $pr does not merge cleanly onto dev plus the PRs before it"
    git merge --abort || true
    exit 1
  fi
  echo "pr$pr $head" >> "$INPUTS"
done < <(sed -e 's/#.*//' -e 's/[[:space:]]//g' -e '/^$/d' "$LIST")
