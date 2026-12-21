#!/bin/bash
# Merges upstream dev and then each PR in prs.txt into the current checkout,
# detached, applies the patches in patches/ in file name order, and writes the
# inputs (dev sha, PR head shas, patch hashes) to $1.
# Needs git, gh and jq (GH_TOKEN for rate limits). Run from a clone of the fork.
set -euo pipefail

REPO=jetkvm/cloud-api
URL=https://github.com/$REPO.git
LIST=$(dirname "$0")/prs.txt
INPUTS=${1:?Usage: $0 INPUTS_FILE}

# Read the list first, so that a read or parse failure cannot look like an empty list
raw=$(cat "$LIST")
prs=()
while IFS= read -r line; do
  line=${line%%#*}
  line=$(echo "$line" | xargs)
  [ -z "$line" ] && continue
  if [[ ! $line =~ ^[1-9][0-9]*$ ]]; then
    echo "::error::$LIST: '$line' is not a PR number"
    exit 1
  fi
  for seen in ${prs[@]+"${prs[@]}"}; do
    if [ "$seen" = "$line" ]; then
      echo "::error::$LIST: PR $line is listed twice"
      exit 1
    fi
  done
  prs+=("$line")
done <<< "$raw"

# The patches too are checked and copied now: the checkout below may remove them
patch_dir=$(dirname "$0")/patches
patch_copy=$(mktemp -d)
trap 'rm -rf -- "$patch_copy"' EXIT
patches=()
if [ -e "$patch_dir" ] || [ -L "$patch_dir" ]; then
  [ -d "$patch_dir" ] && [ ! -L "$patch_dir" ] || {
    echo "::error::$patch_dir is not a folder"
    exit 1
  }
  # An unreadable folder would otherwise look empty
  [ -r "$patch_dir" ] && [ -x "$patch_dir" ] || {
    echo "::error::$patch_dir cannot be read"
    exit 1
  }
  shopt -s nullglob dotglob
  export LC_ALL=C # the order of the glob
  for file in "$patch_dir"/*; do
    name=${file##*/}
    if [[ ! $name =~ ^[0-9]{4}-[A-Za-z0-9._-]+\.patch$ ]] || [ ! -f "$file" ] || [ -L "$file" ] || [ ! -s "$file" ]; then
      echo "::error::$patch_dir/$name is not a patch file named like 0001-what-it-does.patch"
      exit 1
    fi
    cp -- "$file" "$patch_copy/$name"
    patches+=("$name")
  done
  shopt -u nullglob dotglob
fi

if git remote get-url upstream > /dev/null 2>&1; then
  [ "$(git remote get-url upstream)" = "$URL" ] || {
    echo "::error::the remote 'upstream' is not $URL"
    exit 1
  }
else
  git remote add upstream "$URL"
fi
git fetch --no-tags upstream refs/heads/dev
dev=$(git rev-parse FETCH_HEAD)
git checkout -q --detach "$dev"
git config user.name selfhost-build
git config user.email selfhost-build@users.noreply.github.com
echo "dev $dev" > "$INPUTS"

for pr in ${prs[@]+"${prs[@]}"}; do
  info=$(gh api -H 'Accept: application/vnd.github+json' --hostname github.com "repos/$REPO/pulls/$pr" 2>&1) || {
    echo "::error::PR $pr cannot be read from $REPO (gone?): $info"
    exit 1
  }
  state=$(jq -r 'if .merged then "merged" else .state end' <<< "$info")
  want=$(jq -r '.head.sha' <<< "$info")
  if [ "$state" = merged ]; then
    echo "::error::PR $pr is already merged upstream: drop it from .github/selfhost/prs.txt"
    exit 1
  elif [ "$state" != open ]; then
    echo "::error::PR $pr is closed without a merge: drop it from .github/selfhost/prs.txt"
    exit 1
  fi
  git fetch --no-tags upstream "refs/pull/$pr/head"
  head=$(git rev-parse FETCH_HEAD)
  if [ "$head" != "$want" ]; then
    echo "::error::PR $pr changed while it was fetched ($want, then $head): run again"
    exit 1
  fi
  # A merged, rebased or squashed PR may still show as open for a moment
  if git merge-base --is-ancestor "$head" "$dev"; then
    echo "::error::PR $pr is already in upstream dev: drop it from .github/selfhost/prs.txt"
    exit 1
  fi
  if ! git merge --no-ff --no-edit -m "Merge upstream PR $pr" "$head"; then
    echo "::error::PR $pr does not merge cleanly onto dev plus the PRs before it"
    git merge --abort || true
    exit 1
  fi
  echo "pr$pr $head" >> "$INPUTS"
done

for name in ${patches[@]+"${patches[@]}"}; do
  sum=$(sha256sum "$patch_copy/$name" | cut -d' ' -f1)
  if ! git am --quiet "$patch_copy/$name"; then
    git am --abort || true
    echo "::error::patch $name does not apply on top of dev and the listed PRs: update or drop it in .github/selfhost/patches/"
    exit 1
  fi
  echo "patch $name $sum" >> "$INPUTS"
done
