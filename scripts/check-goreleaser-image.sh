#!/usr/bin/env bash
# ========================== check-goreleaser-image.sh ================================
#
#   Regression guard for the GoReleaser image.
#
#   WHY THIS EXISTS: the released image is built from Dockerfile.goreleaser, not from
#   Dockerfile. Every binary that the regular Dockerfile's ENTRYPOINT/HEALTHCHECK or the
#   docker-compose healthcheck invokes must also be COPYed into Dockerfile.goreleaser.
#   Otherwise the release image starts fine but its healthcheck fails (or is missing),
#   and nothing in CI builds the goreleaser image to notice.
#
#   WHAT IS CHECKED:
#     A. Absolute binaries in exec-form ENTRYPOINT and HEALTHCHECK ... CMD of Dockerfile.
#     B. Absolute binaries in the healthcheck "test:" of docker-compose.yml.
#     Each must appear as the destination of a COPY in Dockerfile.goreleaser.
#
#   Run manually:  bash scripts/check-goreleaser-image.sh
#   Pre-commit:    called automatically by scripts/hooks/pre-commit
#
#   Exit: 0 = every binary is copied, 1 = gap found or nothing parsed (commit is blocked)
#
# ======================================================================================
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$REPO_ROOT"

DOCKERFILE=deploy/container/docker/Dockerfile
GORELEASER_DOCKERFILE=deploy/container/docker/Dockerfile.goreleaser
COMPOSE=deploy/container/docker/docker-compose.yml

# Backslash-continued instructions are joined into one logical line, so a CMD on the
# continuation line is seen together with its HEALTHCHECK.
join_continuations() {
  awk '{
    if (sub(/\\$/, "")) { buf = buf $0 " " }
    else                { print buf $0; buf = "" }
  } END { if (buf != "") print buf }' "$1"
}

# Emits "<absolute path>\t<where it is used>" for each binary the Dockerfile runs.
extract_dockerfile_binaries() {
  local entrypoint_re='^[[:space:]]*ENTRYPOINT[[:space:]]*\[[[:space:]]*"(/[^"]*)"'
  local healthcheck_re='^[[:space:]]*HEALTHCHECK.*CMD[[:space:]]*\[[[:space:]]*"(/[^"]*)"'
  local line
  join_continuations "$DOCKERFILE" | while IFS= read -r line; do
    if [[ $line =~ $entrypoint_re ]]; then
      printf '%s\tENTRYPOINT in %s\n' "${BASH_REMATCH[1]}" "$DOCKERFILE"
    elif [[ $line =~ $healthcheck_re ]]; then
      printf '%s\tHEALTHCHECK in %s\n' "${BASH_REMATCH[1]}" "$DOCKERFILE"
    fi
  done
}

# Emits "<absolute path>\t<where it is used>" for the compose healthcheck binary.
extract_compose_binaries() {
  local quoted_path_re='"(/[^"]*)"'
  local line
  awk '/^[[:space:]]*healthcheck:/ { h = 1; next }
       h && /^[[:space:]]*test:/   { print; h = 0 }' "$COMPOSE" |
  while IFS= read -r line; do
    if [[ $line =~ $quoted_path_re ]]; then
      printf '%s\tcompose healthcheck in %s\n' "${BASH_REMATCH[1]}" "$COMPOSE"
    fi
  done
}

# Destinations of every COPY in the GoReleaser Dockerfile (last field of each COPY).
copy_destinations() {
  join_continuations "$GORELEASER_DOCKERFILE" | awk 'toupper($1) == "COPY" { print $NF }'
}

REQUIRED="$({ extract_dockerfile_binaries; extract_compose_binaries; })"
if [[ -z $REQUIRED ]]; then
  # An empty parse would pass silently — treat it as a broken checker, not a clean tree.
  echo "check-goreleaser-image: no binaries found in $DOCKERFILE or $COMPOSE — checker needs updating" >&2
  exit 1
fi

COPIED="$(copy_destinations)"
FAIL=0
while IFS=$'\t' read -r path source; do
  if ! grep -qxF -- "$path" <<<"$COPIED"; then
    echo "check-goreleaser-image: $path is used by $source but is not COPYed in $GORELEASER_DOCKERFILE" >&2
    FAIL=1
  fi
done <<<"$REQUIRED"

if [[ $FAIL -eq 0 ]]; then
  echo "check-goreleaser-image: all binaries used by the image are COPYed in $GORELEASER_DOCKERFILE"
fi
exit "$FAIL"
