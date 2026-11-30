#!/bin/sh
# Separate-UID spool tests (review R-01/R-02/R-08) in a throwaway Ubuntu 24.04 container.
# The container runs as root only to create the producer/consumer users and the
# protocol layout; every spool and core operation then runs as its own unprivileged
# user via runuser. The checkout is mounted read-only and there is no network.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
engine=${CONTAINER_ENGINE:-$(command -v podman || command -v docker || true)}
[ -n "$engine" ] || { echo "test-crossuid: podman or docker required" >&2; exit 1; }
image=vulnmon-dev:ubuntu-24.04
"$engine" build --quiet -t "$image" -f "$root/contrib/dev/Containerfile" "$root/contrib/dev" >/dev/null
exec "$engine" run --rm --user root --network=none -e VULNMON_CROSSUID=1 -e PYTHONPATH=/src/src \
    -w /src -v "$root:/src:ro,Z" "$image" python3 -m unittest tests.test_crossuid -v
