#!/usr/bin/env bash
# Run tests/run_all.sh on Linux, in a Docker container, from macOS or Linux.
#
# Usage: bash tests/run_linux.sh [image]      (default image: ubuntu:24.04)
#
# The container matches the setup that broke v1: Ubuntu's apt ripgrep (built
# without PCRE2), GNU grep and mawk. It also gets shellcheck, python3 and the
# gitleaks release binary, checked against its published checksum.
# The repo is mounted read-only and copied inside the container, so nothing
# here is changed. Needs Docker and network access for apt and the download.
# Exit: run_all.sh's exit code (0 if everything passed).

set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGE="${1:-ubuntu:24.04}"
GITLEAKS_VERSION="8.30.1"

command -v docker >/dev/null 2>&1 || { echo "docker not found; install Docker Desktop, Colima or OrbStack first"; exit 2; }
docker info >/dev/null 2>&1 || { echo "docker is installed but not running; start it first"; exit 2; }

echo "image: $IMAGE   gitleaks: $GITLEAKS_VERSION"
docker run --rm -e GITLEAKS_VERSION="$GITLEAKS_VERSION" -v "$ROOT":/src:ro "$IMAGE" bash -c '
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq git ripgrep shellcheck python3 curl ca-certificates >/dev/null 2>&1
case "$(dpkg --print-architecture)" in
  amd64) arch=x64 ;; arm64) arch=arm64 ;; *) echo "unsupported architecture"; exit 2 ;;
esac
base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
tarball="gitleaks_${GITLEAKS_VERSION}_linux_${arch}.tar.gz"
cd /tmp
curl -sSfLO "$base/$tarball"
curl -sSfL "$base/gitleaks_${GITLEAKS_VERSION}_checksums.txt" | grep " $tarball\$" | sha256sum -c - >/dev/null
tar -xzf "$tarball" gitleaks && mv gitleaks /usr/local/bin/
cp -r /src /tmp/repo && cd /tmp/repo
git config --global user.email t@example.com
git config --global user.name test
git config --global --add safe.directory "*"
echo "awk:   $(readlink -f "$(command -v awk)")"
set +e
bash tests/run_all.sh
'
