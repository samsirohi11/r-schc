#!/usr/bin/env bash
set -Eeuo pipefail

DEP_DIR=""

usage() {
	cat <<'EOF'
Usage: demo/coap-tun/run.sh

Build schc-cli, install the aiocoap requirement in a temporary /tmp target,
and run the privileged namespace and application smoke harness.
EOF
}

cleanup() {
	local status=$?
	trap - EXIT HUP INT TERM
	[[ -z "$DEP_DIR" ]] || rm -rf -- "$DEP_DIR" || true
	exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ $# -gt 0 ]]; then
	case "$1" in
	--help | -h)
		[[ $# -eq 1 ]] || {
			printf 'run.sh: --help takes no arguments\n' >&2
			exit 2
		}
		usage
		exit 0
		;;
	*)
		printf 'run.sh: unexpected argument: %s\n' "$1" >&2
		exit 2
		;;
	esac
fi

if [[ ${EUID} -eq 0 ]]; then
	printf 'run.sh: refuse to run as root\n' >&2
	exit 1
fi
if [[ "$(uname -s)" != Linux ]]; then
	printf 'run.sh: Linux is required\n' >&2
	exit 1
fi
for tool in cargo sudo python3 id mktemp rm uname dirname env; do
	command -v "$tool" >/dev/null 2>&1 || {
		printf 'run.sh: missing tool: %s\n' "$tool" >&2
		exit 1
	}
done

PYTHON_BIN=$(command -v python3)
"$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || {
	printf 'run.sh: Python 3.10 or newer is required\n' >&2
	exit 1
}
"$PYTHON_BIN" -m pip --version >/dev/null 2>&1 || {
	printf 'run.sh: python3 -m pip is required\n' >&2
	exit 1
}

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd -P)
BINARY="$REPO_DIR/target/release/r-schc"
SID="$REPO_DIR/fixtures/core/ietf-schc@2026-05-07.sid"
SOR="$REPO_DIR/fixtures/core/core.sor"
REQUIREMENTS="$SCRIPT_DIR/requirements.txt"
CLIENT_SCRIPT="$SCRIPT_DIR/client.py"
SERVER_SCRIPT="$SCRIPT_DIR/server.py"
RUN_UID=$(id -u)
RUN_GID=$(id -g)
RUN_HOME=${HOME:-}

[[ -x "$SCRIPT_DIR/run-root.sh" ]] || {
	printf 'run.sh: run-root.sh is not executable\n' >&2
	exit 1
}
for file in "$SID" "$SOR" "$REQUIREMENTS" "$CLIENT_SCRIPT" "$SERVER_SCRIPT"; do
	[[ -r "$file" ]] || {
		printf 'run.sh: unreadable file: %s\n' "$file" >&2
		exit 1
	}
done
[[ "$RUN_HOME" == /* && -d "$RUN_HOME" ]] || {
	printf 'run.sh: HOME must be an absolute directory\n' >&2
	exit 1
}

DEP_DIR=$(mktemp -d /tmp/r-schc-aiocoap.XXXXXX)
[[ -O "$DEP_DIR" ]] || {
	printf 'run.sh: temporary directory is not user-owned\n' >&2
	exit 1
}
"$PYTHON_BIN" -m pip install --disable-pip-version-check --target "$DEP_DIR" --requirement "$REQUIREMENTS"
env -i HOME="$RUN_HOME" PYTHONPATH="$DEP_DIR" "$PYTHON_BIN" -s -c 'import aiocoap'

cd -- "$REPO_DIR"
cargo build --locked --release -p schc-cli --bin r-schc
[[ -x "$BINARY" ]] || {
	printf 'run.sh: release binary was not built\n' >&2
	exit 1
}

set +e
sudo -- "$SCRIPT_DIR/run-root.sh" "$BINARY" "$SID" "$SOR" "$PYTHON_BIN" "$DEP_DIR" "$CLIENT_SCRIPT" "$SERVER_SCRIPT" "$RUN_UID" "$RUN_GID" "$RUN_HOME"
status=$?
set -e
exit "$status"
