#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
	cat <<'EOF'
Usage: demo/coap-tun/run-root.sh BINARY SID SOR PYTHON DEP_DIR CLIENT SERVER UID GID HOME
EOF
}

if [[ $# -eq 1 && ("$1" == --help || "$1" == -h) ]]; then
	usage
	exit 0
fi
if [[ ${EUID} -ne 0 ]]; then
	printf 'run-root.sh: must be run as root (EUID=0)\n' >&2
	exit 1
fi
if [[ $# -ne 10 ]]; then
	printf 'run-root.sh: expected 10 arguments\n' >&2
	usage >&2
	exit 2
fi

BINARY=$1
SID=$2
SOR=$3
PYTHON_BIN=$4
DEP_DIR=$5
CLIENT_SCRIPT=$6
SERVER_SCRIPT=$7
RUN_UID=$8
RUN_GID=$9
RUN_HOME=${10}

for path in "$BINARY" "$SID" "$SOR" "$PYTHON_BIN" "$DEP_DIR" "$CLIENT_SCRIPT" "$SERVER_SCRIPT" "$RUN_HOME"; do
	[[ "$path" == /* ]] || {
		printf 'run-root.sh: path is not absolute: %s\n' "$path" >&2
		exit 2
	}
done
[[ -f "$BINARY" && -r "$BINARY" && -x "$BINARY" ]] || {
	printf 'run-root.sh: binary is not a readable executable\n' >&2
	exit 2
}
[[ -f "$PYTHON_BIN" && -r "$PYTHON_BIN" && -x "$PYTHON_BIN" ]] || {
	printf 'run-root.sh: Python is not a readable executable\n' >&2
	exit 2
}
[[ -d "$DEP_DIR" && -r "$DEP_DIR" && -x "$DEP_DIR" ]] || {
	printf 'run-root.sh: dependency directory is not searchable\n' >&2
	exit 2
}
for file in "$SID" "$SOR" "$CLIENT_SCRIPT" "$SERVER_SCRIPT"; do
	[[ -f "$file" && -r "$file" ]] || {
		printf 'run-root.sh: unreadable file: %s\n' "$file" >&2
		exit 2
	}
done
[[ -d "$RUN_HOME" && -r "$RUN_HOME" && -x "$RUN_HOME" ]] || {
	printf 'run-root.sh: home is not a searchable directory\n' >&2
	exit 2
}
[[ "$RUN_UID" =~ ^[0-9]+$ && ! "$RUN_UID" =~ ^0+$ ]] || {
	printf 'run-root.sh: UID must be a non-root decimal number\n' >&2
	exit 2
}
[[ "$RUN_GID" =~ ^[0-9]+$ && ! "$RUN_GID" =~ ^0+$ ]] || {
	printf 'run-root.sh: GID must be a non-root decimal number\n' >&2
	exit 2
}
[[ "$(uname -s)" == Linux ]] || {
	printf 'run-root.sh: Linux is required\n' >&2
	exit 1
}
for tool in ip sysctl mktemp setpriv env; do
	command -v "$tool" >/dev/null 2>&1 || {
		printf 'run-root.sh: missing tool: %s\n' "$tool" >&2
		exit 1
	}
done
[[ -c /dev/net/tun && -r /dev/net/tun && -w /dev/net/tun ]] || {
	printf 'run-root.sh: readable and writable /dev/net/tun is required\n' >&2
	exit 1
}

IP=$(command -v ip)
SYSCTL=$(command -v sysctl)
SETPRIV=$(command -v setpriv)
ENV_BIN=$(command -v env)
TAG=$(printf '%x%04x' "$$" "$RANDOM")
DEV_NS="rschc-dev-$TAG"
CORE_NS="rschc-core-$TAG"
DEV_VETH="rsD$TAG"
CORE_VETH="rsC$TAG"
DEV_LINK_IP=10.253.0.1/30
CORE_LINK_IP=10.253.0.2/30
DEV_LINK=10.253.0.1:56830
CORE_LINK=10.253.0.2:56831
DEV_IPV6=2001:db8::1
CORE_IPV6=2001:db8::2
TUN=rschc0

TMP_DIR=""
DEV_LOG=""
CORE_LOG=""
SERVER_LOG=""
CLIENT_LOG=""
DEV_PID=""
CORE_PID=""
SERVER_PID=""
CLIENT_PID=""
CORE_COAP_LINE=""
DEVICE_COAP_LINE=""
STARTED_PID=""
DEV_NS_CREATED=0
CORE_NS_CREATED=0
VETH_CREATED=0
CLEANED=0

print_log() {
	local label=$1 log=$2
	printf '%s_LOG_BEGIN\n' "$label" >&2
	sed -n '1,80p' "$log" >&2 || true
	printf '%s_LOG_END\n' "$label" >&2
}

diagnostics() {
	local ns
	printf 'ERROR: %s\n' "$1" >&2
	print_log device "$DEV_LOG"
	print_log core "$CORE_LOG"
	print_log server "$SERVER_LOG"
	print_log client "$CLIENT_LOG"
	printf 'TOPOLOGY_DIAGNOSTICS_BEGIN\n' >&2
	for ns in "$DEV_NS" "$CORE_NS"; do
		"$IP" -n "$ns" link show >&2 || true
		"$IP" -n "$ns" -4 addr show >&2 || true
		"$IP" -n "$ns" -6 addr show >&2 || true
		"$IP" -n "$ns" -6 route show >&2 || true
	done
	printf 'TOPOLOGY_DIAGNOSTICS_END\n' >&2
}

fail() {
	diagnostics "$1"
	exit 1
}
step() {
	local description=$1
	shift
	if "$@"; then :; else fail "$description"; fi
}
alive() { kill -0 "$1" 2>/dev/null; }

stop_pid() {
	local pid=$1
	local _i status
	[[ -n "$pid" ]] || return 0
	if alive "$pid"; then :; else return 1; fi
	if kill -TERM "$pid" 2>/dev/null; then :; else return 1; fi
	for _i in {1..20}; do
		if alive "$pid"; then sleep 0.1 || return 1; else break; fi
	done
	if alive "$pid"; then
		if kill -KILL "$pid" 2>/dev/null; then :; else
			if alive "$pid"; then return 1; fi
		fi
		for _i in {1..20}; do
			if alive "$pid"; then sleep 0.1 || return 1; else break; fi
		done
		if alive "$pid"; then return 1; fi
	fi
	if wait "$pid"; then
		status=0
	else
		status=$?
	fi
	case "$status" in
	0 | 137 | 143) return 0 ;;
	*) return 1 ;;
	esac
}

wait_exit() {
	local pid=$1
	local ticks=$2
	local status
	while ((ticks > 0)); do
		if alive "$pid"; then
			if sleep 0.1; then :; else return 124; fi
			ticks=$((ticks - 1))
		else
			if wait "$pid"; then return 0; else
				status=$?
				return "$status"
			fi
		fi
	done
	return 124
}

require_alive() {
	local name=$1 pid=$2 status
	if alive "$pid"; then
		return 0
	fi
	if wait "$pid"; then
		status=0
	else
		status=$?
	fi
	fail "$name exited while waiting for operation evidence (status $status)"
}

wait_for_operations() {
	local ticks=0 line
	DEVICE_OUTBOUND=""
	DEVICE_INBOUND=""
	CORE_INBOUND=""
	CORE_OUTBOUND=""
	while ((ticks < 100)); do
		if [[ -z "$DEVICE_OUTBOUND" ]]; then
			if line=$(grep -m1 -E '^operation=outbound rule=16/8 ' "$DEV_LOG"); then DEVICE_OUTBOUND=$line; fi
		fi
		if [[ -z "$DEVICE_INBOUND" ]]; then
			if line=$(grep -m1 -E '^operation=inbound rule=17/8 ' "$DEV_LOG"); then DEVICE_INBOUND=$line; fi
		fi
		if [[ -z "$CORE_INBOUND" ]]; then
			if line=$(grep -m1 -E '^operation=inbound rule=16/8 ' "$CORE_LOG"); then CORE_INBOUND=$line; fi
		fi
		if [[ -z "$CORE_OUTBOUND" ]]; then
			if line=$(grep -m1 -E '^operation=outbound rule=17/8 ' "$CORE_LOG"); then CORE_OUTBOUND=$line; fi
		fi
		if [[ -n "$DEVICE_OUTBOUND" && -n "$DEVICE_INBOUND" && -n "$CORE_INBOUND" && -n "$CORE_OUTBOUND" ]]; then
			require_alive device "$DEV_PID"
			require_alive core "$CORE_PID"
			require_alive server "$SERVER_PID"
			return 0
		fi
		require_alive device "$DEV_PID"
		require_alive core "$CORE_PID"
		require_alive server "$SERVER_PID"
		if sleep 0.1; then :; else fail 'waiting for Rule 16/17 operation evidence'; fi
		ticks=$((ticks + 1))
	done
	fail 'required Rule 16/17 operation evidence did not arrive within 10 seconds'
}

collect_reconstructed() {
	local core_pattern="^COAP_RECONSTRUCTED side=core direction=request type=[A-Z]+ code=GET mid=[0-9]+ token=[0-9a-f]* path=/c content_format=141 payload=b'ping'\$"
	local device_pattern="^COAP_RECONSTRUCTED side=device direction=response type=[A-Z]+ code=2\\.05[[:space:]]Content mid=[0-9]+ token=[0-9a-f]* content_format=[^[:space:]]+ payload=b'pong'\$"
	if CORE_COAP_LINE=$(grep -m1 -E "$core_pattern" "$SERVER_LOG"); then :; else
		fail 'core reconstructed CoAP request was absent or malformed'
	fi
	if DEVICE_COAP_LINE=$(grep -m1 -E "$device_pattern" "$CLIENT_LOG"); then :; else
		fail 'device reconstructed CoAP response was absent or malformed'
	fi
}

parse_report() {
	local line=$1 expected_operation=$2 expected_rule=$3
	local operation rule received sent
	if [[ "$line" =~ ^operation=([[:alpha:]]+)[[:space:]]+rule=([0-9]+/[0-9]+)[[:space:]]+received=([0-9]+)[[:space:]]+sent=([0-9]+)$ ]]; then
		operation=${BASH_REMATCH[1]}
		rule=${BASH_REMATCH[2]}
		received=${BASH_REMATCH[3]}
		sent=${BASH_REMATCH[4]}
	else
		return 1
	fi
	if [[ "$operation" != "$expected_operation" || "$rule" != "$expected_rule" ]]; then
		return 1
	fi
	REPORT_RULE=$rule
	REPORT_RECEIVED=$received
	REPORT_SENT=$sent
}

require_report() {
	local name=$1 line=$2 expected_operation=$3 expected_rule=$4
	if parse_report "$line" "$expected_operation" "$expected_rule"; then :; else
		fail "$name operation report was malformed"
	fi
}

cross_check_reports() {
	[[ "$DEVICE_OUTBOUND_RULE" == "$CORE_INBOUND_RULE" ]] || fail 'request RuleIDs did not match'
	[[ "$DEVICE_OUTBOUND_SENT" == "$CORE_INBOUND_RECEIVED" ]] || fail 'request compressed byte counts did not match'
	[[ "$DEVICE_OUTBOUND_RECEIVED" == "$CORE_INBOUND_SENT" ]] || fail 'request reconstructed byte counts did not match'
	[[ "$CORE_OUTBOUND_RULE" == "$DEVICE_INBOUND_RULE" ]] || fail 'response RuleIDs did not match'
	[[ "$CORE_OUTBOUND_SENT" == "$DEVICE_INBOUND_RECEIVED" ]] || fail 'response compressed byte counts did not match'
	[[ "$CORE_OUTBOUND_RECEIVED" == "$DEVICE_INBOUND_SENT" ]] || fail 'response reconstructed byte counts did not match'
}

cleanup() {
	local status=$?
	trap - EXIT HUP INT TERM
	set +e
	((CLEANED)) && exit "$status"
	CLEANED=1
	stop_pid "$CLIENT_PID" || true
	stop_pid "$SERVER_PID" || true
	stop_pid "$DEV_PID" || true
	stop_pid "$CORE_PID" || true
	if ((VETH_CREATED)); then
		"$IP" link show dev "$DEV_VETH" >/dev/null 2>&1 && "$IP" link del dev "$DEV_VETH" >/dev/null 2>&1 || true
		"$IP" link show dev "$CORE_VETH" >/dev/null 2>&1 && "$IP" link del dev "$CORE_VETH" >/dev/null 2>&1 || true
	fi
	((DEV_NS_CREATED)) && "$IP" netns del "$DEV_NS" >/dev/null 2>&1 || true
	((CORE_NS_CREATED)) && "$IP" netns del "$CORE_NS" >/dev/null 2>&1 || true
	[[ -z "$TMP_DIR" ]] || rm -rf -- "$TMP_DIR" || true
	exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if ! TMP_DIR=$(mktemp -d -t rschc-tun.XXXXXX); then fail 'creating temporary directory'; fi
step 'restricting temporary directory permissions' chmod 700 "$TMP_DIR"
DEV_LOG="$TMP_DIR/device.log"
CORE_LOG="$TMP_DIR/core.log"
SERVER_LOG="$TMP_DIR/server.log"
CLIENT_LOG="$TMP_DIR/client.log"
if : >"$DEV_LOG" && : >"$CORE_LOG" && : >"$SERVER_LOG" && : >"$CLIENT_LOG"; then :; else fail 'creating endpoint logs'; fi

step 'creating device namespace' "$IP" netns add "$DEV_NS"
DEV_NS_CREATED=1
step 'creating core namespace' "$IP" netns add "$CORE_NS"
CORE_NS_CREATED=1
step 'creating veth pair' "$IP" link add "$DEV_VETH" type veth peer name "$CORE_VETH"
VETH_CREATED=1
step 'moving device veth' "$IP" link set "$DEV_VETH" netns "$DEV_NS"
step 'moving core veth' "$IP" link set "$CORE_VETH" netns "$CORE_NS"
step 'bringing up device loopback' "$IP" -n "$DEV_NS" link set lo up
step 'bringing up core loopback' "$IP" -n "$CORE_NS" link set lo up
step 'bringing up device veth' "$IP" -n "$DEV_NS" link set "$DEV_VETH" up
step 'bringing up core veth' "$IP" -n "$CORE_NS" link set "$CORE_VETH" up
step 'assigning device IPv4 link' "$IP" -n "$DEV_NS" addr add "$DEV_LINK_IP" dev "$DEV_VETH"
step 'assigning core IPv4 link' "$IP" -n "$CORE_NS" addr add "$CORE_LINK_IP" dev "$CORE_VETH"

start_endpoint() {
	local ns=$1 role=$2 bind=$3 peer=$4 log=$5
	"$IP" netns exec "$ns" "$BINARY" run "$role" --sid "$SID" --sor "$SOR" \
		--device-id demo-device --device-iid 0000000000000001 --application-iid 0000000000000002 \
		--link-bind "$bind" --link-peer "$peer" --tun-name "$TUN" --tun-mtu 1280 \
		>"$log" 2>&1 &
	STARTED_PID=$!
}
start_endpoint "$DEV_NS" device "$DEV_LINK" "$CORE_LINK" "$DEV_LOG"
DEV_PID=$STARTED_PID
start_endpoint "$CORE_NS" core "$CORE_LINK" "$DEV_LINK" "$CORE_LOG"
CORE_PID=$STARTED_PID

wait_line() {
	local name=$1 pid=$2 log=$3 expected=$4 exact=$5
	local ticks=0 status matched
	while ((ticks < 100)); do
		matched=0
		if [[ "$exact" == 1 ]]; then
			if grep -Fqx "$expected" "$log"; then matched=1; fi
		else
			if grep -Fq "$expected" "$log"; then matched=1; fi
		fi
		if ((matched)); then
			if alive "$pid"; then return 0; fi
			if wait "$pid"; then status=0; else status=$?; fi
			fail "$name exited after readiness check (status $status)"
		fi
		if alive "$pid"; then :; else
			if wait "$pid"; then status=0; else status=$?; fi
			fail "$name exited before readiness (status $status)"
		fi
		if sleep 0.1; then :; else fail "waiting for $name"; fi
		ticks=$((ticks + 1))
	done
	fail "$name did not become ready within 10 seconds"
}
wait_line device "$DEV_PID" "$DEV_LOG" 'READY role=device ' 0
wait_line core "$CORE_PID" "$CORE_LOG" 'READY role=core ' 0

for ns in "$DEV_NS" "$CORE_NS"; do
	step "disabling IPv6 flow labels in $ns" "$IP" netns exec "$ns" "$SYSCTL" -q -w net.ipv6.auto_flowlabels=0
	step "setting TUN hop limit in $ns" "$IP" netns exec "$ns" "$SYSCTL" -q -w net.ipv6.conf."$TUN".hop_limit=64
	if "$IP" -n "$ns" link show dev "$TUN" >/dev/null 2>&1; then :; else
		fail "TUN $TUN is missing in $ns"
	fi
done
step 'assigning device IPv6 address' "$IP" -n "$DEV_NS" -6 addr add "$DEV_IPV6/128" dev lo
step 'assigning core IPv6 address' "$IP" -n "$CORE_NS" -6 addr add "$CORE_IPV6/128" dev lo
step 'adding device IPv6 route' "$IP" -n "$DEV_NS" -6 route add "$CORE_IPV6/128" dev "$TUN" src "$DEV_IPV6"
step 'adding core IPv6 route' "$IP" -n "$CORE_NS" -6 route add "$DEV_IPV6/128" dev "$TUN" src "$CORE_IPV6"

if DEVICE_ROUTE=$("$IP" -n "$DEV_NS" -6 route get "$CORE_IPV6" from "$DEV_IPV6"); then :; else fail 'device IPv6 route lookup failed'; fi
[[ "$DEVICE_ROUTE" == *"dev $TUN"* && "$DEVICE_ROUTE" == *"src $DEV_IPV6"* ]] || fail 'device route is not through the TUN'
if CORE_ROUTE=$("$IP" -n "$CORE_NS" -6 route get "$DEV_IPV6" from "$CORE_IPV6"); then :; else fail 'core IPv6 route lookup failed'; fi
[[ "$CORE_ROUTE" == *"dev $TUN"* && "$CORE_ROUTE" == *"src $CORE_IPV6"* ]] || fail 'core route is not through the TUN'

if alive "$DEV_PID" && alive "$CORE_PID"; then :; else fail 'endpoint exited before topology completion'; fi
printf '%s\n' TOPOLOGY_READY

start_python() {
	local ns=$1 script=$2 log=$3
	shift 3
	"$IP" netns exec "$ns" "$SETPRIV" --reuid "$RUN_UID" --regid "$RUN_GID" --clear-groups -- \
		"$ENV_BIN" -i HOME="$RUN_HOME" PYTHONPATH="$DEP_DIR" "$PYTHON_BIN" -s "$script" "$@" \
		>"$log" 2>&1 &
	STARTED_PID=$!
}
start_python "$CORE_NS" "$SERVER_SCRIPT" "$SERVER_LOG" --bind-address "$CORE_IPV6" --port 5683 --uri /c
SERVER_PID=$STARTED_PID
wait_line server "$SERVER_PID" "$SERVER_LOG" 'SERVER_READY bind=[2001:db8::2]:5683 uri=/c' 1
start_python "$DEV_NS" "$CLIENT_SCRIPT" "$CLIENT_LOG" --bind-address "$DEV_IPV6" --port 5683 --uri 'coap://[2001:db8::2]:5683/c' --timeout 5
CLIENT_PID=$STARTED_PID

if wait_exit "$CLIENT_PID" 100; then CLIENT_STATUS=0; else
	CLIENT_STATUS=$?
	fail "client exited with status $CLIENT_STATUS"
fi
CLIENT_PID=""
if grep -Fqx "CLIENT_RESULT code=2.05 Content payload=b'pong'" "$CLIENT_LOG"; then :; else fail 'client did not report the successful result'; fi

collect_reconstructed
wait_for_operations

require_report 'device outbound' "$DEVICE_OUTBOUND" outbound 16/8
DEVICE_OUTBOUND_RULE=$REPORT_RULE
DEVICE_OUTBOUND_RECEIVED=$REPORT_RECEIVED
DEVICE_OUTBOUND_SENT=$REPORT_SENT
require_report 'device inbound' "$DEVICE_INBOUND" inbound 17/8
DEVICE_INBOUND_RULE=$REPORT_RULE
DEVICE_INBOUND_RECEIVED=$REPORT_RECEIVED
DEVICE_INBOUND_SENT=$REPORT_SENT
require_report 'core inbound' "$CORE_INBOUND" inbound 16/8
CORE_INBOUND_RULE=$REPORT_RULE
CORE_INBOUND_RECEIVED=$REPORT_RECEIVED
CORE_INBOUND_SENT=$REPORT_SENT
require_report 'core outbound' "$CORE_OUTBOUND" outbound 17/8
CORE_OUTBOUND_RULE=$REPORT_RULE
CORE_OUTBOUND_RECEIVED=$REPORT_RECEIVED
CORE_OUTBOUND_SENT=$REPORT_SENT
cross_check_reports

printf '%s\n' R_SCHC_OPERATIONS
printf '%s\n' "$DEVICE_OUTBOUND" "$CORE_INBOUND" "$CORE_OUTBOUND" "$DEVICE_INBOUND"
printf '%s\n' 'SCHC_REQUEST device -> core'
printf '  device r-schc: IPv6/UDP/CoAP %s bytes -> Rule %s -> SCHC %s bytes\n' \
	"$DEVICE_OUTBOUND_RECEIVED" "$DEVICE_OUTBOUND_RULE" "$DEVICE_OUTBOUND_SENT"
printf '  core r-schc: SCHC %s bytes -> Rule %s -> reconstructed IPv6/UDP/CoAP %s bytes\n' \
	"$CORE_INBOUND_RECEIVED" "$CORE_INBOUND_RULE" "$CORE_INBOUND_SENT"
printf '  %s\n' "$CORE_COAP_LINE"
printf '%s\n' 'SCHC_RESPONSE core -> device'
printf '  core r-schc: IPv6/UDP/CoAP %s bytes -> Rule %s -> SCHC %s bytes\n' \
	"$CORE_OUTBOUND_RECEIVED" "$CORE_OUTBOUND_RULE" "$CORE_OUTBOUND_SENT"
printf '  device r-schc: SCHC %s bytes -> Rule %s -> reconstructed IPv6/UDP/CoAP %s bytes\n' \
	"$DEVICE_INBOUND_RECEIVED" "$DEVICE_INBOUND_RULE" "$DEVICE_INBOUND_SENT"
printf '  %s\n' "$DEVICE_COAP_LINE"

if stop_pid "$SERVER_PID"; then :; else fail 'server was not reaped after shutdown'; fi
SERVER_PID=""
if stop_pid "$DEV_PID"; then :; else fail 'device endpoint was not reaped after shutdown'; fi
DEV_PID=""
if stop_pid "$CORE_PID"; then :; else fail 'core endpoint was not reaped after shutdown'; fi
CORE_PID=""

printf '%s\n' DEMO_SUCCESS
exit 0
