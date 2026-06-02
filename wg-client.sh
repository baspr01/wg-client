#!/usr/bin/env bash
# wg-client — WireGuard peer/client management CLI
# Manages peers and client configs only — does NOT touch server setup or global routing

set -euo pipefail

# ─── Constants ────────────────────────────────────────────────────────────────

readonly VERSION="1.0.0"
readonly CLIENTS_DIR="/etc/wireguard/clients"
readonly WG_DIR="/etc/wireguard"
SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_NAME

# ─── Colors ───────────────────────────────────────────────────────────────────

if [[ -t 1 ]]; then
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
# BLUE intentionally omitted — unused
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'
else
RED='' GREEN='' YELLOW='' CYAN='' BOLD='' DIM='' RESET=''
fi

# ─── Logging ──────────────────────────────────────────────────────────────────

info()    { printf "${GREEN}[+]${RESET} %s\n" "$*"; }
warn()    { printf "${YELLOW}[!]${RESET} %s\n" "$*" >&2; }
error()   { printf "${RED}[✗]${RESET} %s\n" "$*" >&2; }
die()     { error "$*"; exit 1; }
header()  { printf "\n${BOLD}${CYAN}%s${RESET}\n" "$*"; }
dim()     { printf "${DIM}%s${RESET}\n" "$*"; }

# ─── Temp file cleanup ────────────────────────────────────────────────────────

_TMPFILES=()

make_tmp() {
local f
f="$(mktemp)"
_TMPFILES+=("$f")
echo "$f"
}

cleanup() {
local f
for f in "${_TMPFILES[@]+"${_TMPFILES[@]}"}"; do
    [[ -f "$f" ]] && rm -f "$f"
done
}

trap cleanup EXIT INT TERM

# ─── Dependency checks ────────────────────────────────────────────────────────

require_root() {
[[ $EUID -eq 0 ]] || die "This command must be run as root."
}

check_deps() {
local missing=()
local dep
for dep in wg wg-quick ip awk sed grep; do
    command -v "$dep" &>/dev/null || missing+=("$dep")
done
if [[ ${#missing[@]} -gt 0 ]]; then
    die "Missing required tools: ${missing[*]}"
fi
}

check_jq() {
command -v jq &>/dev/null || die "jq is required but not installed. Run: apt-get install jq"
}

check_qrencode() {
command -v qrencode &>/dev/null || die "qrencode is required but not installed. Run: apt-get install qrencode"
}

# ─── Input validation ─────────────────────────────────────────────────────────

validate_client_name() {
local name="$1"
# Allow alphanumeric, dash, underscore, dot — max 64 chars
[[ "$name" =~ ^[a-zA-Z0-9._-]{1,64}$ ]] || \
    die "Invalid client name '${name}'. Use only: a-z A-Z 0-9 . _ - (max 64 chars)"
}

validate_interface() {
local iface="$1"
[[ "$iface" =~ ^[a-zA-Z0-9_-]{1,15}$ ]] || \
    die "Invalid interface name '${iface}'."
[[ -f "${WG_DIR}/${iface}.conf" ]] || \
    die "Interface config not found: ${WG_DIR}/${iface}.conf"
}

# ─── Interface discovery ──────────────────────────────────────────────────────

list_interfaces() {
local ifaces=()
local f
for f in "${WG_DIR}"/*.conf; do
    [[ -f "$f" ]] || continue
    local name
    name="$(basename "$f" .conf)"
    # Skip client sub-configs if any end up here
    [[ "$name" == *"client"* ]] && continue
    ifaces+=("$name")
done
printf '%s\n' "${ifaces[@]+"${ifaces[@]}"}"
}

# ─── Server config parsing ────────────────────────────────────────────────────

# Extract [Interface] Address field from server config
get_server_address() {
local iface="$1"
local conf="${WG_DIR}/${iface}.conf"
awk '/^\[Interface\]/,/^\[/' "$conf" | \
    grep -i '^Address' | head -1 | \
    sed 's/.*=\s*//' | tr -d ' '
}

# Extract server public key
get_server_pubkey() {
local iface="$1"
local conf="${WG_DIR}/${iface}.conf"
local privkey
privkey="$(awk '/^\[Interface\]/,/^\[/' "$conf" | \
    grep -i '^PrivateKey' | head -1 | sed 's/.*=\s*//' | tr -d ' ')"
[[ -n "$privkey" ]] || die "Cannot find PrivateKey in ${conf}"
echo "$privkey" | wg pubkey
}

# Extract server ListenPort
get_server_port() {
local iface="$1"
local conf="${WG_DIR}/${iface}.conf"
awk '/^\[Interface\]/,/^\[/' "$conf" | \
    grep -i '^ListenPort' | head -1 | \
    sed 's/.*=\s*//' | tr -d ' '
}

# Extract server Endpoint (DNS/IP) — reads from a comment or falls back to hostname
get_server_endpoint() {
local iface="$1"
local conf="${WG_DIR}/${iface}.conf"
# Look for a comment like: # Endpoint = vpn.example.com
local ep
ep="$(grep -i '^\s*#\s*Endpoint\s*=' "$conf" 2>/dev/null | head -1 | sed 's/.*=\s*//' | tr -d ' ')"
if [[ -z "$ep" ]]; then
    # Fall back to system hostname
    ep="$(hostname -f 2>/dev/null || hostname)"
fi
echo "$ep"
}

# Get DNS from server config comment or use defaults
get_server_dns() {
local iface="$1"
local conf="${WG_DIR}/${iface}.conf"
local dns
dns="$(grep -i '^\s*#\s*DNS\s*=' "$conf" 2>/dev/null | head -1 | sed 's/.*=\s*//' | tr -d ' ')"
if [[ -z "$dns" ]]; then
    dns="1.1.1.1, 2606:4700:4700::1111"
fi
echo "$dns"
}

# Parse all AllowedIPs from existing [Peer] blocks in server config
get_used_ips() {
local iface="$1"
local conf="${WG_DIR}/${iface}.conf"
# Extract AllowedIPs lines from all [Peer] sections
awk '/^\[Peer\]/,/^(\[|$)/' "$conf" | \
    grep -i '^AllowedIPs' | \
    sed 's/.*=\s*//' | \
    tr ',' '\n' | \
    sed 's/\s//g'
}

# ─── IP allocation ────────────────────────────────────────────────────────────

# Parse IPv4 network from server Address (e.g. 10.66.67.1/24 → 10.66.67)
get_ipv4_prefix() {
local addr="$1"
# addr may be comma-separated list; find the IPv4 one
local ipv4
ipv4="$(echo "$addr" | tr ',' '\n' | grep -v ':' | head -1 | tr -d ' ')"
[[ -n "$ipv4" ]] || return 1
# Extract the /prefix
local ip="${ipv4%%/*}"
# Return first three octets
echo "${ip%.*}"
}

# Parse IPv6 prefix from server Address (e.g. fd42:42:43::1/64 → fd42:42:43::)
get_ipv6_prefix() {
local addr="$1"
local ipv6
ipv6="$(echo "$addr" | tr ',' '\n' | grep ':' | head -1 | tr -d ' ')"
[[ -n "$ipv6" ]] || return 1
local ip="${ipv6%%/*}"
# Return everything up to and including the last :: or last colon group
# For fd42:42:43::1 → fd42:42:43::
echo "${ip%:*}::"
}

# Find next free IPv4 in /24 subnet (starts at .2, skips .1 server and used)
alloc_ipv4() {
local iface="$1"
local prefix="$2"   # e.g. 10.66.67
local used
used="$(get_used_ips "$iface")"
# Also collect IPs from client meta files
local meta_ips
meta_ips="$(find "${CLIENTS_DIR}/${iface}" -name "meta.json" -print0 2>/dev/null | \
    xargs -0 -I{} sh -c 'jq -r .ipv4 "{}" 2>/dev/null' | grep -v null || true)"
local all_used
all_used="$(printf '%s\n%s\n' "$used" "$meta_ips")"

local i
for i in $(seq 2 254); do
    local candidate="${prefix}.${i}"
    if ! echo "$all_used" | grep -qF "${candidate}"; then
    echo "$candidate"
    return 0
    fi
done
die "No free IPv4 addresses in ${prefix}.0/24"
}

# Find next free IPv6 host address (starts at ::2)
alloc_ipv6() {
local iface="$1"
local prefix="$2"   # e.g. fd42:42:43::
local used
used="$(get_used_ips "$iface")"
local meta_ips
meta_ips="$(find "${CLIENTS_DIR}/${iface}" -name "meta.json" -print0 2>/dev/null | \
    xargs -0 -I{} sh -c 'jq -r .ipv6 "{}" 2>/dev/null' | grep -v null || true)"
local all_used
all_used="$(printf '%s\n%s\n' "$used" "$meta_ips")"

local i
for i in $(seq 2 254); do
    local candidate="${prefix}${i}"
    if ! echo "$all_used" | grep -qF "${candidate}"; then
    echo "$candidate"
    return 0
    fi
done
die "No free IPv6 addresses in ${prefix}/64"
}

# ─── Key management ───────────────────────────────────────────────────────────

generate_keypair() {
local dir="$1"
local privkey pubkey
privkey="$(wg genkey)"
pubkey="$(echo "$privkey" | wg pubkey)"
printf '%s' "$privkey" > "${dir}/private.key"
printf '%s' "$pubkey"  > "${dir}/public.key"
chmod 600 "${dir}/private.key"
chmod 644 "${dir}/public.key"
}

generate_psk() {
local dir="$1"
local psk
psk="$(wg genpsk)"
printf '%s' "$psk" > "${dir}/psk.key"
chmod 600 "${dir}/psk.key"
}

read_key() {
local path="$1"
[[ -f "$path" ]] || die "Key file not found: $path"
cat "$path"
}

# ─── Client directory helpers ─────────────────────────────────────────────────

client_dir() {
local iface="$1" client="$2"
echo "${CLIENTS_DIR}/${iface}/${client}"
}

client_exists() {
local iface="$1" client="$2"
[[ -d "$(client_dir "$iface" "$client")" ]]
}

require_client() {
local iface="$1" client="$2"
client_exists "$iface" "$client" || \
    die "Client '${client}' not found on interface '${iface}'."
}

# ─── meta.json helpers ────────────────────────────────────────────────────────

write_meta() {
local dir="$1"
local name="$2" iface="$3" ipv4="$4" ipv6="$5" pubkey="$6" enabled="$7"
local created_at
created_at="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
jq -n \
    --arg name      "$name" \
    --arg iface     "$iface" \
    --arg created   "$created_at" \
    --arg ipv4      "$ipv4" \
    --arg ipv6      "$ipv6" \
    --arg pubkey    "$pubkey" \
    --argjson en    "$enabled" \
    '{
    name:       $name,
    interface:  $iface,
    created_at: $created,
    ipv4:       $ipv4,
    ipv6:       $ipv6,
    public_key: $pubkey,
    enabled:    $en
    }' > "${dir}/meta.json"
chmod 600 "${dir}/meta.json"
}

read_meta() {
local dir="$1"
local meta="${dir}/meta.json"
[[ -f "$meta" ]] || die "meta.json not found in ${dir}"
cat "$meta"
}

meta_field() {
local dir="$1" field="$2"
read_meta "$dir" | jq -r ".$field"
}

update_meta_field() {
local dir="$1" field="$2" value="$3"
local meta="${dir}/meta.json"
local tmp
tmp="$(make_tmp)"
jq --arg v "$value" ".${field} = \$v" "$meta" > "$tmp"
mv "$tmp" "$meta"
chmod 600 "$meta"
}

update_meta_bool() {
local dir="$1" field="$2" value="$3"
local meta="${dir}/meta.json"
local tmp
tmp="$(make_tmp)"
jq --argjson v "$value" ".${field} = \$v" "$meta" > "$tmp"
mv "$tmp" "$meta"
chmod 600 "$meta"
}

# ─── Server config peer management ───────────────────────────────────────────

# Check if a public key already exists as a peer in server config
peer_exists_in_conf() {
local iface="$1" pubkey="$2"
local conf="${WG_DIR}/${iface}.conf"
grep -qF "PublicKey = ${pubkey}" "$conf" 2>/dev/null
}

# Add a [Peer] block to server config file (persistent storage)
add_peer_to_conf() {
local iface="$1" pubkey="$2" psk="$3" ipv4="$4" ipv6="$5" client_name="$6"
local conf="${WG_DIR}/${iface}.conf"

# Avoid duplicates
if peer_exists_in_conf "$iface" "$pubkey"; then
    warn "Peer ${pubkey} already in ${conf}, skipping file append."
    return 0
fi

# Append peer block with a comment for identification
cat >> "$conf" <<EOF

# Client: ${client_name}
[Peer]
PublicKey = ${pubkey}
PresharedKey = ${psk}
AllowedIPs = ${ipv4}/32, ${ipv6}/128
EOF
info "Peer appended to ${conf}"
}

# Remove a [Peer] block from server config by public key
remove_peer_from_conf() {
local iface="$1" pubkey="$2"
local conf="${WG_DIR}/${iface}.conf"
local tmp
tmp="$(make_tmp)"

# Use awk to remove the peer block (including preceding comment line)
awk -v key="$pubkey" '
    /^\[Peer\]/ { in_peer=1; peer_block=""; next }
    in_peer && /^\[/ { in_peer=0 }
    in_peer {
    peer_block = peer_block "\n" $0
    if ($0 ~ "PublicKey = " key) { found=1 }
    next
    }
    !in_peer {
    if (found) { found=0; peer_block=""; next }
    print
    }
' "$conf" > "$tmp"

# Simpler, more reliable approach: python-free sed-based removal
# We use a two-pass approach: mark the peer block, then delete it
local escaped_key
escaped_key="$(printf '%s\n' "$pubkey" | sed "s/[][\\\\.*^$()+?{|]/\\\\&/g")"

# Build new config without the matching peer block
awk -v key="$escaped_key" '
    BEGIN { skip=0; buf="" }
    /^\[Peer\]/ {
    buf = $0 "\n"
    skip = 0
    next
    }
    buf != "" {
    if (/^PublicKey/ && $0 ~ key) {
        skip = 1
        buf = ""
        next
    }
    if (/^\[/ || /^$/) {
        if (!skip) printf "%s", buf
        buf = ""
        skip = 0
        if (/^\[/) { print; next }
        next
    }
    buf = buf $0 "\n"
    next
    }
    { print }
' "$conf" > "$tmp"

cp "$tmp" "$conf"
info "Peer removed from ${conf}"
}

# Apply peer to running WireGuard interface via wg set
apply_peer_live() {
local iface="$1" pubkey="$2" psk="$3" ipv4="$4" ipv6="$5"
if ip link show "$iface" &>/dev/null; then
    local psk_file
    psk_file="$(make_tmp)"
    printf '%s' "$psk" > "$psk_file"
    wg set "$iface" \
    peer "$pubkey" \
    preshared-key "$psk_file" \
    allowed-ips "${ipv4}/32,${ipv6}/128"
    info "Peer applied to live interface ${iface}"
else
    warn "Interface ${iface} is not up — peer will be active after wg-quick up ${iface}"
fi
}

# Remove peer from running interface
remove_peer_live() {
local iface="$1" pubkey="$2"
if ip link show "$iface" &>/dev/null; then
    wg set "$iface" peer "$pubkey" remove
    info "Peer removed from live interface ${iface}"
fi
}

# Save running config back to file (wg-quick save)
save_interface() {
local iface="$1"
if ip link show "$iface" &>/dev/null; then
    wg-quick save "$iface" 2>/dev/null || \
    warn "wg-quick save failed — config file may be out of sync"
fi
}

# ─── Client config generation ─────────────────────────────────────────────────

build_client_conf() {
local iface="$1" client="$2"
local dir
dir="$(client_dir "$iface" "$client")"

local privkey pubkey psk
privkey="$(read_key "${dir}/private.key")"
pubkey="$(read_key "${dir}/public.key")"
psk="$(read_key "${dir}/psk.key")"

local ipv4 ipv6
ipv4="$(meta_field "$dir" "ipv4")"
ipv6="$(meta_field "$dir" "ipv6")"

local server_pubkey server_port server_endpoint server_dns
server_pubkey="$(get_server_pubkey "$iface")"
server_port="$(get_server_port "$iface")"
server_endpoint="$(get_server_endpoint "$iface")"
server_dns="$(get_server_dns "$iface")"

cat > "${dir}/client.conf" <<EOF
[Interface]
PrivateKey = ${privkey}
Address = ${ipv4}/32, ${ipv6}/128
DNS = ${server_dns}

[Peer]
PublicKey = ${server_pubkey}
PresharedKey = ${psk}
Endpoint = ${server_endpoint}:${server_port}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF
chmod 600 "${dir}/client.conf"
}

# ─── Commands ─────────────────────────────────────────────────────────────────

cmd_list() {
local filter_iface="${1:-}"
check_jq

local ifaces
if [[ -n "$filter_iface" ]]; then
    validate_interface "$filter_iface"
    ifaces=("$filter_iface")
else
    mapfile -t ifaces < <(list_interfaces)
fi

if [[ ${#ifaces[@]} -eq 0 ]]; then
    warn "No WireGuard interfaces found in ${WG_DIR}/"
    return 0
fi

local iface
for iface in "${ifaces[@]}"; do
    header "Interface: ${iface}"
    local client_base="${CLIENTS_DIR}/${iface}"
    if [[ ! -d "$client_base" ]]; then
    dim "  (no clients)"
    continue
    fi

    local found=0
    local client
    for client in "${client_base}"/*/; do
    [[ -d "$client" ]] || continue
    local name
    name="$(basename "$client")"
    local meta="${client}/meta.json"
    if [[ -f "$meta" ]]; then
        local ipv4 ipv6 enabled created
        ipv4="$(jq -r '.ipv4' "$meta")"
        ipv6="$(jq -r '.ipv6' "$meta")"
        enabled="$(jq -r '.enabled' "$meta")"
        created="$(jq -r '.created_at' "$meta")"
        local status_color="$GREEN"
        local status_label="enabled"
        if [[ "$enabled" == "false" ]]; then
        status_color="$RED"
        status_label="disabled"
        fi
        printf "  ${BOLD}%-20s${RESET}  ${status_color}%-8s${RESET}  %-15s  %-25s  %s\n" \
        "$name" "$status_label" "$ipv4" "$ipv6" "$created"
    else
        printf "  ${BOLD}%-20s${RESET}  ${YELLOW}%-8s${RESET}\n" "$name" "(no meta)"
    fi
    found=1
    done
    [[ $found -eq 0 ]] && dim "  (no clients)"
done
}

cmd_add() {
local iface="$1" client="$2"
require_root
check_jq
validate_interface "$iface"
validate_client_name "$client"

client_exists "$iface" "$client" && \
    die "Client '${client}' already exists on interface '${iface}'."

local dir
dir="$(client_dir "$iface" "$client")"
mkdir -p "$dir"
chmod 700 "$dir"

info "Generating keys for ${client}..."
generate_keypair "$dir"
generate_psk "$dir"

local pubkey psk
pubkey="$(read_key "${dir}/public.key")"
psk="$(read_key "${dir}/psk.key")"

# Allocate IPs
local server_addr
server_addr="$(get_server_address "$iface")"
[[ -n "$server_addr" ]] || die "Cannot read Address from ${WG_DIR}/${iface}.conf"

local ipv4_prefix ipv6_prefix ipv4 ipv6
ipv4_prefix="$(get_ipv4_prefix "$server_addr")"
ipv6_prefix="$(get_ipv6_prefix "$server_addr")"
ipv4="$(alloc_ipv4 "$iface" "$ipv4_prefix")"
ipv6="$(alloc_ipv6 "$iface" "$ipv6_prefix")"

info "Allocated IPv4: ${ipv4}"
info "Allocated IPv6: ${ipv6}"

# Write meta
write_meta "$dir" "$client" "$iface" "$ipv4" "$ipv6" "$pubkey" "true"

# Add peer to server config
add_peer_to_conf "$iface" "$pubkey" "$psk" "$ipv4" "$ipv6" "$client"

# Apply live
apply_peer_live "$iface" "$pubkey" "$psk" "$ipv4" "$ipv6"

# Build client config
build_client_conf "$iface" "$client"

info "Client '${client}' created successfully."
printf "\n"
printf "  Config: %s%s/client.conf%s\n" "$CYAN" "$dir" "$RESET"
printf "  IPv4:   %s/32\n" "$ipv4"
printf "  IPv6:   %s/128\n" "$ipv6"
}

cmd_remove() {
local iface="$1" client="$2"
require_root
check_jq
validate_interface "$iface"
validate_client_name "$client"
require_client "$iface" "$client"

local dir
dir="$(client_dir "$iface" "$client")"

local pubkey
pubkey="$(read_key "${dir}/public.key")"

# Confirm
printf '%sRemove client '\''%s'\'' from '\''%s'\''? [y/N]%s ' "$YELLOW" "$client" "$iface" "$RESET"
read -r confirm
[[ "$confirm" =~ ^[Yy]$ ]] || { info "Aborted."; return 0; }

# Remove from live interface
remove_peer_live "$iface" "$pubkey"

# Remove from server config
remove_peer_from_conf "$iface" "$pubkey"

# Remove client directory
rm -rf "$dir"

info "Client '${client}' removed."
}

cmd_disable() {
local iface="$1" client="$2"
require_root
check_jq
validate_interface "$iface"
validate_client_name "$client"
require_client "$iface" "$client"

local dir
dir="$(client_dir "$iface" "$client")"

local enabled
enabled="$(meta_field "$dir" "enabled")"
[[ "$enabled" == "false" ]] && { warn "Client '${client}' is already disabled."; return 0; }

local pubkey
pubkey="$(read_key "${dir}/public.key")"

# Remove from live interface (effectively disables)
remove_peer_live "$iface" "$pubkey"

# Update meta
update_meta_bool "$dir" "enabled" "false"

info "Client '${client}' disabled."
}

cmd_enable() {
local iface="$1" client="$2"
require_root
check_jq
validate_interface "$iface"
validate_client_name "$client"
require_client "$iface" "$client"

local dir
dir="$(client_dir "$iface" "$client")"

local enabled
enabled="$(meta_field "$dir" "enabled")"
[[ "$enabled" == "true" ]] && { warn "Client '${client}' is already enabled."; return 0; }

local pubkey psk ipv4 ipv6
pubkey="$(read_key "${dir}/public.key")"
psk="$(read_key "${dir}/psk.key")"
ipv4="$(meta_field "$dir" "ipv4")"
ipv6="$(meta_field "$dir" "ipv6")"

# Re-apply to live interface
apply_peer_live "$iface" "$pubkey" "$psk" "$ipv4" "$ipv6"

# Update meta
update_meta_bool "$dir" "enabled" "true"

info "Client '${client}' enabled."
}

cmd_qr() {
local iface="$1" client="$2" png_out="${3:-}"
check_qrencode
validate_interface "$iface"
validate_client_name "$client"
require_client "$iface" "$client"

local dir
dir="$(client_dir "$iface" "$client")"
local conf="${dir}/client.conf"
[[ -f "$conf" ]] || die "client.conf not found. Run: ${SCRIPT_NAME} regenerate ${iface} ${client}"

header "QR Code — ${client} @ ${iface}"
qrencode -t ansiutf8 < "$conf"

if [[ -n "$png_out" ]]; then
    qrencode -t png -o "$png_out" < "$conf"
    info "PNG saved to: ${png_out}"
fi
}

cmd_config() {
local iface="$1" client="$2"
validate_interface "$iface"
validate_client_name "$client"
require_client "$iface" "$client"

local dir
dir="$(client_dir "$iface" "$client")"
local conf="${dir}/client.conf"
[[ -f "$conf" ]] || die "client.conf not found. Run: ${SCRIPT_NAME} regenerate ${iface} ${client}"

cat "$conf"
}

cmd_regenerate() {
local iface="$1" client="$2"
require_root
check_jq
validate_interface "$iface"
validate_client_name "$client"
require_client "$iface" "$client"

local dir
dir="$(client_dir "$iface" "$client")"

# Save existing IPs and enabled state
local ipv4 ipv6 enabled old_pubkey
ipv4="$(meta_field "$dir" "ipv4")"
ipv6="$(meta_field "$dir" "ipv6")"
enabled="$(meta_field "$dir" "enabled")"
old_pubkey="$(read_key "${dir}/public.key")"

# Remove old peer from live interface and server config
remove_peer_live "$iface" "$old_pubkey"
remove_peer_from_conf "$iface" "$old_pubkey"

# Generate new keys
info "Generating new keys for ${client}..."
generate_keypair "$dir"
generate_psk "$dir"

local new_pubkey new_psk
new_pubkey="$(read_key "${dir}/public.key")"
new_psk="$(read_key "${dir}/psk.key")"

# Update meta with new public key, preserve IPs and enabled state
write_meta "$dir" "$client" "$iface" "$ipv4" "$ipv6" "$new_pubkey" "$enabled"

# Add new peer to server config
add_peer_to_conf "$iface" "$new_pubkey" "$new_psk" "$ipv4" "$ipv6" "$client"

# Apply to live interface if was enabled
if [[ "$enabled" == "true" ]]; then
    apply_peer_live "$iface" "$new_pubkey" "$new_psk" "$ipv4" "$ipv6"
fi

# Rebuild client config
build_client_conf "$iface" "$client"

info "Client '${client}' regenerated successfully."
printf "\n"
printf "  Config: %s%s/client.conf%s\n" "$CYAN" "$dir" "$RESET"
printf "  IPv4:   %s/32\n" "$ipv4"
printf "  IPv6:   %s/128\n" "$ipv6"
}

# ─── cmd_show ─────────────────────────────────────────────────────────────────

cmd_show() {
local iface="$1" client="$2"
check_jq
validate_interface "$iface"
validate_client_name "$client"
require_client "$iface" "$client"

local dir
dir="$(client_dir "$iface" "$client")"

header "Client: ${client} @ ${iface}"
read_meta "$dir" | jq .

# Show live handshake info if interface is up
if ip link show "$iface" &>/dev/null; then
    local pubkey
    pubkey="$(read_key "${dir}/public.key")"
    printf "\n"
    header "Live status"
    wg show "$iface" peers | grep -A5 "$pubkey" || dim "  (peer not active on live interface)"
fi
}

# ─── cmd_sync ─────────────────────────────────────────────────────────────────

cmd_sync() {
local iface="$1"
require_root
check_jq
validate_interface "$iface"

if ! ip link show "$iface" &>/dev/null; then
    warn "Interface ${iface} is not up — nothing to sync."
    return 0
fi

header "Syncing peers for interface: ${iface}"

local client_base="${CLIENTS_DIR}/${iface}"
if [[ ! -d "$client_base" ]]; then
    warn "No clients directory found for ${iface}."
    return 0
fi

local synced=0
local client
for client in "${client_base}"/*/; do
    [[ -d "$client" ]] || continue
    local name
    name="$(basename "$client")"
    local meta="${client}/meta.json"
    [[ -f "$meta" ]] || continue

    local pubkey psk ipv4 ipv6 enabled
    pubkey="$(jq -r '.public_key' "$meta")"
    ipv4="$(jq -r '.ipv4' "$meta")"
    ipv6="$(jq -r '.ipv6' "$meta")"
    enabled="$(jq -r '.enabled' "$meta")"
    psk="$(read_key "${client}/psk.key")"

    if [[ "$enabled" == "true" ]]; then
        apply_peer_live "$iface" "$pubkey" "$psk" "$ipv4" "$ipv6"
        info "Synced: ${name}"
    else
        # Remove disabled peers from live interface if present
        wg show "$iface" peers 2>/dev/null | grep -qF "$pubkey" && \
            remove_peer_live "$iface" "$pubkey" || true
        dim "  Skipped (disabled): ${name}"
    fi
    (( synced++ )) || true
done

info "Sync complete. Processed ${synced} client(s)."
}

# ─── cmd_export ───────────────────────────────────────────────────────────────

cmd_export() {
local iface="$1" client="$2" out_dir="${3:-}"
check_jq
validate_interface "$iface"
validate_client_name "$client"
require_client "$iface" "$client"

local dir
dir="$(client_dir "$iface" "$client")"
local conf="${dir}/client.conf"
[[ -f "$conf" ]] || die "client.conf not found. Run: ${SCRIPT_NAME} regenerate ${iface} ${client}"

if [[ -n "$out_dir" ]]; then
    mkdir -p "$out_dir"
    local dest="${out_dir}/${client}.conf"
    cp "$conf" "$dest"
    chmod 600 "$dest"
    info "Config exported to: ${dest}"
else
    # Print to stdout for piping
    cat "$conf"
fi
}

# ─── cmd_install / cmd_uninstall ──────────────────────────────────────────────

cmd_install() {
require_root
local target="/usr/local/bin/wg-client"
local script_path
script_path="$(realpath "$0")"

if [[ "$script_path" == "$target" ]]; then
    warn "Script is already installed at ${target}."
    return 0
fi

cp "$script_path" "$target"
chmod 755 "$target"
mkdir -p "${CLIENTS_DIR}"
chmod 700 "${CLIENTS_DIR}"

info "Installed to ${target}"
info "Clients directory: ${CLIENTS_DIR}"
}

cmd_uninstall() {
require_root
local target="/usr/local/bin/wg-client"

if [[ ! -f "$target" ]]; then
    warn "wg-client is not installed at ${target}."
    return 0
fi

printf '%sRemove %s? [y/N]%s ' "$YELLOW" "$target" "$RESET"
read -r confirm
[[ "$confirm" =~ ^[Yy]$ ]] || { info "Aborted."; return 0; }

rm -f "$target"
info "Uninstalled ${target}."
warn "Client data in ${CLIENTS_DIR} was NOT removed. Delete manually if needed."
}

# ─── Usage ────────────────────────────────────────────────────────────────────

usage() {
cat <<EOF

${BOLD}${CYAN}wg-client${RESET} v${VERSION} — WireGuard peer/client management CLI

${BOLD}USAGE${RESET}
  ${SCRIPT_NAME} <command> [arguments]

${BOLD}COMMANDS${RESET}
  ${GREEN}list${RESET}   [interface]              List all clients (optionally filter by interface)
  ${GREEN}add${RESET}    <interface> <name>       Add a new client
  ${GREEN}remove${RESET} <interface> <name>       Remove a client (with confirmation)
  ${GREEN}enable${RESET} <interface> <name>       Enable a disabled client
  ${GREEN}disable${RESET} <interface> <name>      Disable a client (keeps keys/config)
  ${GREEN}show${RESET}   <interface> <name>       Show client metadata and live status
  ${GREEN}config${RESET} <interface> <name>       Print client.conf to stdout
  ${GREEN}qr${RESET}     <interface> <name> [png] Show QR code (optionally save PNG)
  ${GREEN}regenerate${RESET} <interface> <name>   Regenerate keys, keep IPs
  ${GREEN}sync${RESET}   <interface>              Sync all enabled clients to live interface
  ${GREEN}export${RESET} <interface> <name> [dir] Export client.conf to file or stdout
  ${GREEN}install${RESET}                         Install script to /usr/local/bin/wg-client
  ${GREEN}uninstall${RESET}                       Remove script from /usr/local/bin/wg-client

${BOLD}EXAMPLES${RESET}
  ${SCRIPT_NAME} list
  ${SCRIPT_NAME} list wg0
  ${SCRIPT_NAME} add wg0 iphone
  ${SCRIPT_NAME} qr wg0 iphone
  ${SCRIPT_NAME} qr wg0 iphone /tmp/iphone.png
  ${SCRIPT_NAME} config wg0 iphone | ssh user@host "cat > iphone.conf"
  ${SCRIPT_NAME} export wg0 iphone /tmp/
  ${SCRIPT_NAME} disable wg0 iphone
  ${SCRIPT_NAME} regenerate wg0 iphone
  ${SCRIPT_NAME} sync wg0

${BOLD}SERVER CONFIG HINTS${RESET}
  Add these comments to /etc/wireguard/<iface>.conf to control client config generation:
    # Endpoint = vpn.example.com
    # DNS = 1.1.1.1, 8.8.8.8

${BOLD}REQUIREMENTS${RESET}
  wireguard-tools, jq, qrencode (for QR), root for most commands

EOF
}

# ─── Dispatcher ───────────────────────────────────────────────────────────────

main() {
check_deps

local cmd="${1:-}"
shift || true

case "$cmd" in
    list)       cmd_list       "${1:-}" ;;
    add)        cmd_add        "${1:-}" "${2:-}" ;;
    remove)     cmd_remove     "${1:-}" "${2:-}" ;;
    enable)     cmd_enable     "${1:-}" "${2:-}" ;;
    disable)    cmd_disable    "${1:-}" "${2:-}" ;;
    show)       cmd_show       "${1:-}" "${2:-}" ;;
    config)     cmd_config     "${1:-}" "${2:-}" ;;
    qr)         cmd_qr         "${1:-}" "${2:-}" "${3:-}" ;;
    regenerate) cmd_regenerate "${1:-}" "${2:-}" ;;
    sync)       cmd_sync       "${1:-}" ;;
    export)     cmd_export     "${1:-}" "${2:-}" "${3:-}" ;;
    install)    cmd_install ;;
    uninstall)  cmd_uninstall ;;
    version|--version|-V) printf "wg-client %s\n" "$VERSION" ;;
    help|--help|-h|"") usage ;;
    *) error "Unknown command: ${cmd}"; usage; exit 1 ;;
esac
}

main "$@"
