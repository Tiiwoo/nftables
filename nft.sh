#!/usr/bin/env bash

set -o pipefail

SYSCTL_FILE="${SYSCTL_FILE:-/etc/sysctl.d/99-nft-generic-forward.conf}"
NFTMGR_INSTALL_PATH="${NFTMGR_INSTALL_PATH:-/usr/local/libexec/nft-forward}"
NFTMGR_SYSTEMD_DIR="${NFTMGR_SYSTEMD_DIR:-/etc/systemd/system}"
NFTMGR_LOCK_FILE="${NFTMGR_LOCK_FILE:-/run/nft-forward.lock}"
MANAGED_BEGIN="# === nft.sh managed records begin ==="
MANAGED_END="# === nft.sh managed records end ==="
NAT_TABLE="nft_mgr_nat"
DNAT_LABEL=127
DOCKER_USER_CHAIN="DOCKER-USER"
FORWARD_CHAIN="nft_mgr_forward"
FORWARD_JUMP_COMMENT="nft_sh_managed_forward_jump"
FORWARD_RULE_COMMENT="nft_sh_managed_forward"
LEGACY_FORWARD_JUMP_COMMENT="nft.sh managed forward jump"
SOURCE_ANY="any"

# Keep existing installations on their saved path. A # RULE comment alone
# does not identify a managed file when it also contains a system firewall.
if [[ -z "${NFT_CONF:-}" ]]; then
  NFT_CONF=/etc/nft-forward.conf
  if [[ ! -e "$NFT_CONF" && -f /etc/nftables.conf ]] &&
    awk -v marker="$MANAGED_BEGIN" -v table="$NAT_TABLE" '
      $0 == marker || ($1 == "table" && $2 == "ip" && $3 == table) { managed=1 }
      $1 == "#" && $2 == "RULE" { records=1 }
      NF && $1 !~ /^#/ { body=1 }
      END { exit !(managed || (records && !body)) }
    ' /etc/nftables.conf; then
    NFT_CONF=/etc/nftables.conf
  fi
fi

NFTMGR_TEST_MODE="${NFTMGR_TEST_MODE:-0}"
NFTMGR_SKIP_ROOT_CHECK="${NFTMGR_SKIP_ROOT_CHECK:-0}"
NFTMGR_SKIP_PORT_CHECK="${NFTMGR_SKIP_PORT_CHECK:-0}"

declare -a RECORDS=()
declare -a HISTORICAL_NAT_RECORDS=()
HISTORICAL_NAT_CONFIG=0

# --- Utility functions ---

to_lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

is_enabled() {
  local value="${1:-0}"
  value="$(to_lower "$value")"
  [[ "$value" == "1" || "$value" == "true" || "$value" == "yes" || "$value" == "on" ]]
}

require_root() {
  if is_enabled "$NFTMGR_TEST_MODE" || is_enabled "$NFTMGR_SKIP_ROOT_CHECK"; then
    return 0
  fi

  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "This script must run as root. Use: sudo $0"
    exit 1
  fi
}

confirm() {
  local prompt="$1"
  local answer answer_lower
  read -r -p "$prompt" answer || return 1
  answer_lower="$(to_lower "$answer")"
  case "$answer_lower" in
    y|yes) return 0 ;;
    *) return 1 ;;
  esac
}

confirm_default_yes() {
  local prompt="$1"
  local answer answer_lower
  read -r -p "$prompt" answer || return 1
  answer_lower="$(to_lower "$answer")"
  case "$answer_lower" in
    ""|y|yes) return 0 ;;
    *) return 1 ;;
  esac
}

valid_port() {
  local p="$1"
  [[ "$p" =~ ^[0-9]+$ ]] || return 1
  ((p >= 1 && p <= 65535))
}

valid_mss() {
  local mss="$1"
  [[ "$mss" == 0 ]] && return 0
  [[ "$mss" =~ ^[1-9][0-9]{2,3}$ ]] && ((mss >= 536 && mss <= 9000))
}

valid_ipv4() {
  local ip="$1"
  local -a octets
  local o

  IFS='.' read -r -a octets <<< "$ip"
  [[ "${#octets[@]}" -eq 4 ]] || return 1

  for o in "${octets[@]}"; do
    [[ "$o" =~ ^[0-9]+$ ]] || return 1
    ((o >= 0 && o <= 255)) || return 1
  done
}

normalize_source() {
  local source="${1:-$SOURCE_ANY}"
  local source_lower

  source_lower="$(to_lower "$source")"
  case "$source_lower" in
    ""|"-"|"*"|"any")
      echo "$SOURCE_ANY"
      ;;
    *)
      echo "$source"
      ;;
  esac
}

valid_rule_source() {
  local source="$1"

  [[ "$source" == "$SOURCE_ANY" ]] || valid_ipv4 "$source"
}

format_rule() {
  local proto="$1" local_port="$2" remote_ip="$3" remote_port="$4" source_ip="${5:-$SOURCE_ANY}"

  if [[ "$source_ip" == "$SOURCE_ANY" ]]; then
    printf "%s/%s -> %s:%s" "$local_port" "$proto" "$remote_ip" "$remote_port"
  else
    printf "%s/%s -> %s:%s (src %s)" "$local_port" "$proto" "$remote_ip" "$remote_port" "$source_ip"
  fi
}

read_protocols() {
  local input="$1"
  local input_lower
  input_lower="$(to_lower "$input")"
  case "$input_lower" in
    ""|both|b) echo "tcp udp" ;;
    tcp|t) echo "tcp" ;;
    udp|u) echo "udp" ;;
    *) return 1 ;;
  esac
}

parse_quick_input() {
  local input="$1"
  local -a parts
  local local_port proto_str remote_part remote_ip remote_port source_ip

  IFS=' ' read -r -a parts <<< "$input"
  source_ip="$SOURCE_ANY"

  case "${#parts[@]}" in
    2)
      local_port="${parts[0]}"
      proto_str="both"
      remote_part="${parts[1]}"
      ;;
    3)
      if read_protocols "${parts[1]}" >/dev/null 2>&1; then
        local_port="${parts[0]}"
        proto_str="${parts[1]}"
        remote_part="${parts[2]}"
      else
        local_port="${parts[0]}"
        proto_str="both"
        remote_part="${parts[1]}"
        source_ip="${parts[2]}"
      fi
      ;;
    4)
      local_port="${parts[0]}"
      proto_str="${parts[1]}"
      remote_part="${parts[2]}"
      source_ip="${parts[3]}"
      ;;
    *)
      return 1
      ;;
  esac

  if [[ "$remote_part" == *:* ]]; then
    remote_ip="${remote_part%:*}"
    remote_port="${remote_part##*:}"
  else
    remote_ip="$remote_part"
    remote_port="$local_port"
  fi

  valid_port "$local_port" || return 1
  read_protocols "$proto_str" >/dev/null 2>&1 || return 1
  valid_ipv4 "$remote_ip" || return 1
  valid_port "$remote_port" || return 1
  source_ip="$(normalize_source "$source_ip")"
  valid_rule_source "$source_ip" || return 1

  echo "$local_port $proto_str $remote_ip $remote_port $source_ip"
}

# --- Parse / Load ---

parse_rule_line() {
  local line="$1"
  local hash tag proto local_port remote_ip remote_port source_ip extra

  read -r hash tag proto local_port remote_ip remote_port source_ip extra <<< "$line"
  [[ "${hash:-}" == "#" && "${tag:-}" == "RULE" ]] || return 1
  [[ -z "${extra:-}" ]] || return 1
  [[ "$proto" == "tcp" || "$proto" == "udp" ]] || return 1
  valid_port "$local_port" || return 1
  valid_ipv4 "$remote_ip" || return 1
  valid_port "$remote_port" || return 1
  source_ip="$(normalize_source "$source_ip")"
  valid_rule_source "$source_ip" || return 1

  echo "$proto $local_port $remote_ip $remote_port $source_ip"
}

load_records() {
  local allow_runtime="${1:-1}" runtime_file
  local key rec proto local_port
  local -A seen=()
  RECORDS=()
  TCP_MSS=0
  HISTORICAL_NAT_RECORDS=()
  HISTORICAL_NAT_CONFIG=0

  if [[ -s "$NFT_CONF" ]]; then
    read_records_file "$NFT_CONF" || return 1
  elif [[ "$allow_runtime" != 1 ]]; then
    echo "Saved rules are missing: $NFT_CONF. Run repair first." >&2
    return 1
  elif ! is_enabled "$NFTMGR_TEST_MODE" && table_exists "$NAT_TABLE"; then
    runtime_file="$(mktemp)" || return 1
    if ! nft -s list table ip "$NAT_TABLE" > "$runtime_file" || ! read_records_file "$runtime_file"; then
      rm -f "$runtime_file"
      return 1
    fi
    rm -f "$runtime_file"
  fi

  # Do not silently change ambiguous legacy mappings for the same local port.
  local -a unique_records=()
  for rec in "${RECORDS[@]}"; do
    read -r proto local_port _ <<< "$rec"
    key="$proto $local_port"
    if [[ -n "${seen[$key]:-}" && "${seen[$key]}" != "$rec" ]]; then
      echo "Conflicting saved rules for $key; config was not changed." >&2
      return 1
    fi
    [[ -n "${seen[$key]:-}" ]] || unique_records+=("$rec")
    seen[$key]="$rec"
  done
  RECORDS=("${unique_records[@]}")
}

read_records_file() {
  local file="$1" line parsed rec dnat_lines metadata=0 current=0 modern_rules=0 expected actual
  local mss_pattern='^[[:space:]]*comment "nft\.sh TCP_MSS (.*)"$'
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ ^[[:space:]]*#[[:space:]]+RULE([[:space:]]|$) ]]; then
      metadata=1
      if ! parsed="$(parse_rule_line "$line")"; then
        echo "Invalid managed rule in $file: $line" >&2
        return 1
      fi
      RECORDS+=("$parsed")
    elif [[ "$line" == "$MANAGED_BEGIN" ]]; then
      metadata=1
    elif [[ "$line" =~ $mss_pattern ]]; then
      TCP_MSS="${BASH_REMATCH[1]}"
      if ((current)) || ! valid_mss "$TCP_MSS"; then
        echo "Invalid or duplicate TCP MSS setting in $file." >&2
        return 1
      fi
      current=1
    elif [[ "$line" =~ ^[[:space:]]*(fib[[:space:]]+daddr|ct[[:space:]]+status[[:space:]]+dnat|comment[[:space:]]+\"nft\.sh) ]]; then
      modern_rules=1
    fi
  done < "$file" || return 1

  if ((modern_rules && !current)); then
    echo "Missing or invalid TCP MSS setting in $file." >&2
    return 1
  fi

  if ! awk '
    /^[[:space:]]*#/ { next }
    $1 == "table" && !($2 == "ip" && ($3 == "nft_mgr_nat" || $3 == "nft_mgr_filter")) { exit 1 }
    depth == 0 && NF && $1 != "table" && !($1 == "flush" && $2 == "ruleset") { exit 1 }
    { text=$0; depth+=gsub(/\{/, "{", text)-gsub(/\}/, "}", text) }
    END { if (depth != 0) exit 1 }
  ' "$file"; then
    if ((metadata)) && is_historical_nat_config "$file"; then
      HISTORICAL_NAT_CONFIG=1
      HISTORICAL_NAT_RECORDS=("${RECORDS[@]}")
    else
      echo "Config contains other firewall tables/includes; refusing to replace $file." >&2
      echo "Use NFT_CONF=/etc/nft-forward.conf with repair to import only the running nft_mgr_nat table." >&2
      return 1
    fi
  fi

  if ((!metadata)); then
    # Only infer records from a bare table. Never fill gaps in saved metadata.
    if ((current)); then
      dnat_lines="$(awk '$1 == "fib" {
        $1=$1; sub(/^fib daddr type local /, ""); sub(/ ct label set ct label [|] [0-9]+ /, " "); print
      }' "$file")" || return 1
    elif ! dnat_lines="$(legacy_dnat_lines "$file")"; then
      echo "Refusing to overwrite unrecognized rules in $file." >&2
      return 1
    fi
    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      if ! parsed="$(parse_legacy_dnat_line "$line")"; then
        echo "Unsupported DNAT rule; config was not changed: $line" >&2
        return 1
      fi
      while IFS= read -r rec; do RECORDS+=("$rec"); done <<< "$parsed"
    done <<< "$dnat_lines"
  fi
  if ((current)); then
    # Both saved records and kernel dumps must reproduce the entire modern table.
    expected="$(render_config /dev/stdout | awk 'NF && $1 !~ /^#/ { $1=$1; print }')" || return 1
    actual="$(awk 'NF && $1 !~ /^#/ { $1=$1; print }' "$file")" || return 1
    if [[ "$expected" != "$actual" ]]; then
      echo "Rules in $file do not match the managed records; refusing to replace $NAT_TABLE." >&2
      return 1
    fi
  fi
}

legacy_dnat_lines() {
  local sections line chain rule parsed rec proto local_port remote_ip remote_port source_ip key
  local -a dnat=()
  local -A expected=() actual=()
  # Check the ENTIRE bare table before importing it. Reading DNAT alone would
  # silently discard custom SNAT, extra chains, sets or filtering constraints.
  sections="$(legacy_nat_sections "$1" "${2:-$NAT_TABLE}")" || return 1
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    IFS='|' read -r chain rule <<< "$line"
    if [[ "$chain" == prerouting ]]; then
      parsed="$(parse_legacy_dnat_line "$rule")" || return 1
      dnat+=("$rule")
      while IFS= read -r rec; do
        read -r proto local_port remote_ip remote_port source_ip <<< "$rec"
        expected["$proto $remote_ip $remote_port"]=1
      done <<< "$parsed"
    else
      parsed="$(parse_legacy_masquerade_line "$rule")" || return 1
      while IFS= read -r key; do actual["$key"]=1; done <<< "$parsed"
    fi
  done <<< "$sections"
  for key in "${!expected[@]}"; do [[ -n "${actual[$key]:-}" ]] || return 1; done
  for key in "${!actual[@]}"; do [[ -n "${expected[$key]:-}" ]] || return 1; done
  ((${#dnat[@]} == 0)) || printf '%s\n' "${dnat[@]}"
}

legacy_nat_sections() {
  awk -v table="$2" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      $1=$1
      if (state == 0) {
        if ($0 == "flush ruleset" && !found) next
        if ($0 != "table ip " table " {" || found++) exit 1
        state=1; next
      }
      if (state == 1) {
        if ($0 == "}") { state=0; closed=1; next }
        if ($0 != "chain prerouting {" && $0 != "chain postrouting {") exit 1
        chain=$2
        if (seen[chain]++) exit 1
        state=2; declared=0; next
      }
      if ($0 == "}") {
        if (!declared) exit 1
        state=1; next
      }
      if (!declared) {
        priority=(chain == "prerouting" ? "dstnat" : "srcnat")
        numeric=(chain == "prerouting" ? "-100" : "100")
        prefix="type nat hook " chain " priority "
        if ($0 != prefix priority "; policy accept;" && $0 != prefix numeric "; policy accept;") exit 1
        declared=1; next
      }
      sub(/;$/, "")
      print chain "|" $0
    }
    END { if (!found || !closed || state != 0 || !seen["prerouting"] || !seen["postrouting"]) exit 1 }
  ' "$1"
}

parse_legacy_dnat_line() {
  local line="$1" source="$SOURCE_ANY" proto local_port remote_ip remote_port
  local single='^(tcp|udp) dport ([0-9]+) dnat to ([0-9.]+):([0-9]+)$'
  local both='^meta l4proto \{[[:space:]]*(tcp,[[:space:]]*udp|udp,[[:space:]]*tcp)[[:space:]]*\} th dport ([0-9]+) dnat to ([0-9.]+):([0-9]+)$'
  if [[ "$line" =~ ^ip\ saddr\ ([0-9.]+)\ (.*)$ ]]; then
    source="${BASH_REMATCH[1]}"
    line="${BASH_REMATCH[2]}"
  fi
  # The first repository version rendered this redundant protocol qualifier.
  if [[ "$line" =~ ^meta\ l4proto\ (tcp|udp)\ (tcp|udp)\ (.*)$ ]]; then
    [[ "${BASH_REMATCH[1]}" == "${BASH_REMATCH[2]}" ]] || return 1
    line="${BASH_REMATCH[2]} ${BASH_REMATCH[3]}"
  fi
  if [[ "$line" =~ $single ]]; then
    proto="${BASH_REMATCH[1]}"; local_port="${BASH_REMATCH[2]}"
    remote_ip="${BASH_REMATCH[3]}"; remote_port="${BASH_REMATCH[4]}"
  elif [[ "$line" =~ $both ]]; then
    proto=both; local_port="${BASH_REMATCH[2]}"
    remote_ip="${BASH_REMATCH[3]}"; remote_port="${BASH_REMATCH[4]}"
  else
    return 1
  fi
  for proto in $(read_protocols "$proto"); do
    parse_rule_line "# RULE $proto $local_port $remote_ip $remote_port $source" || return 1
  done
}

parse_legacy_masquerade_line() {
  local line="$1" remote_ip parsed rec proto local_port remote_port source_ip
  [[ "$line" =~ ^ip\ daddr\ ([0-9.]+)\ (.*)\ masquerade$ ]] || return 1
  remote_ip="${BASH_REMATCH[1]}"
  line="${BASH_REMATCH[2]}"
  # Reuse the validated protocol/port grammar with a synthetic DNAT target.
  parsed="$(parse_legacy_dnat_line "$line dnat to $remote_ip:1")" || return 1
  while IFS= read -r rec; do
    read -r proto local_port remote_ip remote_port source_ip <<< "$rec"
    [[ "$source_ip" == "$SOURCE_ANY" ]] || return 1
    printf '%s %s %s\n' "$proto" "$remote_ip" "$local_port"
  done <<< "$parsed"
}

render_historical_nat_config() {
  local rec proto local_port remote_ip remote_port source_ip
  printf '#!/usr/sbin/nft -f\nflush ruleset\n# Managed by nft.sh (generic forward)\n%s\n' "$MANAGED_BEGIN"
  for rec in "${RECORDS[@]}"; do
    read -r proto local_port remote_ip remote_port source_ip <<< "$rec"
    [[ "$source_ip" == "$SOURCE_ANY" ]] || return 1
    printf '# RULE %s %s %s %s\n' "$proto" "$local_port" "$remote_ip" "$remote_port"
  done
  printf '%s\ntable ip nat {\nchain prerouting {\ntype nat hook prerouting priority dstnat; policy accept;\n' "$MANAGED_END"
  for rec in "${RECORDS[@]}"; do
    read -r proto local_port remote_ip remote_port source_ip <<< "$rec"
    printf 'meta l4proto %s %s dport %s dnat to %s:%s\n' "$proto" "$proto" "$local_port" "$remote_ip" "$remote_port"
  done
  printf '}\nchain postrouting {\ntype nat hook postrouting priority srcnat; policy accept;\n'
  for rec in "${RECORDS[@]}"; do
    read -r proto local_port remote_ip remote_port source_ip <<< "$rec"
    printf 'ip daddr %s meta l4proto %s %s dport %s masquerade\n' "$remote_ip" "$proto" "$proto" "$remote_port"
  done
  printf '}\n}\n'
}

is_historical_nat_config() {
  local expected actual
  expected="$(render_historical_nat_config)" || return 1
  expected="$(awk 'NF { $1=$1; print }' <<< "$expected")"
  actual="$(awk 'NF { $1=$1; print }' "$1")" || return 1
  [[ "$actual" == "$expected" ]]
}

append_historical_nat_migration() {
  local runtime_file plain_file lines line parsed rec proto local_port remote_ip remote_port source_ip
  local actual="" expected="" actual_masquerade="" expected_masquerade=""
  ((HISTORICAL_NAT_CONFIG == 1)) || return 0
  table_exists nat || return 0
  runtime_file="$(mktemp)" || return 1
  plain_file="$(mktemp)" || { rm -f "$runtime_file"; return 1; }
  if ! nft -a -s list table ip nat > "$runtime_file" ||
    ! sed -E 's/[[:space:]]+# handle [0-9]+$//' "$runtime_file" > "$plain_file" ||
    ! lines="$(legacy_dnat_lines "$plain_file" nat)"; then
    rm -f "$runtime_file" "$plain_file"
    echo "Historical nat table contains other rules; refusing migration without changing it." >&2
    return 1
  fi
  while IFS= read -r line; do
    [[ "$line" == postrouting\|* ]] || continue
    parsed="$(parse_legacy_masquerade_line "${line#*|}")" || { rm -f "$runtime_file" "$plain_file"; return 1; }
    actual_masquerade+="$parsed"$'\n'
  done < <(legacy_nat_sections "$plain_file" nat)
  rm -f "$plain_file"
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    parsed="$(parse_legacy_dnat_line "$line")" || { rm -f "$runtime_file"; return 1; }
    actual+="$parsed"$'\n'
  done <<< "$lines"
  if ((${#HISTORICAL_NAT_RECORDS[@]} > 0)); then
    printf -v expected '%s\n' "${HISTORICAL_NAT_RECORDS[@]}"
  fi
  for rec in "${HISTORICAL_NAT_RECORDS[@]}"; do
    read -r proto local_port remote_ip remote_port source_ip <<< "$rec"
    expected_masquerade+="$proto $remote_ip $remote_port"$'\n'
  done
  if [[ "$actual" != "$expected" || "$actual_masquerade" != "$expected_masquerade" ]]; then
    rm -f "$runtime_file"
    echo "Historical nat table differs from saved rules; refusing migration without changing it." >&2
    return 1
  fi
  # Delete only the validated rule handles, in the SAME transaction as the
  # replacement. Keep the old empty table/chains: deleting either can also
  # remove foreign rules that Docker/other tools add after our snapshot.
  if ! awk '
    $1 == "chain" { chain=$2 }
    /[[:space:]]dnat to[[:space:]]|[[:space:]]masquerade([[:space:]]|$)/ {
      if ($0 !~ /# handle [0-9]+$/) exit 1
      print "delete rule ip nat " chain " handle " $NF
    }
  ' "$runtime_file" >> "$1"; then
    rm -f "$runtime_file"; return 1
  fi
  rm -f "$runtime_file"
}

# --- System checks ---

ensure_nftables_installed() {
  if is_enabled "$NFTMGR_TEST_MODE"; then
    return 0
  fi

  if command -v nft >/dev/null 2>&1; then
    return 0
  fi

  echo "nft command not found."
  if ! confirm "Install nftables with apt-get now? [y/N]: "; then
    echo "Skipped installation."
    return 1
  fi

  if ! command -v apt-get >/dev/null 2>&1; then
    echo "apt-get not found. Please install nftables manually."
    return 1
  fi

  apt-get update
  apt-get install -y nftables
}

ensure_ss_available() {
  if is_enabled "$NFTMGR_TEST_MODE" || is_enabled "$NFTMGR_SKIP_PORT_CHECK"; then
    return 0
  fi

  if command -v ss >/dev/null 2>&1; then
    return 0
  fi
  echo "ss command not found. Please install iproute2 first."
  return 1
}

ensure_ipv4_forwarding() {
  local current

  if is_enabled "$NFTMGR_TEST_MODE"; then
    return 0
  fi
  command -v sysctl >/dev/null 2>&1 || { echo "sysctl not found. Please install procps." >&2; return 1; }

  current="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
  if [[ "$current" == "1" ]]; then
    # Docker may have enabled this only at runtime. Persist it for early boot.
    printf 'net.ipv4.ip_forward=1\n' > "$SYSCTL_FILE"
    return $?
  fi

  echo "IPv4 forwarding is disabled."
  if confirm "Enable IPv4 forwarding now and persist it? [y/N]: "; then
    if sysctl -w net.ipv4.ip_forward=1 >/dev/null; then
      echo "net.ipv4.ip_forward=1" > "$SYSCTL_FILE" || return 1
      echo "IPv4 forwarding enabled and persisted in $SYSCTL_FILE"
      return 0
    fi
    echo "Failed to enable IPv4 forwarding."
    return 1
  fi

  echo "Forwarding not enabled. Port forwarding may not work."
  return 1
}

# --- nft operations ---

table_exists() {
  local table="$1"
  nft list table ip "$table" >/dev/null 2>&1
}

syntax_check_rules_file() {
  local input_file="$1"
  local check_file check_nat

  check_file="$(mktemp)" || return 1
  check_nat="${NAT_TABLE}_check_${RANDOM}_$$"

  if ! sed -e "s/table ip ${NAT_TABLE}/table ip ${check_nat}/g" "$input_file" > "$check_file"; then
    rm -f "$check_file"
    return 1
  fi
  if ! nft -c -f "$check_file"; then
    rm -f "$check_file"
    return 1
  fi

  rm -f "$check_file"
  return 0
}

# --- Rule checks ---

rule_exists() {
  local proto="$1"
  local local_port="$2"
  local rec p l

  for rec in "${RECORDS[@]}"; do
    read -r p l _ <<< "$rec"
    if [[ "$p" == "$proto" && "$l" == "$local_port" ]]; then
      return 0
    fi
  done
  return 1
}

check_port_available() {
  local proto="$1" local_port="$2" flags=-ltn listeners

  if is_enabled "$NFTMGR_TEST_MODE" || is_enabled "$NFTMGR_SKIP_PORT_CHECK"; then
    return 0
  fi

  [[ "$proto" == udp ]] && flags=-lun
  if ! listeners="$(ss -H "$flags" "sport = :$local_port")"; then
    echo "Failed to check local port $local_port/$proto." >&2
    return 1
  fi
  if [[ -n "$listeners" ]]; then
    echo "Local port $local_port/$proto is already in use." >&2
    return 1
  fi
}

# --- Render / Apply ---

print_dnat_match() {
  local local_port="$1" remote_ip="$2" remote_port="$3" source_ip="$4"
  # The label distinguishes an identical DNAT performed by another table.
  # The conntrack tuples match both directions, even after masquerading.
  printf 'ct status dnat ct label %s ct original proto-dst %s ct reply ip saddr %s ct reply proto-src %s ' \
    "$DNAT_LABEL" "$local_port" "$remote_ip" "$remote_port"
  if [[ "$source_ip" != "$SOURCE_ANY" ]]; then
    printf 'ct original ip saddr %s ' "$source_ip"
  fi
}

render_forward_jump() {
  local family="$1" chain="$2" state="$3" rules line handle terminal=""
  local unconditional='^[[:space:]]*(counter )?return( comment ".*")? # handle [0-9]+$'
  rules="$(nft -as list chain "$family" filter "$chain")" || return 1
  while IFS= read -r line; do
    [[ "$line" =~ \#\ handle\ ([0-9]+)$ ]] || continue
    handle="${BASH_REMATCH[1]}"
    if [[ "$line" == *"jump $FORWARD_CHAIN comment \"$FORWARD_JUMP_COMMENT\""* ||
          "$line" == *"jump $FORWARD_CHAIN comment \"$LEGACY_FORWARD_JUMP_COMMENT\""* ]]; then
      printf 'delete rule %s filter %s handle %s\n' "$family" "$chain" "$handle"
      continue
    fi
    terminal=""
    [[ "$line" =~ $unconditional ]] && terminal="$handle"
  done <<< "$rules"
  [[ "$state" == attach ]] || return 0

  # Never jump ahead of user rules. Older Docker versions end DOCKER-USER
  # with an unconditional RETURN; newer versions leave the chain open.
  if [[ "$chain" == "$DOCKER_USER_CHAIN" && -n "$terminal" ]]; then
    printf 'insert rule %s filter %s position %s ' "$family" "$chain" "$terminal"
  else
    printf 'add rule %s filter %s ' "$family" "$chain"
  fi
  printf 'jump %s comment "%s"\n' "$FORWARD_CHAIN" "$FORWARD_JUMP_COMMENT"
}

render_forward_rules() {
  local mode="${1:-}" inventory family chain state active existing
  local rec proto local_port remote_ip remote_port source_ip
  local -A chains=()
  # Only manage the conventional filter hooks. A separate base chain with
  # policy accept cannot override a DROP in another base chain.
  inventory="$(nft -s list chains | awk -v docker="$DOCKER_USER_CHAIN" -v managed="$FORWARD_CHAIN" '
    $1 == "table" { family=$2; table=$3 }
    family != "ip" && family != "inet" { next }
    $1 == "chain" {
      chain=$2
      if (table == "filter" && chain == managed) print family, chain, "present"
      if (family == "ip" && table == "filter" && chain == docker) print family, chain, "attach"
    }
    $1 == "type" && $2 == "filter" && $3 == "hook" && $4 == "forward" {
      if (table == "filter" && (chain == "FORWARD" || chain == "forward"))
        print family, chain, ($NF == "drop;" ? "attach" : "skip")
      else if ($NF == "drop;")
        print "Warning: unmanaged FORWARD DROP in", family, table, chain, "may block forwarding." > "/dev/stderr"
    }
  ')" || return 1
  while read -r family chain state; do
    [[ -n "$chain" ]] && chains["$family $chain"]="$state"
  done <<< "$inventory"
  if [[ -n "${chains["ip $DOCKER_USER_CHAIN"]:-}" ]]; then
    # Also remove a fallback jump if Docker was installed after initial setup.
    [[ -z "${chains[ip FORWARD]:-}" ]] || chains["ip FORWARD"]=skip
  elif [[ "$mode" == restore-docker ]]; then
    echo "Docker's DOCKER-USER chain is missing; its iptables backend is required." >&2
    return 1
  fi

  for family in ip inet; do
    [[ "$mode" != restore-docker || "$family" == ip ]] || continue
    active=0
    existing="${chains["$family $FORWARD_CHAIN"]:-}"
    if [[ -n "$existing" ]]; then
      if ! nft -as list chain "$family" filter "$FORWARD_CHAIN" | awk -v family="$family" -v chain="$FORWARD_CHAIN" '
        !NF || $1 == "table" || $1 == "chain" || $1 == "}" { next }
        !/comment "(nft_sh_managed_(forward|established)|nft\.sh managed (forward|established))" # handle [0-9]+$/ { exit 1 }
        { print "delete rule", family, "filter", chain, "handle", $NF }
      '; then
        echo "Refusing to replace foreign rules in $family filter $FORWARD_CHAIN." >&2
        return 1
      fi
    fi
    for chain in FORWARD forward "$DOCKER_USER_CHAIN"; do
      state="${chains["$family $chain"]:-}"
      [[ -n "$state" ]] || continue
      ((${#RECORDS[@]})) || state=skip
      if [[ "$state" == attach ]]; then
        if ((active == 0)) && [[ -z "$existing" ]]; then
          printf 'create chain %s filter %s\n' "$family" "$FORWARD_CHAIN"
        fi
        active=1
      elif [[ -z "$existing" ]]; then
        continue
      fi
      render_forward_jump "$family" "$chain" "$state" || return 1
    done
    if ((active == 0)); then
      if [[ -n "$existing" ]]; then
        printf 'delete chain %s filter %s\n' "$family" "$FORWARD_CHAIN"
      fi
      continue
    fi
    for rec in "${RECORDS[@]}"; do
      read -r proto local_port remote_ip remote_port source_ip <<< "$rec"
      printf 'add rule %s filter %s ' "$family" "$FORWARD_CHAIN"
      print_dnat_match "$local_port" "$remote_ip" "$remote_port" "$source_ip"
      printf 'ct protocol %s counter accept comment "%s"\n' "$proto" "$FORWARD_RULE_COMMENT"
    done
  done
}

render_config() {
  local output_file="${1:-$NFT_CONF}"
  local rec proto local_port remote_ip remote_port source_ip
  local key protos
  local -A grouped_protos=()
  local -a grouped_order=() clamp=()

  for rec in "${RECORDS[@]}"; do
    read -r proto local_port remote_ip remote_port source_ip <<< "$rec"
    key="${local_port}|${remote_ip}|${remote_port}|${source_ip}"
    if [[ -z "${grouped_protos[$key]:-}" ]]; then
      grouped_protos[$key]="$proto"
      grouped_order+=("$key")
    elif [[ "${grouped_protos[$key]}" != *"$proto"* ]]; then
      grouped_protos[$key]+=" $proto"
    fi
  done

  {
    echo "#!/usr/sbin/nft -f"
    echo
    echo "# Managed by nft.sh (generic forward, docker-safe no flush)"
    echo "$MANAGED_BEGIN"
    for rec in "${RECORDS[@]}"; do
      echo "# RULE $rec"
    done
    echo "$MANAGED_END"
    echo
    echo "table ip $NAT_TABLE {"
    printf '    comment "nft.sh TCP_MSS %s"\n' "$TCP_MSS"
    echo "    chain prerouting {"
    echo "        type nat hook prerouting priority dstnat; policy accept;"
    for key in "${grouped_order[@]}"; do
      IFS='|' read -r local_port remote_ip remote_port source_ip <<< "$key"
      protos="${grouped_protos[$key]}"
      printf '        fib daddr type local '
      [[ "$source_ip" == "$SOURCE_ANY" ]] || printf 'ip saddr %s ' "$source_ip"
      [[ "$protos" != *' '* ]] || protos='meta l4proto { tcp, udp } th'
      # Preserve other conntrack labels and leave routing marks alone.
      printf '%s dport %s ct label set ct label | %s dnat to %s:%s\n' \
        "$protos" "$local_port" "$DNAT_LABEL" "$remote_ip" "$remote_port"
    done
    echo "    }"
    echo
    echo "    chain postrouting {"
    echo "        type nat hook postrouting priority srcnat; policy accept;"
    for key in "${grouped_order[@]}"; do
      IFS='|' read -r local_port remote_ip remote_port source_ip <<< "$key"
      protos="${grouped_protos[$key]}"
      if ((TCP_MSS > 0)) && [[ "$protos" == *tcp* ]]; then
        clamp+=("$key")
      fi
      [[ "$protos" != *' '* ]] || protos='{ tcp, udp }'
      printf '        '
      print_dnat_match "$local_port" "$remote_ip" "$remote_port" "$source_ip"
      printf 'ct protocol %s masquerade\n' "$protos"
    done
    echo "    }"
    if ((${#clamp[@]})); then
      echo
      echo "    chain mss {"
      echo "        type filter hook forward priority mangle; policy accept;"
      for key in "${clamp[@]}"; do
        IFS='|' read -r local_port remote_ip remote_port source_ip <<< "$key"
        printf '        '
        print_dnat_match "$local_port" "$remote_ip" "$remote_port" "$source_ip"
        printf 'tcp flags & (syn | rst) == syn tcp option maxseg size > %s tcp option maxseg size set %s\n' \
          "$TCP_MSS" "$TCP_MSS"
      done
      echo "    }"
    fi
    echo "}"
  } > "$output_file"
}

apply_rules() {
  local tmp_file saved_file batch

  # Dependency installation can prompt. Keep it outside the mutation lock.
  if ! is_enabled "$NFTMGR_TEST_MODE" && ! command -v nft >/dev/null 2>&1; then
    echo "nft command not found. Install nftables first." >&2
    return 1
  fi

  tmp_file="$(mktemp)" || return 1
  if ! render_config "$tmp_file"; then
    rm -f "$tmp_file"
    return 1
  fi

  if is_enabled "$NFTMGR_TEST_MODE"; then
    if ! install -m 644 "$tmp_file" "$NFT_CONF"; then
      rm -f "$tmp_file"
      echo "Failed to write config file: $NFT_CONF"
      return 1
    fi
    rm -f "$tmp_file"
    echo "Test mode: config rendered to $NFT_CONF (nft apply skipped)."
    return 0
  fi

  if ! syntax_check_rules_file "$tmp_file"; then
    rm -f "$tmp_file"
    echo "nft config check failed. Existing config not changed."
    return 1
  fi

  # Prepare the saved config before touching the kernel; replace it atomically
  # only after the NAT + filter transaction succeeds.
  saved_file="$(mktemp "${NFT_CONF}.new.XXXXXX")" || { rm -f "$tmp_file"; return 1; }
  if ! install -m 644 "$tmp_file" "$saved_file"; then
    rm -f "$tmp_file" "$saved_file"
    return 1
  fi
  batch="$(mktemp)" || { rm -f "$tmp_file" "$saved_file"; return 1; }
  if ! append_historical_nat_migration "$batch"; then
    rm -f "$batch" "$tmp_file" "$saved_file"
    return 1
  fi
  if table_exists "$NAT_TABLE"; then
    printf 'delete table ip %s\n' "$NAT_TABLE" >> "$batch"
  fi
  if ! cat "$tmp_file" >> "$batch"; then
    rm -f "$batch" "$tmp_file" "$saved_file"
    return 1
  fi
  if ! render_forward_rules >> "$batch"; then
    rm -f "$batch" "$tmp_file" "$saved_file"
    return 1
  fi
  if ! nft -f "$batch"; then
    rm -f "$batch"
    rm -f "$tmp_file" "$saved_file"
    echo "Failed to apply nft rules."
    return 1
  fi
  rm -f "$batch"

  if ! mv -f "$saved_file" "$NFT_CONF"; then
    rm -f "$tmp_file" "$saved_file"
    echo "Rules are active, but failed to persist config to $NFT_CONF"
    return 1
  fi

  rm -f "$tmp_file"
  echo "Rules applied and persisted successfully."
}

# --- Core operations ---

list_rules() {
  local i=0
  local rec proto local_port remote_ip remote_port source_ip

  load_records || return 1
  echo "TCP MSS: $TCP_MSS (0 means disabled)"
  if [[ "${#RECORDS[@]}" -eq 0 ]]; then
    echo "No forwarding rules found."
    return 1
  fi

  echo "Current forwarding rules:"
  for rec in "${RECORDS[@]}"; do
    read -r proto local_port remote_ip remote_port source_ip <<< "$rec"
    i=$((i + 1))
    printf "%d) %s\n" "$i" "$(format_rule "$proto" "$local_port" "$remote_ip" "$remote_port" "$source_ip")"
  done
}

add_rule_impl() {
  local local_port="$1" proto_input="$2" remote_ip="$3" remote_port="$4"
  local source_ip="${5:-$SOURCE_ANY}"
  local skip_confirm="${6:-0}"

  source_ip="$(normalize_source "$source_ip")"
  if ! valid_rule_source "$source_ip"; then
    echo "Invalid source IPv4 address."
    return 1
  fi

  if ! read_protocols "$proto_input" >/dev/null; then
    echo "Invalid protocol selection."
    return 1
  fi

  if [[ "$source_ip" == "$SOURCE_ANY" ]]; then
    echo "Add rule: $local_port/$proto_input -> $remote_ip:$remote_port"
  else
    echo "Add rule: $local_port/$proto_input -> $remote_ip:$remote_port (src $source_ip)"
  fi
  if ((skip_confirm == 0)); then
    if ! confirm_default_yes "Confirm? [Y/n]: "; then
      echo "Cancelled."
      return 1
    fi
  fi

  ensure_nftables_installed || return 1
  ensure_ipv4_forwarding || return 1
  with_lock commit_add_rule "$local_port" "$proto_input" "$remote_ip" "$remote_port" "$source_ip" || return 1
  if ! is_enabled "$NFTMGR_TEST_MODE" && ! systemctl is-enabled --quiet nft-forward.service 2>/dev/null; then
    echo "Warning: boot recovery is not enabled. Run '$0 repair' to restore forwarding after boot and Docker restarts." >&2
  fi
}

commit_add_rule() {
  local local_port="$1" proto_input="$2" remote_ip="$3" remote_port="$4" source_ip="$5"
  local proto_values p
  local -a protocols
  # Another manual command may have changed the saved rules during the prompt.
  load_records || return 1
  proto_values="$(read_protocols "$proto_input")" || return 1
  IFS=' ' read -r -a protocols <<< "$proto_values"
  for p in "${protocols[@]}"; do
    if rule_exists "$p" "$local_port"; then
      echo "Rule already exists for $local_port/$p."
      return 1
    fi
    check_port_available "$p" "$local_port" || return 1
  done
  for p in "${protocols[@]}"; do
    RECORDS+=("$p $local_port $remote_ip $remote_port $source_ip")
  done
  apply_rules
}

add_rule() {
  local local_port remote_ip remote_port proto_input source_ip quick_input parsed

  if ! ensure_ss_available; then
    return 1
  fi

  load_records || return 1

  echo "Quick add format: PORT [PROTO] IP[:RPORT] [SOURCE_IP] (e.g. 10086 172.81.1.1:33333 10.100.128.184)"
  read -r -p "Quick add (or Enter for step-by-step): " quick_input

  if [[ -n "$quick_input" ]]; then
    if ! parsed="$(parse_quick_input "$quick_input")"; then
      echo "Invalid format. Example: 10086 172.81.1.1:33333 [SOURCE_IP]"
      return 1
    fi
    read -r local_port proto_input remote_ip remote_port source_ip <<< "$parsed"
  else
    read -r -p "Local port: " local_port
    if ! valid_port "$local_port"; then
      echo "Invalid local port."
      return 1
    fi

    read -r -p "Protocol [tcp/udp/both] (default: both): " proto_input
    proto_input="${proto_input:-both}"

    read -r -p "Remote IP (IPv4): " remote_ip
    if ! valid_ipv4 "$remote_ip"; then
      echo "Invalid IPv4 address."
      return 1
    fi

    read -r -p "Remote port (default: $local_port): " remote_port
    remote_port="${remote_port:-$local_port}"
    if ! valid_port "$remote_port"; then
      echo "Invalid remote port."
      return 1
    fi

    read -r -p "Allowed source IPv4 (default: any): " source_ip
    source_ip="$(normalize_source "$source_ip")"
    if ! valid_rule_source "$source_ip"; then
      echo "Invalid source IPv4 address."
      return 1
    fi
  fi

  add_rule_impl "$local_port" "$proto_input" "$remote_ip" "$remote_port" "$source_ip"
}

delete_rule_impl() {
  local id="$1"
  local skip_confirm="${2:-0}"
  local del_rec del_proto del_lport del_rip del_rport del_source

  if ! [[ "$id" =~ ^[0-9]+$ ]]; then
    echo "Invalid selection."
    return 1
  fi
  if ((id < 1 || id > ${#RECORDS[@]})); then
    echo "Selection out of range."
    return 1
  fi

  del_rec="${RECORDS[$((id - 1))]}"
  read -r del_proto del_lport del_rip del_rport del_source <<< "$del_rec"
  echo "Delete rule: $(format_rule "$del_proto" "$del_lport" "$del_rip" "$del_rport" "$del_source")"

  if ((skip_confirm == 0)); then
    if ! confirm "Confirm delete? [y/N]: "; then
      echo "Cancelled."
      return 1
    fi
  fi

  ensure_nftables_installed || return 1
  with_lock commit_delete_rule "$del_rec"
}

commit_delete_rule() {
  local selected="$1" rec found=0
  local -a next_records=()
  load_records || return 1
  # Identify the confirmed record itself: concurrent deletions can shift IDs.
  for rec in "${RECORDS[@]}"; do
    if [[ "$rec" == "$selected" ]]; then
      found=1
    else
      next_records+=("$rec")
    fi
  done
  if ((found == 0)); then
    echo "Selected rule changed or was removed; list rules and try again." >&2
    return 1
  fi
  RECORDS=("${next_records[@]}")
  apply_rules
}

delete_rule() {
  local id

  if ! list_rules; then
    return 1
  fi

  read -r -p "Enter rule number to delete: " id
  delete_rule_impl "$id"
}

# --- Boot / Docker lifecycle ---

with_lock() {
  if is_enabled "$NFTMGR_TEST_MODE"; then
    "$@"
    return $?
  fi
  if ! command -v flock >/dev/null 2>&1; then
    echo "flock not found. Please install util-linux." >&2
    return 1
  fi
  mkdir -p "$(dirname "$NFTMGR_LOCK_FILE")" || return 1
  (
    flock -w 30 9 || { echo "Timed out waiting for the forwarding lock." >&2; exit 1; }
    "$@"
  ) 9> "$NFTMGR_LOCK_FILE"
}

systemd_arg() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//%/%%}"
  value="${value//\$/\$\$}"
  printf '"%s"' "$value"
}

restore_command() {
  printf '/usr/bin/env '
  systemd_arg "NFT_CONF=$NFT_CONF"; printf ' '
  systemd_arg "SYSCTL_FILE=$SYSCTL_FILE"; printf ' '
  systemd_arg "NFTMGR_LOCK_FILE=$NFTMGR_LOCK_FILE"; printf ' '
  systemd_arg "$NFTMGR_INSTALL_PATH"
  printf ' %s' "$1"
}

validate_restore_paths() {
  local path
  for path in "$NFT_CONF" "$SYSCTL_FILE" "$NFTMGR_INSTALL_PATH" "$NFTMGR_SYSTEMD_DIR" "$NFTMGR_LOCK_FILE"; do
    if [[ "$path" != /* || "$path" == *$'\n'* || "$path" == *$'\r'* ]]; then
      echo "Auto-restore requires absolute, single-line paths: $path" >&2
      return 1
    fi
  done
}

install_auto_restore() {
  local script_source unit_file dropin_file tmp
  validate_restore_paths || return 1

  script_source="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/$(basename -- "${BASH_SOURCE[0]}")"
  unit_file="$NFTMGR_SYSTEMD_DIR/nft-forward.service"
  dropin_file="$NFTMGR_SYSTEMD_DIR/docker.service.d/50-nft-forward.conf"
  mkdir -p "$(dirname "$NFTMGR_INSTALL_PATH")" "$(dirname "$dropin_file")" || return 1
  if ! cmp -s "$script_source" "$NFTMGR_INSTALL_PATH"; then
    # Install a stable copy: the downloaded script can then be moved or deleted.
    tmp="$(mktemp "${NFTMGR_INSTALL_PATH}.XXXXXX")" || return 1
    if ! install -m 755 "$script_source" "$tmp" || ! mv -f "$tmp" "$NFTMGR_INSTALL_PATH"; then
      rm -f "$tmp"; return 1
    fi
  fi
  chmod 755 "$NFTMGR_INSTALL_PATH" || return 1

  {
    cat <<'EOF'
[Unit]
Description=Restore nft.sh port forwarding
After=nftables.service systemd-sysctl.service
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
EOF
    printf 'ExecStart='; restore_command restore; printf '\n'
    printf 'ExecReload='; restore_command restore; printf '\n'
    printf '\n[Install]\nWantedBy=multi-user.target\n'
  } > "$unit_file" || return 1
  {
    cat <<'EOF'
[Unit]
Wants=nft-forward.service
After=nft-forward.service

[Service]
EOF
    # A repair failure is logged, but must not bring down Docker/its containers.
    printf 'ExecStartPost=-'; restore_command restore-docker; printf '\n'
  } > "$dropin_file" || return 1

  systemctl daemon-reload || return 1
  # repair already applied the rules. Starting the unit here would deadlock on
  # our lock; enable it for boot without restarting Docker or nftables.
  systemctl enable nft-forward.service || return 1
}

restore_rules() {
  local mode="${1:-restore}" batch
  load_records 0 || return 1
  if is_enabled "$NFTMGR_TEST_MODE"; then
    echo "Test mode: verified saved rules; $mode skipped."
    return 0
  fi
  command -v nft >/dev/null 2>&1 || { echo "nft is required for auto-restore." >&2; return 1; }
  if [[ "$mode" == restore-docker ]]; then
    # Docker restarts only need the filter chain. Leave NAT/conntrack intact.
    batch="$(render_forward_rules "$mode")" || return 1
    nft -f - <<< "$batch"
  else
    sysctl -w net.ipv4.ip_forward=1 >/dev/null || return 1
    apply_rules
  fi
}

repair_rules() {
  local backup
  if ! is_enabled "$NFTMGR_TEST_MODE"; then
    validate_restore_paths || return 1
  fi
  load_records || return 1
  if is_enabled "$NFTMGR_TEST_MODE"; then
    apply_rules || return 1
    echo "Test mode: auto-restore installation skipped."
    return 0
  fi
  if ! command -v nft >/dev/null 2>&1 || ! command -v sysctl >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1 || ! systemctl show-environment >/dev/null 2>&1; then
    echo "repair requires nftables, procps and a running systemd system manager." >&2
    return 1
  fi
  if [[ ! -f "$NFT_CONF" && "${#RECORDS[@]}" -eq 0 ]]; then
    echo "No saved or running nft.sh rules found to repair." >&2
    return 1
  fi
  mkdir -p "$(dirname "$NFT_CONF")" "$(dirname "$SYSCTL_FILE")" || return 1
  backup="$(mktemp "${NFT_CONF}.bak.XXXXXX")" || return 1
  if [[ -f "$NFT_CONF" ]]; then
    cp -p "$NFT_CONF" "$backup" || return 1
  else
    nft -s list table ip "$NAT_TABLE" > "$backup" || return 1
  fi
  echo "Original rules backed up to $backup"
  printf 'net.ipv4.ip_forward=1\n' > "$SYSCTL_FILE" || return 1
  sysctl -w net.ipv4.ip_forward=1 >/dev/null || return 1
  apply_rules || return 1
  install_auto_restore || { echo "Rules repaired, but auto-restore installation failed." >&2; return 1; }
  echo "Rules repaired. Boot and Docker restart recovery enabled; FORWARD policy unchanged."
}

cli_apply_rules() {
  load_records || return 1
  ensure_nftables_installed || return 1
  ensure_ipv4_forwarding || return 1
  with_lock commit_apply_rules "$@"
}

commit_apply_rules() {
  load_records || return 1
  TCP_MSS="${1:-$TCP_MSS}"
  apply_rules
}

cli_set_mss() {
  if (($# != 1)) || ! valid_mss "$1"; then
    echo "Invalid TCP MSS. Use 0 to disable or 536-9000." >&2
    return 1
  fi
  cli_apply_rules "$1"
}

# --- CLI support ---

show_usage() {
  cat <<EOF
Usage:
  $0                              Interactive menu
  $0 list                         List current rules
  $0 add PORT [PROTO] IP[:RPORT] [SOURCE_IP]
                                  Add a forwarding rule
  $0 del NUMBER [-y]              Delete a rule by number
  $0 set-mss MSS                  Limit TCP MSS for forwarded connections (536-9000, 0=off)
  $0 apply                        Re-apply rules from config
  $0 repair                       Repair/import old rules and enable automatic recovery
  $0 restore                      Non-interactive boot recovery (installed service)
  $0 restore-docker               Restore only Docker forwarding rules (startup hook)
  $0 help                         Show this help

Examples:
  $0 add 10086 172.81.1.1:33333       # both tcp+udp
  $0 add 10086 tcp 172.81.1.1:33333   # tcp only
  $0 add 10086 172.81.1.1             # remote port = local port
  $0 add 29595 194.104.146.6:19595 10.100.128.184
                                           # only allow this source
  $0 del 1 -y                         # delete rule #1, skip confirmation
EOF
}

cli_add_rule() {
  local skip_confirm=0
  local -a rule_args=()
  local arg parsed local_port proto_input remote_ip remote_port source_ip

  for arg in "$@"; do
    if [[ "$arg" == "-y" ]]; then
      skip_confirm=1
    else
      rule_args+=("$arg")
    fi
  done

  if [[ "${#rule_args[@]}" -lt 2 ]]; then
    echo "Usage: $0 add PORT [PROTO] IP[:RPORT] [SOURCE_IP] [-y]"
    return 1
  fi

  if ! ensure_ss_available; then
    return 1
  fi

  load_records || return 1

  if ! parsed="$(parse_quick_input "${rule_args[*]}")"; then
    echo "Invalid arguments. Example: $0 add 10086 172.81.1.1:33333 10.100.128.184"
    return 1
  fi
  read -r local_port proto_input remote_ip remote_port source_ip <<< "$parsed"

  add_rule_impl "$local_port" "$proto_input" "$remote_ip" "$remote_port" "$source_ip" "$skip_confirm"
}

cli_delete_rule() {
  local skip_confirm=0
  local id=""
  local arg

  for arg in "$@"; do
    if [[ "$arg" == "-y" ]]; then
      skip_confirm=1
    else
      id="$arg"
    fi
  done

  if [[ -z "$id" ]] || ! [[ "$id" =~ ^[0-9]+$ ]]; then
    echo "Usage: $0 del NUMBER [-y]"
    return 1
  fi

  load_records || return 1
  if [[ "${#RECORDS[@]}" -eq 0 ]]; then
    echo "No rules to delete."
    return 1
  fi

  delete_rule_impl "$id" "$skip_confirm"
}

# --- Menu ---

show_menu() {
  cat <<'EOF'

==== nft.sh (generic) ====
1) Add forwarding rule
2) List forwarding rules
3) Delete forwarding rule
4) Apply/reload rules
5) Repair rules / enable boot and Docker restart recovery
6) Install nftables
7) Set TCP MSS (0=disable)
0) Exit
EOF
}

interactive_main() {
  local choice mss
  while true; do
    show_menu
    read -r -p "Select: " choice || return 0
    case "$choice" in
      1) add_rule || true ;;
      2) list_rules || true ;;
      3) delete_rule || true ;;
      4) cli_apply_rules || true ;;
      5) with_lock repair_rules || true ;;
      6) ensure_nftables_installed || true ;;
      7)
        read -r -p "TCP MSS (0=disable, 536-9000): " mss || return 0
        cli_set_mss "$mss" || true
        ;;
      0|q|Q|quit|exit) exit 0 ;;
      *) echo "Invalid selection." ;;
    esac
  done
}

main() {
  require_root

  case "${1:-}" in
    list)
      list_rules
      ;;
    add)
      shift
      cli_add_rule "$@"
      ;;
    del|delete)
      shift
      cli_delete_rule "$@"
      ;;
    set-mss)
      shift
      cli_set_mss "$@"
      ;;
    apply)
      cli_apply_rules
      ;;
    repair)
      with_lock repair_rules
      ;;
    restore|restore-docker)
      with_lock restore_rules "$1"
      ;;
    help|--help|-h)
      show_usage
      ;;
    "")
      interactive_main
      ;;
    *)
      echo "Unknown command: $1"
      show_usage
      exit 1
      ;;
  esac
}

main "$@"
