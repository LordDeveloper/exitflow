#!/bin/bash
# Own only the two generation chains and tagged jumps for this interface.
set -Eeuo pipefail
export LC_ALL=C
[[ $# -ge 3 && $# -le 5 ]] || exit 2
action=$1 iface=$2 value=$3 mss=${4:-true} quic=${5:-false}
# Accept the previous Agent's argument order for safe upgrades.
if [[ $3 == true || $3 == false ]]; then mss=$3; value=${4:-}; fi
[[ $action == up || $action == down ]] || exit 2
[[ $iface =~ ^ef[0-9a-f]{8}$ ]] || exit 2
[[ $mss == true || $mss == false ]] || exit 2
[[ $quic == true || $quic == false ]] || exit 2
[[ $value =~ ^[0-9]{3,5}$ ]] && ((10#$value >= 536 && 10#$value <= 65495)) || exit 2
if [[ $mss == false && $quic == false ]]; then action=down; fi
tag="ExitFlow WG optimization $iface"
# Serialize complete transactions as well as each xtables operation.
exec 9>"$(dirname -- "${BASH_SOURCE[0]}")/.$iface.lock"
flock -w 10 9
ipt() { iptables -w 5 "$@"; }
chain() { printf 'EF%s%s%s' "$1" "$iface" "$2"; }
jump() { ipt -t "$1" "$2" FORWARD -m comment --comment "$tag" -j "$3"; }
exists() {
    local status
    if ipt -t "$1" -S "$2" >/dev/null; then return 0; else status=$?; fi
    [[ $status == 1 ]] && return 1
    return 2
}
has_jump() {
    local status
    if exists "$1" "$2"; then jump "$1" -C "$2"
    else status=$?; return "$status"; fi
}
remove_jump() {
    local status
    while true; do
        if has_jump "$1" "$2"; then jump "$1" -D "$2" || return 1
        else
            status=$?
            [[ $status == 1 ]] && return 0
            return 1
        fi
    done
}
remove_chain() {
    local status
    if exists "$1" "$2"; then
        ipt -t "$1" -F "$2" && ipt -t "$1" -X "$2"
    else
        status=$?
        [[ $status == 1 ]]
    fi
}
if [[ $action == down ]]; then
    failed=0
    for table in mangle filter; do
        for slot in a b; do
            name=$(chain "${table:0:1}" "$slot")
            if remove_jump "$table" "$name"; then
                remove_chain "$table" "$name" || failed=1
            else failed=1; fi
        done
    done
    exit "$failed"
fi

# Managed jumps can precede one another. Keep them ahead of unrelated rules.
unchanged() {
    local table name other expected count line listing direction jumps before_unmanaged in_prefix
    for table in mangle filter; do
        name=$(chain "${table:0:1}" a) other=$(chain "${table:0:1}" b)
        if ! has_jump "$table" "$name"; then
            name=$(chain "${table:0:1}" b) other=$(chain "${table:0:1}" a)
            has_jump "$table" "$name" || return 1
        fi
        if exists "$table" "$other"; then return 1; fi
        listing=$(ipt -t "$table" -S FORWARD) || return 1
        jumps=0 before_unmanaged=false in_prefix=true
        while IFS= read -r line; do
            [[ $line == '-A '* ]] || continue
            if [[ ! $line =~ ^-A\ FORWARD\ -m\ comment\ --comment\ \"ExitFlow\ WG\ optimization\ ef[0-9a-f]{8}\"\ -j\ EF[mf]ef[0-9a-f]{8}[ab]$ ]]; then
                in_prefix=false
            fi
            if [[ $line == *" -j $name" ]]; then
                jumps=$((jumps + 1))
                if [[ $in_prefix == true ]]; then before_unmanaged=true; fi
            fi
        done <<< "$listing"
        [[ $before_unmanaged == true && $jumps == 1 ]] || return 1
        expected=0
        if [[ $table == mangle && $mss == true ]]; then
            expected=2
            for direction in -i -o; do
                ipt -t mangle -C "$name" "$direction" "$iface" -p tcp --tcp-flags SYN,RST SYN \
                    -j TCPMSS --set-mss "$value" || return 1
            done
        elif [[ $table == filter && $quic == true ]]; then
            expected=1
            ipt -t filter -C "$name" -i "$iface" -p udp --dport 443 -j REJECT \
                --reject-with icmp-port-unreachable || return 1
        fi
        listing=$(ipt -t "$table" -S "$name") || return 1
        count=0
        while IFS= read -r line; do
            if [[ $line == '-A '* ]]; then count=$((count + 1)); fi
        done <<< "$listing"
        [[ $count == "$expected" ]] || return 1
    done
}
if unchanged; then exit 0; fi

declare -a tables=() old=() fresh=()
rollback() {
    local failed=0 i
    trap - ERR INT TERM
    set +e
    # Restore old jumps before removing any new generation.
    for i in "${!tables[@]}"; do
        if [[ -n ${old[i]} ]]; then
            has_jump "${tables[i]}" "${old[i]}" || jump "${tables[i]}" -I "${old[i]}" || failed=1
        fi
    done
    for i in "${!tables[@]}"; do
        if remove_jump "${tables[i]}" "${fresh[i]}"; then
            remove_chain "${tables[i]}" "${fresh[i]}" || failed=1
        else failed=1; fi
    done
    ((failed == 0)) || printf '%s\n' 'Optimization rollback incomplete; retry cleanup.' >&2
    exit 1
}
trap rollback ERR INT TERM
for table in mangle filter; do
    prefix=${table:0:1}
    a=$(chain "$prefix" a) b=$(chain "$prefix" b)
    previous='' active_a=false active_b=false
    if has_jump "$table" "$a"; then active_a=true; else status=$?; [[ $status == 1 ]]; fi
    if has_jump "$table" "$b"; then active_b=true; else status=$?; [[ $status == 1 ]]; fi
    listing=$(ipt -t "$table" -S FORWARD)
    # SIGKILL can leave both generations referenced. Keep the first live jump,
    # including when the new generation is b, until its replacement is complete.
    while IFS= read -r line; do
        if [[ $active_a == true && $line == *" -j $a" ]]; then previous=$a; break; fi
        if [[ $active_b == true && $line == *" -j $b" ]]; then previous=$b; break; fi
    done <<< "$listing"
    target=$a
    [[ $previous != "$a" ]] || target=$b
    # Detach every stale jump before flushing an interrupted/orphan generation.
    remove_jump "$table" "$target"
    remove_chain "$table" "$target"
    tables+=("$table") old+=("$previous") fresh+=("$target")
    ipt -t "$table" -N "$target"
    if [[ $table == mangle && $mss == true ]]; then
        for direction in -i -o; do
            ipt -t mangle -A "$target" "$direction" "$iface" -p tcp --tcp-flags SYN,RST SYN \
                -j TCPMSS --set-mss "$value"
        done
    elif [[ $table == filter && $quic == true ]]; then
        ipt -t filter -A "$target" -i "$iface" -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
    fi
done
# Both new generations are complete before either old generation is detached.
for i in "${!tables[@]}"; do jump "${tables[i]}" -I "${fresh[i]}"; done
for i in "${!tables[@]}"; do
    [[ -z ${old[i]} ]] || remove_jump "${tables[i]}" "${old[i]}"
done
# Keep old chains intact until the cross-table replacement has committed.
trap - ERR INT TERM
failed=0
for i in "${!tables[@]}"; do
    [[ -z ${old[i]} ]] || remove_chain "${tables[i]}" "${old[i]}" || failed=1
done
exit "$failed"
