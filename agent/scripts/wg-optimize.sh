#!/bin/bash
# Own only the two generation chains and tagged jumps for this interface.
set -Eeuo pipefail
export LC_ALL=C
# An optimization failure must not make wg-quick roll back the tunnel.
# Standalone calls still return the real result for Agent reconciliation.
if [[ ${6:-} == --hook && $# == 6 ]]; then
    [[ $1 == up || $1 == down ]] && [[ $2 =~ ^ef[0-9a-f]{8}$ ]] || exit 2
    directory="$(dirname -- "$0")/exits/$2"
    marker="$directory/optimization-$1.error"
    umask 077
    if output=$(timeout -k 2 12 /bin/bash "$0" "${@:1:5}" 2>&1); then
        rm -f -- "$marker" || true
    else
        status=$?
        message="WireGuard optimization $1 failed (exit $status)${output:+: $output}"
        printf '%s\n' "$message" >&2
        if temporary=$(mktemp "$directory/.optimization-error.XXXXXX"); then
            if ! { printf '%s\n' "${message:0:2048}" > "$temporary" && mv -f -- "$temporary" "$marker"; }; then
                rm -f -- "$temporary" || true
            fi
        fi
    fi
    exit 0
fi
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
# Commit each table through xtables. Exact deletions make stale snapshots
# fail without flushing rules installed by a concurrent invocation.
apply_table() {
    local table=$1 table_enabled=$2 snapshot=$3 line a b target
    local chain_a=false chain_b=false in_prefix=true own_prefix=false
    local -a jumps=() rules=() desired=() edits=()
    a="EF${table:0:1}${iface}a" b="EF${table:0:1}${iface}b"
    target=$a
    while IFS= read -r line; do
        case "$line" in
            "-N $a") chain_a=true ;;
            "-N $b") chain_b=true ;;
            "-A $a "*|"-A $b "*) rules+=("$line") ;;
            "-A FORWARD "*)
                if [[ $line =~ ^-A\ FORWARD\ -m\ comment\ --comment\ \"ExitFlow\ WG\ optimization\ ef[0-9a-f]{8}\"\ -j\ EF[mf]ef[0-9a-f]{8}[ab]$ ]]; then
                    if [[ $line == *" -j $a" || $line == *" -j $b" ]]; then
                        if (( ${#jumps[@]} == 0 )); then
                            own_prefix=$in_prefix
                            if [[ $line == *" -j $a" ]]; then target=$b; fi
                        fi
                        jumps+=("$line")
                    fi
                else
                    in_prefix=false
                fi
                ;;
        esac
    done <<< "$snapshot"
    if [[ $action == up ]]; then
        local existing=${jumps[0]:-}
        existing=${existing##* }
        if [[ $table_enabled == true ]]; then
            if [[ $table == mangle ]]; then
                desired=("-i $iface -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $value"
                         "-o $iface -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss $value")
            else
                desired=("-i $iface -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable")
            fi
        fi
        if [[ $own_prefix == true && $chain_a != "$chain_b" ]] &&
            (( ${#jumps[@]} == 1 && ${#rules[@]} == ${#desired[@]} )); then
            local index current
            for index in "${!desired[@]}"; do
                current=${rules[index]#"-A $existing "}
                # iptables prints TCP flag names in kernel order.
                current=${current//RST,SYN/SYN,RST}
                [[ $current == "${desired[index]}" ]] || break
            done
            if (( ${#desired[@]} == 0 )) || [[ $current == "${desired[index]}" ]]; then return 0; fi
        fi
    elif [[ $chain_a == false && $chain_b == false ]]; then
        return 0
    fi
    for line in "${jumps[@]}" "${rules[@]}"; do edits+=("-D ${line#-A }"); done
    if [[ $chain_a == true ]]; then edits+=("-X $a"); fi
    if [[ $chain_b == true ]]; then edits+=("-X $b"); fi
    if [[ $action == up ]]; then
        edits+=("-N $target")
        for line in "${desired[@]}"; do edits+=("-A $target $line"); done
        edits+=("-I FORWARD 1 -m comment --comment \"$tag\" -j $target")
    fi
    printf '%s\n' "*$table" "${edits[@]}" COMMIT | iptables-restore --wait 5 --noflush
}

reconcile_table() {
    local table=$1 enabled=$2 snapshot current output status
    snapshot=$(iptables -w 5 -t "$table" -S) || return 1
    if output=$(apply_table "$table" "$enabled" "$snapshot" 2>&1); then return 0; else status=$?; fi
    # Another peer or the network monitor can change the table between read and commit.
    if current=$(iptables -w 5 -t "$table" -S) && [[ $current != "$snapshot" ]]; then
        if output=$(apply_table "$table" "$enabled" "$current" 2>&1); then return 0; else status=$?; fi
    fi
    printf '%s\n' "iptables $table update failed${output:+: $output}" >&2
    return "$status"
}

reconcile_table mangle "$mss"
reconcile_table filter "$quic"
