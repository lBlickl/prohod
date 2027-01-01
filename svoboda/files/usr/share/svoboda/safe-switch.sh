#!/bin/sh
# Timed safe switch from another tunnel service (Tachyon) to Svoboda. The timer runs in a
# detached background process, so neither a restart of the Svoboda backend nor closing the
# browser tab cancels the automatic return. State lives in /var/run/prohod (tmpfs).

DIR=${PROHOD_SWITCH_DIR:-/var/run/prohod}
TACHYON_INIT=${TACHYON_INIT:-/etc/init.d/tachyon}
TACHYON_CORE_INIT=${TACHYON_CORE_INIT:-/etc/init.d/tachyon-core}
PROHOD_BIN=${PROHOD_BIN:-/usr/bin/svoboda}
PROHOD_INIT=${PROHOD_INIT:-/etc/init.d/svoboda}

STATE="$DIR/service-switch.json"
EXPIRES_FILE="$DIR/.switch.expires"
STARTED_FILE="$DIR/.switch.started"
PID_FILE="$DIR/.switch.timerpid"
DONE_FILE="$DIR/.switch.done"
CONFIRMED_FILE="$DIR/.switch.confirmed"
WAS_RUNNING_FILE="$DIR/.switch.was_running"
GEN_FILE="$DIR/.switch.gen"

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/[\r\n]/ /g'
}

read_num() {
    if [ -r "$1" ]; then
        value=$(cat "$1" 2>/dev/null)
        case "$value" in ''|*[!0-9]*) printf '0' ;; *) printf '%s' "$value" ;; esac
    else
        printf '0'
    fi
}

write_state() {
    active=$1
    confirmed=$2
    result=$(json_escape "$3")
    message=$(json_escape "$4")
    started=$(read_num "$STARTED_FILE")
    expires=$(read_num "$EXPIRES_FILE")
    mkdir -p "$DIR"
    printf '{"active":%s,"confirmed":%s,"started_at":%s,"expires_at":%s,"result":"%s","message":"%s"}\n' \
        "$active" "$confirmed" "$started" "$expires" "$result" "$message" > "$STATE.tmp.$$"
    chmod 0644 "$STATE.tmp.$$" 2>/dev/null || true
    mv "$STATE.tmp.$$" "$STATE"
}

print_state() {
    cat "$STATE"
}

stop_timer() {
    if [ -r "$PID_FILE" ]; then
        timer_pid=$(read_num "$PID_FILE")
        if [ "$timer_pid" -gt 0 ] && [ "$timer_pid" != "$$" ]; then
            kill "$timer_pid" 2>/dev/null || true
        fi
        rm -f "$PID_FILE"
    fi
}

stop_tachyon() {
    [ -x "$TACHYON_INIT" ] && "$TACHYON_INIT" stop >/dev/null 2>&1 || true
    [ -x "$TACHYON_CORE_INIT" ] && "$TACHYON_CORE_INIT" stop >/dev/null 2>&1 || true
}

restore_previous() {
    was_running=$(cat "$WAS_RUNNING_FILE" 2>/dev/null || printf 'yes')
    "$PROHOD_INIT" stop >/dev/null 2>&1 || true
    [ -x "$TACHYON_INIT" ] && "$TACHYON_INIT" stop >/dev/null 2>&1 || true
    [ -x "$TACHYON_CORE_INIT" ] && "$TACHYON_CORE_INIT" stop >/dev/null 2>&1 || true
    if [ "$was_running" != "no" ]; then
        [ -x "$TACHYON_INIT" ] && "$TACHYON_INIT" start >/dev/null 2>&1 || true
    fi
}

do_rollback() {
    [ -f "$CONFIRMED_FILE" ] && exit 0
    if [ "${1:-}" != "force" ] && [ -f "$DONE_FILE" ]; then
        exit 0
    fi
    touch "$DONE_FILE"
    rm -f "$PID_FILE"
    restore_previous
    write_state false false "rolled_back" "the switch was not confirmed; the previous tunnel service was started again"
}

cmd=${1:-status}
case "$cmd" in
start)
    seconds=${2:-60}
    case "$seconds" in ''|*[!0-9]*) echo "seconds must be a number from 2 to 300" >&2; exit 2 ;; esac
    if [ "$seconds" -lt 2 ] || [ "$seconds" -gt 300 ]; then
        echo "seconds must be from 2 to 300" >&2
        exit 2
    fi
    mkdir -p "$DIR"
    if [ -r "$PID_FILE" ]; then
        running_pid=$(read_num "$PID_FILE")
        if [ "$running_pid" -gt 0 ] && [ ! -f "$DONE_FILE" ] && kill -0 "$running_pid" 2>/dev/null; then
            print_state
            exit 0
        fi
    fi
    rm -f "$DONE_FILE" "$CONFIRMED_FILE" "$PID_FILE"
    if [ -x "$TACHYON_INIT" ] && "$TACHYON_INIT" running >/dev/null 2>&1; then
        printf 'yes\n' > "$WAS_RUNNING_FILE"
    else
        printf 'no\n' > "$WAS_RUNNING_FILE"
    fi
    now=$(date +%s)
    printf '%s\n' "$now" > "$STARTED_FILE"
    printf '%s\n' "$((now + seconds))" > "$EXPIRES_FILE"
    switch_gen="gen-$now-$$"
    printf '%s\n' "$switch_gen" > "$GEN_FILE"
    stop_tachyon
    if ! "$PROHOD_BIN" reload > "$DIR/switch-apply.log" 2>&1; then
        touch "$DONE_FILE"
        restore_previous
        write_state false false "failed" "Svoboda did not apply its settings; the previous tunnel service was started again"
        print_state
        exit 1
    fi
    (
        trap '' HUP
        sleep "$seconds"
        if [ ! -f "$CONFIRMED_FILE" ] && [ ! -f "$DONE_FILE" ]; then
            sh "$0" __rollback "$switch_gen" >>"$DIR/switch-timer.log" 2>&1
        fi
    ) </dev/null >/dev/null 2>&1 &
    timer_pid=$!
    printf '%s\n' "$timer_pid" > "$PID_FILE"
    write_state true false "pending" "Svoboda was applied; confirm to keep it, or the previous tunnel returns when the timer ends"
    print_state
    ;;

confirm)
    mkdir -p "$DIR"
    touch "$CONFIRMED_FILE" "$DONE_FILE"
    stop_timer
    [ -x "$TACHYON_INIT" ] && "$TACHYON_INIT" disable >/dev/null 2>&1 || true
    [ -x "$TACHYON_CORE_INIT" ] && "$TACHYON_CORE_INIT" disable >/dev/null 2>&1 || true
    write_state false true "confirmed" "Svoboda kept; the other tunnel service was disabled from autostart"
    print_state
    ;;

cancel)
    touch "$DONE_FILE"
    stop_timer
    do_rollback force
    print_state
    ;;

__rollback)
    if [ -r "$GEN_FILE" ] && [ "${2:-}" != "$(cat "$GEN_FILE" 2>/dev/null)" ]; then
        exit 0
    fi
    do_rollback
    ;;

status)
    if [ -r "$STATE" ]; then
        print_state
    else
        write_state false false "idle" ""
        print_state
    fi
    ;;

*)
    echo "usage: $0 start [seconds] | confirm | cancel | status" >&2
    exit 2
    ;;
esac
exit 0
