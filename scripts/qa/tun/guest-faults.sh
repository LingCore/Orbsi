#!/system/bin/sh
# Feed to adb shell on the disposable guest only, after installing a fresh APK.
set -eu
[ "$(getprop ro.kernel.qemu)" = 1 ] && [ "$(id -u)" = 0 ] || exit 1
case "$(getprop ro.boot.qemu.avd_name)" in OrbsiTunIsolated|OrbsiTunControl) ;; *) exit 1 ;; esac
[ "$(settings get global wifi_on)" = 0 ] && [ "$(settings get global mobile_data)" = 0 ] || exit 1
pkg=dev.orbsi.tunqa
[ "$(pm path "$pkg" | wc -l)" = 1 ] || exit 1
if run-as "$pkg" test -f files/metrics; then exit 1; fi
wait_for() {
    for i in $(seq 1 900); do
        if run-as "$pkg" test -f "files/$1.ready"; then return; fi
        if run-as "$pkg" test -f files/exit; then exit 1; fi
        sleep 0.1
    done
    exit 1
}
proceed() { run-as "$pkg" touch "files/$1.go"; }
launch() { am start -W -n "$pkg/.Launch" >/dev/null; }

case "$1" in
paired|paired3)
    every=13
    if [ "$1" = paired3 ]; then every=34; fi
    tc qdisc show dev lo | grep -q '^qdisc noqueue '
    iptables -w 2 -N ORBSI_QA_LOSS
    remove_loss() {
        iptables -w 2 -D OUTPUT -o lo -p tcp --sport 38861 -j ORBSI_QA_LOSS || :
        iptables -w 2 -F ORBSI_QA_LOSS
        iptables -w 2 -X ORBSI_QA_LOSS
    }
    trap remove_loss EXIT
    iptables -w 2 -I OUTPUT -o lo -p tcp --sport 38861 -j ORBSI_QA_LOSS
    tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    trap 'tc qdisc del dev lo root; remove_loss' EXIT
    tc qdisc add dev lo parent 1:3 handle 30: netem delay 30ms
    for field in sport dport; do
        tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip protocol 6 0xff match ip "$field" 38861 0xffff flowid 1:3
    done
    launch
    for i in 1 2 3 4 5 6; do
        tag="round-$i"
        wait_for "$tag-solo"
        for phase in solo mixed; do
            # This guest drops reply 2 first. Count its retransmission
            # as well, so losses are 12 or 33 original replies apart.
            iptables -w 2 -A ORBSI_QA_LOSS -m length --length 900:1450 -m statistic --mode nth --every "$every" --packet 1 -j DROP
            proceed "$tag-$phase"
            if [ "$phase" = solo ]; then wait_for "$tag-mixed"; else wait_for "$tag-done"; fi
            count=$(iptables -w 2 -nvxL ORBSI_QA_LOSS | awk '$3=="DROP"{print $1}')
            echo "$tag $phase $count"
            iptables -w 2 -F ORBSI_QA_LOSS
        done
        proceed "$tag-done"
    done
    ;;
weak)
    tc qdisc show dev lo | grep -q '^qdisc noqueue '
    # Only the TLS listener ports. Keep control, DNS and ADB out of the queue.
    tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    trap 'tc qdisc del dev lo root' EXIT
    tc qdisc add dev lo parent 1:3 handle 30: netem delay 0ms loss 0%
    for port in 38861 38862; do
        for field in sport dport; do
            tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip protocol 6 0xff match ip "$field" "$port" 0xffff flowid 1:3
        done
    done
    launch
    for proto in anytls grpc xhttp; do
        for core in rust mihomo; do
            tag="$proto-$core"
            wait_for "$tag-weak"
            tc qdisc change dev lo parent 1:3 handle 30: netem delay 30ms 8ms loss 3%
            proceed "$tag-weak"
            wait_for "$tag-down"
            echo "$tag weak"
            tc -s qdisc show dev lo | grep -A1 'qdisc netem'
            tc qdisc change dev lo parent 1:3 handle 30: netem loss 100%
            proceed "$tag-down"
            wait_for "$tag-up"
            sleep 1.25
            echo "$tag down"
            tc -s qdisc show dev lo | grep -A1 'qdisc netem'
            tc qdisc change dev lo parent 1:3 handle 30: netem delay 0ms loss 0%
            proceed "$tag-up"
        done
    done
    ;;
power)
    [ "$(dumpsys deviceidle get deep)" = ACTIVE ] || exit 1
    wake_guest() {
        dumpsys deviceidle unforce >/dev/null
        dumpsys battery reset
        input keyevent KEYCODE_WAKEUP
        input keyevent 82
    }
    enabled=$(dumpsys deviceidle enabled deep)
    restore_power() {
        wake_guest
        if [ "$enabled" = 0 ]; then dumpsys deviceidle disable deep; fi
    }
    trap restore_power EXIT
    if [ "$enabled" = 0 ]; then dumpsys deviceidle enable deep; fi
    [ "$(dumpsys deviceidle enabled deep)" = 1 ] || exit 1
    launch
    for core in rust mihomo; do
        tag="grpc-$core-sleep"
        wait_for "$tag"
        dumpsys battery unplug
        input keyevent KEYCODE_SLEEP
        dumpsys deviceidle force-idle deep
        sleep 8
        state=$(dumpsys deviceidle get deep)
        echo "$tag $state"
        [ "$state" = IDLE ] || exit 1
        wake_guest
        [ "$(dumpsys deviceidle get deep)" = ACTIVE ] || exit 1
        proceed "$tag"
    done
    ;;
*) exit 1 ;;
esac
