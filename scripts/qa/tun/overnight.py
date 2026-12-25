#!/usr/bin/env python3
"""Run two disposable, local Android guests against one pinned offline QA APK."""
import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

PKG = "dev.orbsi.tunqa"
AVD = """AvdId={name}
avd.ini.displayname={name}
abi.type=arm64-v8a
hw.cpu.arch=arm64
hw.cpu.ncore=4
hw.ramSize=3072
hw.lcd.width=720
hw.lcd.height=1280
hw.lcd.density=320
disk.dataPartition.size=6G
image.sysdir.1=system-images/android-35/default/arm64-v8a/
tag.id=default
tag.display=Default
hw.keyboard=yes
showDeviceFrame=no
"""


def require(value, step):
    if not value:
        raise RuntimeError(step)


def save(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(data, encoding="utf-8")
    tmp.replace(path)


def command(*args, timeout=20, optional=False):
    proc = subprocess.run(args, timeout=timeout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if proc.returncode:
        if optional:
            return ""
        raise RuntimeError("guest command failed")
    return proc.stdout.decode("utf-8", errors="replace").strip()


def guest(opts, engine, port):
    name = "OrbsiOvernight" + engine.title()
    serial = f"emulator-{port}"
    sdk = Path(os.environ["ANDROID_HOME"])
    adb_bin = sdk / "platform-tools/adb"
    require(serial not in command(adb_bin, "devices"), "port in use")

    def adb(*args, **kw):
        return command(adb_bin, "-s", serial, *args, **kw)

    def shell(script, **kw):
        return adb("shell", script, **kw)

    def ours():
        return (shell("getprop ro.kernel.qemu", optional=True) == "1"
                and shell("getprop ro.boot.qemu.avd_name", optional=True) == name)

    with tempfile.TemporaryDirectory(dir=opts.out) as tmp:
        avd = Path(tmp) / (name + ".avd")
        avd.mkdir()
        avd.with_suffix(".ini").write_text(f"avd.ini.encoding=UTF-8\npath={avd}\ntarget=android-35\n")
        (avd / "config.ini").write_text(AVD.format(name=name))
        emu = subprocess.Popen(
            [sdk / "emulator/emulator", "-avd", name, "-port", str(port), "-read-only",
             "-no-snapshot", "-no-window", "-no-audio", "-no-boot-anim", "-no-metrics",
             "-gpu", "swiftshader_indirect", "-cores", "4", "-memory", "3072"],
            cwd=tmp, env=dict(os.environ, ANDROID_AVD_HOME=tmp),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            for _ in range(120):
                require(emu.poll() is None, "emulator exited")
                if shell("getprop sys.boot_completed", optional=True) == "1":
                    break
                time.sleep(1)
            else:
                raise RuntimeError("guest boot timeout")
            require(ours(), "not the assigned emulator")
            for _ in range(12):
                shell("svc wifi disable; svc data disable")
                time.sleep(1)
                if shell("settings get global wifi_on; settings get global mobile_data").split() == ["0", "0"]:
                    break
            else:
                raise RuntimeError("radios still enabled")
            require(not shell("ls /sys/class/net | grep -E '^tun[0-9]' || true"), "VPN in use")
            shell("input keyevent 82")
            adb("install", "-t", opts.apk, timeout=90)
            shell(f"appops set {PKG} ACTIVATE_VPN allow")
            marker = f"files/{engine}-only" + (" files/smoke" if opts.smoke else "")
            shell(f'run-as {PKG} sh -c "mkdir -p files && touch {marker}"')
            shell(f"am start -W -n {PKG}/.Launch")
            limit = time.monotonic() + (180 if opts.smoke else 8 * 3600 + 300)
            path = opts.out / (engine + ".jsonl")
            while time.monotonic() < limit:
                time.sleep(5 if opts.smoke else 30)
                require(emu.poll() is None and ours(), "guest disappeared")
                done = shell(f"run-as {PKG} cat files/exit", optional=True)
                text = adb("exec-out", "run-as", PKG, "cat", "files/metrics")
                rows = [json.loads(line) for line in text.splitlines()]
                require(rows and rows[0].get("starting") == engine, "wrong workload")
                save(path, text + "\n")
                if done:
                    end = rows[-1]
                    require(done == "0" and end.get("stop") is True, "abnormal exit")
                    if engine == "service":
                        for backend in ("service", "mihomo"):
                            result, = [r for r in rows if r.get("engine") == backend]
                            require(all(result.get(k) is True for k in (
                                "blocked_before", "blocked_after", "switch_ok", "switch_kept",
                                "switch_new", "reject", "network_ok", "network_kept", "outage_seen",
                                "dns_ok", "udp_ok", "stop")), "service workload failed")
                            require(result["leaks"] == 0 and result["checks"] >= 2, "guard failure")
                            for metric in ("select", "churn"):
                                require(result[metric]["ok"] == result[metric]["n"] == 24,
                                        "selector or fresh connection failed")
                        return
                    ticks = 65 if opts.smoke else 28800
                    require(end["ticks"] == ticks and not end.get("interrupted")
                            and end["duration_ms"] >= ticks * 1000, "incomplete duration")
                    require(end["tcp"] == end["udp"] == ticks
                            and end["fresh"] == end["acks"] == end["dns"] == ticks // 30,
                            "probe failures")
                    return
            raise RuntimeError("watchdog timeout")
        finally:
            try:
                if emu.poll() is None and ours():
                    adb("emu", "kill", optional=True)
            finally:
                try:
                    emu.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    os.killpg(emu.pid, signal.SIGTERM)
                    emu.wait(timeout=20)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("out", type=Path)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--service", action="store_true", help="test production sidecars on one scoped VPN")
    parser.add_argument("--at", type=dt.datetime.fromisoformat, help="one local ISO timestamp with offset")
    opts = parser.parse_args()
    if opts.service:
        opts.smoke = True
    os.umask(0o077)
    opts.out.mkdir(parents=True, exist_ok=False)
    status = opts.out / "status.json"

    def mark(state, **fields):
        now = dt.datetime.now().astimezone().isoformat(timespec="seconds")
        save(status, json.dumps(dict(state=state, updated=now, **fields)) + "\n")

    if opts.at:
        require(opts.at.tzinfo, "UTC offset required")
        mark("scheduled", start=opts.at.isoformat(), smoke=opts.smoke)
        while opts.at.timestamp() > time.time():
            time.sleep(min(30, max(0, opts.at.timestamp() - time.time())))
        if time.time() - opts.at.timestamp() > 3600:
            mark("missed")
            return 1
    mark("running", smoke=opts.smoke)
    failures = {}
    if not opts.apk.is_file() or hashlib.sha256(opts.apk.read_bytes()).hexdigest() != opts.sha256:
        mark("failed", reason="APK missing or changed")
        return 1
    # A temporary assertion just for the workload, never change power settings.
    if not opts.smoke:
        subprocess.Popen(["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())])
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        runs = [("service", 5576)] if opts.service else [("rust", 5572), ("mihomo", 5574)]
        jobs = {pool.submit(guest, opts, e, p): e for e, p in runs}
        for job in concurrent.futures.as_completed(jobs):
            try:
                job.result()
            except Exception as exc:
                failures[jobs[job]] = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
    mark("failed" if failures else "passed", failures=failures, smoke=opts.smoke)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
