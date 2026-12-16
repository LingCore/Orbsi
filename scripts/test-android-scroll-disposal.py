#!/usr/bin/env python3
"""Check Android page reuse, View disposal, accessibility and filter focus on a test device."""
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET

PACKAGE = "dev.lingcore.orbsi"


def shell(*args):
    return subprocess.check_output(["adb", "shell", *map(str, args)], text=True).strip()


def page():
    path = f"/data/local/tmp/orbsi-views-{os.getpid()}.xml"
    try:
        shell("uiautomator", "dump", path)
        return ET.fromstring(shell("cat", path))
    finally:
        shell("rm", "-f", path)


def button(screen, label):
    for node in screen.iter("node"):
        if node.get("package") == PACKAGE and node.get("content-desc") == label:
            left, top, right, bottom = map(int, re.findall(r"-?\d+", node.get("bounds")))
            return (left + right) // 2, (top + bottom) // 2
    raise RuntimeError(f"找不到「{label}」。请在测试设备上打开 Orbsi 主界面。")


def check_mode_taps(screen):
    labels = ("规则", "全局", "直连")
    hints = ("国内直连 · 海外走节点", "全部流量走节点", "全部流量直连")

    def selected(tree):
        return [n.get("content-desc") for n in tree.iter("node")
                if n.get("content-desc") in labels and n.get("selected") == "true"]

    visible = {n.get(k) for n in screen.iter("node") for k in ("text", "content-desc")}
    if not visible.intersection({"未导入配置", "点击地球连接"}):
        return
    original, = selected(screen)
    points = [button(screen, label) for label in labels]
    try:
        for last, hint in enumerate(hints):
            taps = points * 3 + points[:last + 1]
            shell("; ".join(f"input tap {x} {y}" for x, y in taps))
            tree = page()
            assert selected(tree) == [labels[last]], "快速点击后未选中最后一个模式"
            assert any(hint in (n.get("text"), n.get("content-desc")) for n in tree.iter("node"))
    finally:
        shell("input", "tap", *points[labels.index(original)])
    assert selected(page()) == [original], "未恢复原先的分流模式"


def run():
    uid = shell("am", "get-current-user")
    processes = [line.split() for line in shell("ps", "-A").splitlines()]
    pid = next(row[1] for row in processes if row[0].startswith(f"u{uid}_") and row[-1] == PACKAGE)

    def views():
        report = shell("dumpsys", "meminfo", pid)
        return int(re.search(r"\bViews:\s*(\d+)", report)[1])

    def check_page(expected, hidden):
        screen = page()
        button(screen, expected)
        if any(
            node.get("package") == PACKAGE and node.get("content-desc") == hidden
            for node in screen.iter("node")
        ):
            raise AssertionError(f"仍能访问隐藏控件「{hidden}」")
        return screen

    # Leave the short nodes/settings return path first, so the cold measurement
    # includes just the nodes pane regardless of where the test started.
    shell("input", "tap", *button(page(), "设置"))
    screen = page()
    shell("input", "tap", *button(screen, "关于与更新"))
    screen = page()
    shell("input", "tap", *button(screen, "节点"))
    screen = check_page("直连", "覆写 DNS")
    cold = views()
    settings = button(screen, "设置")
    nodes = button(screen, "节点")
    shell("input", "tap", *settings)
    check_page("覆写 DNS", "直连")
    shell("input", "tap", *nodes)
    check_page("直连", "覆写 DNS")
    before = views()

    # Same pane and process at both endpoints. The leaking host kept four Android
    # Views per switch. Allow transient toolkit objects, but not even one per switch.
    switches = 64
    commands = [
        f"input tap {x} {y}; sleep .12"
        for _ in range(switches // 2)
        for x, y in (settings, nodes)
    ]
    shell("; ".join(commands))
    time.sleep(0.5)
    screen = check_page("直连", "覆写 DNS")
    after = views()
    print(f"{switches} 次切页，Android View 数 {before} → {after}")
    if after - before >= switches:
        raise AssertionError("切页后保留的 View 数异常")

    shell("input", "tap", *button(screen, "订阅"))
    screen = check_page("选择文件", "覆写 DNS")
    shell("input", "tap", *button(screen, "节点"))
    check_page("直连", "覆写 DNS")
    released = views()
    print(f"离开常用页后返回节点，Android View 数 {cold} → {released}")
    if released >= before and before > cold + 8:
        raise AssertionError("离开后仍保留了设置页面")

    # With a filter field, leaving by the gear must also dismiss a visible IME.
    screen = page()
    search = "筛选节点（名称 / 地区 / 协议）…"
    if any(node.get("content-desc") == search for node in screen.iter("node")):
        shell("input", "tap", *button(screen, search))
        screen = page()
        had_ime = "mInputShown=true" in shell("dumpsys", "input_method")
        shell("input", "tap", *button(screen, "设置"))
        screen = check_page("覆写 DNS", search)
        if had_ime and "mInputShown=true" in shell("dumpsys", "input_method"):
            raise AssertionError("从筛选框进入设置后软键盘仍然显示")
        shell("input", "tap", *button(screen, "节点"))
        check_page("直连", "覆写 DNS")

    check_mode_taps(page())


if __name__ == "__main__":
    run()
