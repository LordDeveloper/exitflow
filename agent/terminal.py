"""Keyboard-driven server menu using the standard Linux terminal library."""

import sys


BANNER = (
    r" _____ __  __ ___ _____ _____ _     _____        __",
    r"| ____|\ \/ /|_ _|_   _|  ___| |   / _ \ \      / /",
    r"|  _|   \  /  | |  | | | |_  | |  | | | \ \ /\ / / ",
    r"| |___  /  \  | |  | | |  _| | |__| |_| |\ V  V /  ",
    r"|_____|/_/\_\|___| |_| |_|   |_____\___/  \_/\_/   ",
)

MENU = (
    ("1", "Manage Nodes", "Manage WireGuard nodes and their peers", "normal"),
    ("7", "Update ExitFlow", "Download and verify the latest release", "normal"),
    ("8", "Reset all nodes", "Remove all nodes; keep management settings", "danger"),
    ("9", "Uninstall ExitFlow", "Remove nodes, management services and installed files", "danger"),
    ("l", "Setup Link", "Print the ExitFlow dashboard enrollment link", "normal"),
    ("s", "Status", "Start, restart, stop or inspect the ExitFlow agent service", "normal"),
    ("d", "Peer Diagnostics", "Inspect live peer routing and egress without changing configuration", "normal"),
    ("p", "Ping", "Install or run the Mullvad relay latency tool", "normal"),
    ("q", "Exit", "Return to the shell", "normal"),
)

STATUS_MENU = (
    ("1", "Restart", "Restart the ExitFlow agent service", "normal"),
    ("2", "Stop", "Stop the ExitFlow agent service", "danger"),
    ("3", "Status", "Follow live HTTP server logs; Ctrl+C returns here", "normal"),
    ("4", "Start", "Start the ExitFlow agent service", "normal"),
    ("q", "Back", "Return to the main menu", "normal"),
)


def interactive():
    return sys.stdin.isatty() and sys.stdout.isatty()


def overview(info, version, service):
    exits = [node for node in info.get("exits", []) if node.get("kind") != "peer"]
    addresses = list(dict.fromkeys(row["address"] for row in info.get("interfaces", [])))
    active = sum(bool(node.get("active")) for node in exits)
    return (
        ("Version", version, "accent"),
        ("GitHub", "LordDeveloper/exitflow", "accent"),
        ("Host", info["host"], "normal"),
        ("Host IPv4", ", ".join(addresses) or "No assigned IPv4", "normal"),
        ("Agent service", service, "good" if service == "Running" else "danger"),
        ("WireGuard", "Ready" if info.get("wireguard") else "Not installed", "good" if info.get("wireguard") else "muted"),
        ("SSTP", "Ready" if info.get("sstp") else "Not installed", "good" if info.get("sstp") else "muted"),
        ("VPN nodes", f"{active} active / {len(exits)} configured", "good" if active else "muted"),
    )


def choose(info, version, service="Unknown", selected="1", menu=MENU, title="VPN node manager for WireGuard and SSTP", details=None):
    # Keep curses out of noninteractive commands and Windows test imports.
    import curses

    index = next((i for i, item in enumerate(menu) if item[0] == selected), 0)

    def screen(window):
        nonlocal index
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        colors = {name: 0 for name in ("normal", "accent", "good", "danger", "muted", "line", "selected")}
        if curses.has_colors():
            curses.start_color()
            background = curses.COLOR_BLACK
            try:
                curses.use_default_colors()
                background = -1
            except curses.error:
                pass
            for number, (name, foreground) in enumerate((
                ("normal", curses.COLOR_WHITE), ("accent", curses.COLOR_CYAN),
                ("good", curses.COLOR_GREEN), ("danger", curses.COLOR_RED),
                ("muted", curses.COLOR_WHITE), ("line", curses.COLOR_YELLOW),
            ), 1):
                curses.init_pair(number, foreground, background)
                colors[name] = curses.color_pair(number)
            curses.init_pair(7, curses.COLOR_BLACK, curses.COLOR_CYAN)
            colors["selected"] = curses.color_pair(7) | curses.A_BOLD
        else:
            colors["selected"] = curses.A_REVERSE | curses.A_BOLD
        window.keypad(True)

        while True:
            window.erase()
            height, width = window.getmaxyx()

            def put(y, text, style="normal", x=2):
                if 0 <= y < height and x < width - 1:
                    # Hostnames, labels and interface data must not inject terminal controls.
                    text = "".join(char if char.isprintable() else " " for char in str(text))
                    try:
                        window.addnstr(y, x, text, max(0, width - x - 1), colors[style])
                    except curses.error:
                        pass

            if height < 20 or width < 40:
                put(0, "ExitFlow Server", "accent", 0)
                put(2, "Enlarge terminal to at least 40 x 20.", x=0)
                put(3, "Press q or Esc to exit.", "muted", 0)
            else:
                full = height >= 35 and width >= 58
                y = 0
                if height >= 24 and width >= 58:
                    for line in BANNER:
                        put(y, line, "accent")
                        y += 1
                else:
                    put(y, "EXITFLOW", "accent")
                    y += 1
                put(y, title, "muted")
                y += 2 if full else 1
                put(y, "=" * min(width - 4, 68), "line")
                y += 1
                rows = overview(info, version, service) if details is None else details
                if not full and details is None:
                    rows = (rows[0], rows[4], rows[-1])
                for label, value, style in rows:
                    put(y, f"{label + ':':<16}", "muted")
                    put(y, value, style, 18)
                    y += 1
                put(y, "=" * min(width - 4, 68), "line")
                y += 2 if full else 1
                slots = max(1, height - y - 2)
                first = max(0, min(index - slots // 2, len(menu) - slots))
                for item_index in range(first, min(first + slots, len(menu))):
                    key, label, _, style = menu[item_index]
                    mark = ">" if item_index == index else " "
                    put(y, f" {mark} {key}) {label}".ljust(min(width - 4, 68)),
                        "selected" if item_index == index else style)
                    y += 1
                if y < height - 2:
                    put(y + 1, menu[index][2], "muted")
                put(height - 1, "Up/Down move   Enter select   Esc back   Key shortcut", "muted")
            window.refresh()
            key = window.getch()
            if key in (27, ord("q"), ord("Q"), ord("0")):
                return "q"
            if height < 20 or width < 40:
                continue
            if key in (curses.KEY_UP, ord("k")):
                index = (index - 1) % len(menu)
            elif key in (curses.KEY_DOWN, ord("j")):
                index = (index + 1) % len(menu)
            elif key in (10, 13, curses.KEY_ENTER):
                return menu[index][0]
            elif 0 <= key < 256 and chr(key).lower() in {item[0] for item in menu}:
                return chr(key).lower()

    try:
        return curses.wrapper(screen)
    except curses.error:
        # A TTY can still lack a usable terminfo entry (for example in minimal containers).
        return None
