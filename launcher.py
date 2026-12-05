#!/usr/bin/env python3
"""
demo.py - build goponAlap and launch chat clients for a demonstration.

Run from anywhere (paths are relative to this file):
  python demo.py                        build + two terminals on THIS PC (A listens, B connects)
  python demo.py --port 9200            use another port (default 9100)
  python demo.py --no-build             skip 'go build'
  python demo.py --listen               two-machine demo: this PC waits for the peer
  python demo.py --connect 192.168.0.5  two-machine demo: this PC connects to the peer
"""
import argparse
import ipaddress
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SYSTEM = platform.system()
EXE = "chat.exe" if SYSTEM == "Windows" else "chat"


def build() -> None:
    if shutil.which("go") is None:
        sys.exit("error: 'go' not found in PATH")
    print(f"Building {EXE} ...")
    result = subprocess.run(["go", "build", "-o", EXE, "./cmd/chat"], cwd=ROOT)
    if result.returncode != 0:
        sys.exit("error: build failed (see the Go errors above)")
    print("Build OK")


def open_terminal(title: str, args: list[str]) -> None:
    """Open a new terminal window that runs the chat client with args."""
    chat_args = " ".join(args)

    if SYSTEM == "Windows":
        # cmd /k keeps the window open after chat exits, so the
        # "*** disconnected ***" message stays visible.
        cmd = f"cmd /k title {title} & {EXE} {chat_args}"
        subprocess.Popen(cmd, cwd=ROOT, creationflags=subprocess.CREATE_NEW_CONSOLE)
        return

    line = (f'cd "{ROOT}" && ./{EXE} {chat_args}; '
            f'echo; echo "[chat exited - window kept open]"; exec bash')

    if SYSTEM == "Darwin":
        script = line.replace("\\", "\\\\").replace('"', '\\"')
        subprocess.Popen(["osascript",
                          "-e", f'tell application "Terminal" to do script "{script}"',
                          "-e", 'tell application "Terminal" to activate'])
        return

    # Linux: use the first terminal emulator that exists
    candidates = [
        ("gnome-terminal", ["gnome-terminal", f"--title={title}", "--", "bash", "-c", line]),
        ("konsole", ["konsole", "-e", "bash", "-c", line]),
        ("xterm", ["xterm", "-T", title, "-e", "bash", "-c", line]),
    ]
    for name, cmd in candidates:
        if shutil.which(name):
            subprocess.Popen(cmd)
            return
    sys.exit("error: no terminal emulator found (install gnome-terminal, konsole or xterm)")


def main() -> None:
    p = argparse.ArgumentParser(description="goponAlap demo launcher")
    p.add_argument("--port", default="9100", help="TCP port (default 9100)")
    p.add_argument("--no-build", action="store_true", help="skip go build")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--listen", action="store_true",
                      help="two-machine demo: only start a listener on this PC")
    mode.add_argument("--connect", metavar="IP",
                      help="two-machine demo: only start a client that connects to IP")
    a = p.parse_args()

    if not a.port.isdigit() or not 1 <= int(a.port) <= 65535:
        sys.exit(f"error: invalid port {a.port!r}")
    if a.connect:
        try:
            ipaddress.ip_address(a.connect)
        except ValueError:
            sys.exit(f"error: {a.connect!r} is not a valid IP address")

    if a.no_build:
        if not (ROOT / EXE).exists():
            sys.exit(f"error: {EXE} not found; run without --no-build")
    else:
        build()

    port = ["-port", a.port]
    if a.listen:
        open_terminal("goponAlap-listener", ["-listen"] + port)
        print(f"Listener started on port {a.port}. Give the other PC one of the IPs it prints.")
    elif a.connect:
        open_terminal("goponAlap-client", ["-peer", a.connect] + port)
        print(f"Client started, connecting to {a.connect}:{a.port}")
    else:
        open_terminal("goponAlap-A", ["-id", "a.pem", "-listen"] + port)
        time.sleep(1.0)  # dialer retries anyway; this just orders the windows
        open_terminal("goponAlap-B", ["-id", "b.pem", "-peer", "127.0.0.1"] + port)
        print(f"Two clients launched on 127.0.0.1:{a.port} (A = a.pem, B = b.pem)")


if __name__ == "__main__":
    main()