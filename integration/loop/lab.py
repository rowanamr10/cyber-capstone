"""The Docker lab, driven from the dashboard with the commands that the two projects already have.

Juice Shop (software-security/lab) is the live target of Red. The Linux target and its attacker
(fundamentals-of-cybersecurity, profile lab) are the live lab of Blue. No image is built or pulled again when it is
already on this computer, so after the first start no internet is needed.
"""
import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

import httpx

from loop import BLUE, RED

SHOP = "http://127.0.0.1:3000"
CONTAINERS = {"juice_shop": "juice-shop", "linux_target": "fundamentals-of-cybersecurity-target-1",
              "linux_attacker": "fundamentals-of-cybersecurity-attacker-1"}
ENV = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"}


def start_process(command, folder):
    return subprocess.Popen(command, cwd=folder, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")


class Lab:
    def __init__(self, out):
        self.out, self.checked, self.last = out, 0, {}

    def jobs(self, show):
        return {"lab_up": lambda: self.up(show), "lab_red": lambda: self.red(show),
                "lab_blue": lambda: self.blue(show), "lab_down": lambda: self.down(show)}

    def status(self):
        """Which containers run now. Asked at most every 3 seconds, because the page asks often."""
        if time.time() - self.checked > 3:
            self.checked = time.time()
            try:
                done = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=10)
                names = done.stdout.split()
                self.last = {"docker": done.returncode == 0, **{k: v in names for k, v in CONTAINERS.items()}}
            except (OSError, subprocess.TimeoutExpired):
                self.last = {"docker": False, **{k: False for k in CONTAINERS}}
        return self.last

    def _do(self, show, command, folder):
        show("> " + " ".join(command).replace(sys.executable, "python"))
        process = start_process(command, folder)
        for line in process.stdout:
            show("  " + line.rstrip())
        if process.wait():
            raise RuntimeError(f"{command[0]} stopped with code {process.returncode}. Is Docker Desktop running?"
                               if command[0] == "docker" else f"the command stopped with code {process.returncode}")

    def _shop_up(self, show):
        self._do(show, ["docker", "compose", "up", "-d"], RED / "lab")
        show("Waiting for Juice Shop ...")
        for _ in range(90):
            try:
                if httpx.get(SHOP, trust_env=False, timeout=2).status_code == 200:
                    return show(f"Juice Shop answers on {SHOP}")
            except httpx.HTTPError:
                pass
            time.sleep(1)
        raise RuntimeError("Juice Shop did not answer")

    def _linux_up(self, show):
        """A new target every time: the last attack left its account locked."""
        self._do(show, ["docker", "compose", "up", "-d", "--force-recreate", "target", "attacker"], BLUE)

    def up(self, show):
        self._shop_up(show)
        self._linux_up(show)

    def down(self, show):
        self._do(show, ["docker", "compose", "down"], RED / "lab")
        self._do(show, ["docker", "compose", "--profile", "lab", "down"], BLUE)

    def red(self, show):
        self._shop_up(show)
        out = self.out / f"lab_red_{datetime.now(timezone.utc):%Y-%m-%d_%H%M%S}"
        self._do(show, [sys.executable, "run.py", "--live", "--out", str(out)], RED)
        summary = json.loads((out / "run_summary.json").read_text(encoding="utf-8"))
        if summary["attempts"]["error"]:
            raise RuntimeError("Red could not run every test, see the lines with ! above. If the browser is missing: "
                               "python -m playwright install chromium")
        return out

    def blue(self, show):
        """Blue watches the log of the target while the attacker container works, as in two terminals."""
        self._linux_up(show)
        show("> python live.py --follow out/lab --apply")
        watcher = start_process([sys.executable, "live.py", "--follow", "out/lab", "--apply"], BLUE)
        attack = None
        try:
            for line in watcher.stdout:
                show("  Blue      " + line.rstrip())
                if attack is None and "Now start the attack" in line:
                    show("> docker compose exec attacker bash /attack.sh")
                    attack = start_process(["docker", "compose", "exec", "-T", "attacker", "bash", "/attack.sh"], BLUE)
                    self._follow_attack(show, attack, watcher)
            if attack is None:
                raise RuntimeError("Blue did not start watching")
            if attack.wait():
                raise RuntimeError(f"the attack script stopped with code {attack.returncode}")
        finally:
            for process in (watcher, attack):
                if process and process.poll() is None:
                    process.terminate()

    @staticmethod
    def _follow_attack(show, attack, watcher):
        def follow():
            for line in attack.stdout:
                show("  Attacker  " + line.rstrip())
            time.sleep(4)  # Blue looks every 2 seconds: let it see the end
            watcher.terminate()
        threading.Thread(target=follow, daemon=True).start()
