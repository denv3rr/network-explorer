# run.py
# Launcher. Installs dependencies only after a yes, or when NEX_AUTO_INSTALL=1.

import importlib.util
import os
import subprocess
import sys

REQUIRED_PACKAGES = ["requests", "ifaddr", "texttable", "bleak", "colorama"]


def is_installed(pkg: str) -> bool:
    return importlib.util.find_spec(pkg) is not None


def install_plan(missing, auto_install: bool, is_tty: bool) -> str:
    """Return ok, install, ask, or abort."""
    if not missing:
        return "ok"
    if auto_install:
        return "install"
    if is_tty:
        return "ask"
    return "abort"


def main(argv=None) -> int:
    missing = [pkg for pkg in REQUIRED_PACKAGES if not is_installed(pkg)]
    decision = install_plan(missing, os.getenv("NEX_AUTO_INSTALL") == "1", sys.stdin.isatty())
    if decision == "ask":
        print(f"Missing packages: {', '.join(missing)}")
        try:
            answer = input("Install missing packages now? (y/N): ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in {"y", "yes"}:
            print("Aborting. Install requirements.txt or set NEX_AUTO_INSTALL=1.")
            return 1
        decision = "install"
    if decision == "abort":
        print(f"Missing packages: {', '.join(missing)}")
        print("Install them with: python -m pip install -r requirements.txt")
        print("Non-interactive installs require NEX_AUTO_INSTALL=1.")
        return 1
    if decision == "install":
        subprocess.check_call([sys.executable, "-m", "pip", "install", *missing])

    base_dir = os.path.dirname(os.path.abspath(__file__))
    if base_dir not in sys.path:
        sys.path.insert(0, base_dir)

    import network_explorer

    return network_explorer.main(argv)


if __name__ == "__main__":
    sys.exit(main())
