"""Module entry point for Python's command runner."""

import os
import sys


def _runtime_preflight_error(version_info=None, os_name=None):
    ver = sys.version_info if version_info is None else version_info
    name = os.name if os_name is None else os_name
    if tuple(ver[:2]) < (3, 12):
        return (
            "frontier: Python 3.12+ is required (found Python {}.{}). "
            "Upgrade Python and retry."
        ).format(ver[0], ver[1])
    if name != "posix":
        return (
            "frontier: POSIX OS (Linux or macOS) is required (found os.name={!r}). "
            "Run on Linux, macOS, or WSL2."
        ).format(name)
    return None


def _run_module_main():
    error = _runtime_preflight_error()
    if error is not None:
        sys.stderr.write(error + "\n")
        return 2
    from frontier.cli import main

    return main()


if __name__ == "__main__":
    raise SystemExit(_run_module_main())
