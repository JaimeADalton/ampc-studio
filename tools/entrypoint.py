"""Absolute-import entrypoint for the frozen application."""

import sys

from ampc_studio.cli import main

if __name__ == "__main__":
    # Keep redirected output and JSON UTF-8 on Windows consoles and in automation.
    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            if stream is not None and not stream.isatty():
                stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
