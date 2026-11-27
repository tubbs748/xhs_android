"""Retain the existing python -m algorithm.homefeed command."""

import sys

from ..cli import main

if __name__ == "__main__":
    raise SystemExit(main(["homefeed", *sys.argv[1:]]))
