"""Retain the existing python -m algorithm.shield command."""

import sys

from ..cli import main

if __name__ == "__main__":
    raise SystemExit(main(["shield", *sys.argv[1:]]))
