"""python -m seclab.ioc"""

from __future__ import annotations

import sys

from seclab.ioc.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
