"""Entry point for ``python -m verify_dont_trust``."""

from __future__ import annotations

import sys

from verify_dont_trust.cli import main

if __name__ == "__main__":
    sys.exit(main())
