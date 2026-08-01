"""Verify, Don't Trust: an auditable path from dice rolls to a Bitcoin address.

This file exists to fail early and legibly on a Python that is too old.

Without it, an interpreter older than 3.11 gets some way into the work and then
stops with ``TypeError: zip() takes no keyword arguments``, which says nothing
about the actual problem. That is not hypothetical: the ``python3`` on a stock
macOS is 3.9, so it is exactly what a reader following the instructions on
their own laptop is most likely to hit.
"""

from __future__ import annotations

import sys

MINIMUM_PYTHON = (3, 11)

if sys.version_info < MINIMUM_PYTHON:
    required = ".".join(str(part) for part in MINIMUM_PYTHON)
    running = ".".join(str(part) for part in sys.version_info[:3])
    raise SystemExit(
        f"""\
verify_dont_trust needs Python {required} or later.

    running   {running}
    from      {sys.executable}

The interpreter called `python3` is often not the newest one installed. On
macOS the system `python3` is 3.9, which is too old, and there is usually a
newer one alongside it.

Find one that will work:

    ls /usr/local/bin/python3.* /opt/homebrew/bin/python3.* 2>/dev/null
    python3.12 --version

Then use it directly, or make a virtual environment from it so that `python`
means the right thing for the rest of the session:

    python3.12 -m venv .venv
    . .venv/bin/activate

Nothing needs installing either way. This project has no dependencies; the
version matters only because the code uses language features added in {required}."""
    )
