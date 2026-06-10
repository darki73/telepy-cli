"""Module entrypoint enabling ``python -m telepy``.

Delegates straight to the argparse CLI in :mod:`telepy.cli`.
"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
