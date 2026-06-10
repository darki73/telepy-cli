"""Shared pytest setup.

Ensures the ``src/`` layout package is importable whether or not telepy has been
installed into the environment, so ``import telepy...`` works in every test.
"""

import pathlib
import sys

_SRC = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
