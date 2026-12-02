"""
Unit tests for the plugin's pure helpers.

The plugin package itself imports CTFd at import time, so tests import the
CTFd-free modules under ``utils/`` directly by putting the repository root on
sys.path (``import utils.ports`` rather than ``containers.utils.ports``).

Run from the repository root with ``python -m pytest tests``. The pytest
configuration lives in tests/pytest.ini on purpose: with an ini file at the
root, pytest would treat the root ``__init__.py`` (which imports CTFd) as a
package to import before every test.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
