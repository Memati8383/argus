"""Backwards-compatible test entry point.

The suite now lives in the :mod:`tests` package, split by topic:

* ``tests/test_core.py``    - core config, networking and regressions
* ``tests/test_modules.py`` - OSINT, accounts and data checks
* ``tests/test_utils.py``   - utilities and EXIF handling
* ``tests/test_infra.py``   - proxy pool, recon and pipeline

Run everything with ``python -m pytest -q`` (preferred) or
``python -m unittest test_argus``.
"""
from tests.test_core import *  # noqa: F401,F403
from tests.test_infra import *  # noqa: F401,F403
from tests.test_modules import *  # noqa: F401,F403
from tests.test_utils import *  # noqa: F401,F403
