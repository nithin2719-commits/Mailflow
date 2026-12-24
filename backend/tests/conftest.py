"""
Test bootstrap.

`pytest.ini` already puts `backend/` on the import path, but this keeps the
suite runnable straight from `backend/tests/` (`pytest .`) or from any other
working directory, which is how it usually gets run while editing a detector.
"""

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.dirname(TESTS_DIR)

for path in (BACKEND_DIR, TESTS_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)
