"""Which source files are tests.

Test code is skipped by default: it is not deployed, it is full of fake
secrets and deliberately unsafe input, and in a typical project it is a large
share of the functions (each one a model call). `--include-tests` (or the
"Include test files" option) scans it anyway.
"""
import re
from pathlib import PurePath

# A directory with one of these names holds tests.
TEST_DIRS = {"test", "tests", "__tests__", "__mocks__", "__fixtures__",
             "spec", "specs", "e2e", "cypress"}

_TEST_FILE = re.compile(
    r"""^(?:
        test_.+\.py | .+_test\.py | tests\.py | conftest\.py     # pytest / unittest
      | .+\.(?:test|spec|e2e|cy)\.[cm]?[jt]sx?                   # Jest, Vitest, Cypress
      | .+Test\.php                                              # PHPUnit
    )$""",
    re.VERBOSE,
)


def is_test_path(rel_path: str | PurePath) -> bool:
    """Is this file, given relative to the scan root, a test?

    Only the part below the root counts. Scanning a `tests/` folder itself,
    or naming a test file directly, scans it (see collect_source_files)."""
    parts = PurePath(rel_path).parts
    if not parts:
        return False
    return bool(_TEST_FILE.match(parts[-1])) or any(p in TEST_DIRS for p in parts[:-1])
