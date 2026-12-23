"""ragleak: test RAG and vector-search systems for permission leaks."""

__version__ = "0.2.1"

from .api import LeakError, assert_no_leaks, check  # noqa: E402
from .checks import Settings  # noqa: E402
from .model import Document, Finding, Hit, Principal  # noqa: E402
from .policy import default_policy  # noqa: E402
from .scenario import Scenario, generate  # noqa: E402

__all__ = [
    "Document",
    "Finding",
    "Hit",
    "LeakError",
    "Principal",
    "Scenario",
    "Settings",
    "__version__",
    "assert_no_leaks",
    "check",
    "default_policy",
    "generate",
]
