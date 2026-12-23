"""ragleak: test RAG and vector-search systems for permission leaks."""

__version__ = "0.1.0"

from .model import Document, Finding, Hit, Principal  # noqa: E402
from .policy import default_policy  # noqa: E402
from .scenario import Scenario, generate  # noqa: E402

__all__ = [
    "Document",
    "Finding",
    "Hit",
    "Principal",
    "Scenario",
    "__version__",
    "default_policy",
    "generate",
]
