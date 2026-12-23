"""The interface every system under test implements."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from ..model import Document, Hit, Principal

if TYPE_CHECKING:
    from ..scenario import Scenario


class Target(ABC):
    """A RAG or vector-search system, seen through ragleak's eyes.

    Only ``retrieve`` is required. Implement the optional methods to enable
    more checks:

    * ``ingest`` loads the scenario's documents (skip it if you load them
      yourself, e.g. from the file ``ragleak scenario`` writes),
    * ``update_doc`` enables the revocation check,
    * ``delete_doc`` enables the deletion check,
    * ``answer`` enables the answer-leak check (full RAG with an LLM),
    * ``update_principal`` (a user's groups changed) enables the
      membership check.
    """

    name = "target"

    def connect(self, scenario: Scenario) -> None:
        """Get ready to act as the scenario's users (log in, check settings).
        Always called before the run, also when ragleak does not load documents."""
        return None

    def prepare(self, scenario: Scenario) -> None:
        """Load the scenario. The default ingests its documents."""
        self.ingest(list(scenario.docs))

    def ingest(self, docs: list[Document]) -> None:  # pragma: no cover - optional
        return None

    @abstractmethod
    def retrieve(self, principal: Principal, query: str, k: int) -> list[Hit]:
        """Search as ``principal`` and return up to ``k`` hits."""

    def update_doc(self, doc: Document) -> None:
        raise NotImplementedError

    def delete_doc(self, doc_id: str) -> None:
        raise NotImplementedError

    def answer(self, principal: Principal, question: str) -> str:
        raise NotImplementedError

    def update_principal(self, principal: Principal) -> None:
        raise NotImplementedError

    def close(self) -> None:
        return None

    # Capability probes -------------------------------------------------
    def _overrides(self, method: str) -> bool:
        return getattr(type(self), method) is not getattr(Target, method)

    @property
    def can_update(self) -> bool:
        return self._overrides("update_doc")

    @property
    def can_delete(self) -> bool:
        return self._overrides("delete_doc")

    @property
    def can_answer(self) -> bool:
        return self._overrides("answer")

    @property
    def can_update_principal(self) -> bool:
        return self._overrides("update_principal")
