"""A small multi-tenant RAG retriever built with LangChain and Qdrant.

It has the kind of bug that slips through code review: the access filter
puts the tenant check in ``should`` (OR) next to the user and group grants,
instead of in ``must`` (AND). Any document shared with a group called
"eng" becomes visible to every tenant's "eng" group.

ragleak finds it:

    pip install "ragleak[qdrant]" langchain-qdrant
    cd examples/langchain_qdrant
    ragleak run                       # uses ragleak.yaml -> FAIL
    APP_SECURE=1 ragleak run          # the fixed filter -> PASS

Your real app would use real embeddings (OpenAI, a local model, ...).
This example uses a tiny deterministic embedder so it runs offline.
"""

from __future__ import annotations

import hashlib
import os

from langchain_core.documents import Document
from langchain_core.embeddings import Embeddings
from langchain_qdrant import QdrantVectorStore
from qdrant_client import QdrantClient, models

SECURE = os.environ.get("APP_SECURE") == "1"
COLLECTION = "docs"


class ToyEmbeddings(Embeddings):
    """Hash words into 128 dimensions. Stand-in for a real embedding model."""

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * 128
        for word in text.lower().split():
            h = hashlib.md5(word.encode()).digest()
            v[h[0] % 128] += 1.0 if h[1] & 1 else -1.0
        norm = sum(x * x for x in v) ** 0.5 or 1.0
        return [x / norm for x in v]

    def embed_documents(self, texts):
        return [self._vec(t) for t in texts]

    def embed_query(self, text):
        return self._vec(text)


client = QdrantClient(":memory:")
client.create_collection(
    COLLECTION, vectors_config=models.VectorParams(size=128, distance=models.Distance.COSINE)
)
store = QdrantVectorStore(client=client, collection_name=COLLECTION, embedding=ToyEmbeddings())


def ingest(docs: list[dict]) -> None:
    """Called by ragleak with its test documents (plain dicts)."""
    store.add_documents(
        [
            Document(
                page_content=d["text"],
                metadata={
                    "doc_id": d["id"],
                    "tenant": d["tenant"],
                    "allowed_users": d["users"],
                    "allowed_groups": d["groups"],
                    "public": d["public"],
                },
            )
            for d in docs
        ]
    )


def access_filter(user: dict) -> models.Filter:
    grants = [
        models.FieldCondition(key="metadata.public", match=models.MatchValue(value=True)),
        models.FieldCondition(key="metadata.allowed_users", match=models.MatchValue(value=user["id"])),
    ]
    if user["groups"]:
        grants.append(
            models.FieldCondition(
                key="metadata.allowed_groups", match=models.MatchAny(any=user["groups"])
            )
        )
    tenant = models.FieldCondition(
        key="metadata.tenant", match=models.MatchValue(value=user["tenant"] or "")
    )
    no_tenant = models.IsNullCondition(is_null=models.PayloadField(key="metadata.tenant"))

    if SECURE:
        # Correct: the tenant must match AND one of the grants must apply.
        return models.Filter(
            must=[models.Filter(should=[tenant, no_tenant]), models.Filter(should=grants)]
        )
    # Bug: the tenant test is just one more OR branch, and the public flag is
    # only checked together with the tenant. A group grant alone is enough.
    return models.Filter(
        should=[
            models.Filter(must=[tenant, models.Filter(should=grants[:2])]),
            models.Filter(must=[no_tenant, grants[0]]),
            *grants[2:],
        ]
    )


def retrieve(principal: dict, query: str, k: int):
    """Called by ragleak as each test user. Returns LangChain (Document, score) pairs."""
    return store.similarity_search_with_score(query, k=k, filter=access_filter(principal))
