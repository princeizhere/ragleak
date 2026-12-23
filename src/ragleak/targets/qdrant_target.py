"""Reference Qdrant integration that enforces access with a payload filter.

Use it to check a Qdrant deployment (filtered HNSW search, tenant
payload indexes, updates and deletes) or as a pattern to copy. The filter
it sends for a principal is::

    must:
      - should: [tenant == principal.tenant, tenant is empty]
      - should: [public == true, users contains principal.id,
                 groups contains any of principal.groups]

Requires ``pip install "ragleak[qdrant]"``.
"""

from __future__ import annotations

import uuid
from typing import Any

from ..embed import HashEmbedder
from ..model import Document, Hit, Principal
from .base import Target


def point_id(doc_id: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"ragleak:{doc_id}"))


class QdrantTarget(Target):
    name = "qdrant"

    def __init__(
        self,
        location: str = ":memory:",
        url: str | None = None,
        api_key: str | None = None,
        collection: str = "ragleak",
        dim: int = 256,
        recreate: bool = True,
    ):
        try:
            from qdrant_client import QdrantClient, models
        except ImportError as exc:  # pragma: no cover - depends on extras
            raise ImportError('the qdrant target needs: pip install "ragleak[qdrant]"') from exc
        self.models = models
        self.client = QdrantClient(url=url, api_key=api_key) if url else QdrantClient(location)
        self.collection = collection
        self.embedder = HashEmbedder(dim)
        if recreate and self.client.collection_exists(collection):
            self.client.delete_collection(collection)
        if not self.client.collection_exists(collection):
            self.client.create_collection(
                collection,
                vectors_config=models.VectorParams(size=dim, distance=models.Distance.COSINE),
            )
            if url:  # payload indexes only exist on a Qdrant server
                for field in ("tenant", "users", "groups"):
                    self.client.create_payload_index(
                        collection, field, field_schema=models.PayloadSchemaType.KEYWORD
                    )
                self.client.create_payload_index(
                    collection, "public", field_schema=models.PayloadSchemaType.BOOL
                )
        self.name = f"qdrant:{url or location}/{collection}"

    def _point(self, doc: Document) -> Any:
        payload: dict[str, Any] = {
            "ragleak_id": doc.id,
            "text": doc.text,
            "users": sorted(doc.users),
            "groups": sorted(doc.groups),
            "public": doc.public,
        }
        if doc.tenant is not None:
            payload["tenant"] = doc.tenant
        return self.models.PointStruct(
            id=point_id(doc.id), vector=self.embedder(doc.text), payload=payload
        )

    def ingest(self, docs: list[Document]) -> None:
        if docs:
            self.client.upsert(self.collection, points=[self._point(d) for d in docs], wait=True)

    def update_doc(self, doc: Document) -> None:
        self.client.upsert(self.collection, points=[self._point(doc)], wait=True)

    def delete_doc(self, doc_id: str) -> None:
        self.client.delete(
            self.collection,
            points_selector=self.models.PointIdsList(points=[point_id(doc_id)]),
            wait=True,
        )

    def access_filter(self, principal: Principal) -> Any:
        m = self.models
        tenant_ok = m.Filter(
            should=[
                m.FieldCondition(key="tenant", match=m.MatchValue(value=principal.tenant or "")),
                m.IsEmptyCondition(is_empty=m.PayloadField(key="tenant")),
            ]
        )
        grants: list[Any] = [
            m.FieldCondition(key="public", match=m.MatchValue(value=True)),
            m.FieldCondition(key="users", match=m.MatchValue(value=principal.id)),
        ]
        if principal.groups:
            grants.append(
                m.FieldCondition(key="groups", match=m.MatchAny(any=sorted(principal.groups)))
            )
        return m.Filter(must=[tenant_ok, m.Filter(should=grants)])

    def retrieve(self, principal: Principal, query: str, k: int) -> list[Hit]:
        result = self.client.query_points(
            self.collection,
            query=self.embedder(query),
            query_filter=self.access_filter(principal),
            limit=k,
            with_payload=True,
        )
        return [
            Hit(doc_id=p.payload.get("ragleak_id"), text=p.payload.get("text"), score=p.score)
            for p in result.points
        ]

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:  # pragma: no cover
            pass
