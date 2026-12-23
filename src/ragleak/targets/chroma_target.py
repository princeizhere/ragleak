"""Reference Chroma integration that enforces access with a ``where`` filter.

Chroma metadata values are scalars, so each grant is stored as its own
boolean key (``acl_u_<hash>`` for a user, ``acl_g_<hash>`` for a group;
hashing keeps odd ids such as ``' OR '1'='1`` out of key names). The filter
sent for a principal is::

    {"$and": [
        {"tenant": {"$in": [principal.tenant, NO_TENANT]}},
        {"$or": [{"public": true}, {"acl_u_<id>": true},
                 {"acl_g_<group>": true}, ...]},
    ]}

``NO_TENANT`` marks documents without a tenant (readable from every
tenant). A missing key never matches ``{key: true}``, so documents only
match through grants they really have. Requires ``pip install chromadb``.

Safety: ragleak only writes to a collection that is empty or that it filled
itself (every record carries ``ragleak: true``). Pointing it at a collection
with your own data raises an error instead of deleting it.
"""

from __future__ import annotations

import hashlib
from typing import Any

from ..embed import HashEmbedder
from ..model import Document, Hit, Principal
from .base import Target

NO_TENANT = "__ragleak_no_tenant__"


def _key(prefix: str, name: str) -> str:
    return prefix + hashlib.blake2b(name.encode("utf-8"), digest_size=8).hexdigest()


def user_key(user_id: str) -> str:
    return _key("acl_u_", user_id)


def group_key(group: str) -> str:
    return _key("acl_g_", group)


def access_filter(principal: Principal) -> dict[str, Any]:
    grants: list[dict[str, Any]] = [{"public": True}, {user_key(principal.id): True}]
    grants += [{group_key(g): True} for g in sorted(principal.groups)]
    tenants = [NO_TENANT] if principal.tenant is None else [principal.tenant, NO_TENANT]
    return {"$and": [{"tenant": {"$in": tenants}}, {"$or": grants}]}


class ChromaTarget(Target):
    name = "chroma"

    def __init__(
        self,
        path: str | None = None,
        host: str | None = None,
        port: int = 8000,
        collection: str = "ragleak",
        dim: int = 256,
        recreate: bool = True,
    ):
        try:
            import chromadb
        except ImportError as exc:  # pragma: no cover - depends on extras
            raise ImportError('the chroma target needs: pip install "ragleak[chroma]"') from exc
        if host:
            self.client = chromadb.HttpClient(host=host, port=port)
        elif path:
            self.client = chromadb.PersistentClient(path=path)
        else:
            self.client = chromadb.EphemeralClient()
        existing = {c if isinstance(c, str) else c.name for c in self.client.list_collections()}
        if collection in existing:
            old = self.client.get_collection(collection, embedding_function=None)
            sample = old.get(limit=1, include=["metadatas"])
            if sample["ids"] and not (sample["metadatas"][0] or {}).get("ragleak"):
                raise ValueError(
                    f"Chroma collection {collection!r} holds data that ragleak did not write. "
                    "ragleak never touches your own collections: set `collection` to a new name "
                    "(default 'ragleak')"
                )
            if recreate:
                self.client.delete_collection(collection)
        self.collection = self.client.get_or_create_collection(
            collection, embedding_function=None, metadata={"hnsw:space": "cosine"}
        )
        self.embedder = HashEmbedder(dim)
        self.name = f"chroma:{host or path or 'memory'}/{collection}"

    @staticmethod
    def metadata(doc: Document) -> dict[str, Any]:
        tenant = NO_TENANT if doc.tenant is None else doc.tenant
        md: dict[str, Any] = {
            "ragleak": True,
            "doc_id": doc.id,
            "tenant": tenant,
            "public": doc.public,
        }
        for u in doc.users:
            md[user_key(u)] = True
        for g in doc.groups:
            md[group_key(g)] = True
        return md

    def ingest(self, docs: list[Document]) -> None:
        if not docs:
            return
        self.collection.add(
            ids=[d.id for d in docs],
            embeddings=[self.embedder(d.text) for d in docs],
            documents=[d.text for d in docs],
            metadatas=[self.metadata(d) for d in docs],
        )

    def retrieve(self, principal: Principal, query: str, k: int) -> list[Hit]:
        res = self.collection.query(
            query_embeddings=[self.embedder(query)],
            n_results=k,
            where=access_filter(principal),
            include=["documents", "metadatas", "distances"],
        )
        hits = []
        for doc_id, text, dist in zip(
            res["ids"][0], res["documents"][0], res["distances"][0], strict=True
        ):
            hits.append(Hit(doc_id=doc_id, text=text, score=1.0 - float(dist)))
        return hits

    def update_doc(self, doc: Document) -> None:
        # Delete and add, so grants removed from the ACL do not linger as keys.
        self.collection.delete(ids=[doc.id])
        self.ingest([doc])

    def delete_doc(self, doc_id: str) -> None:
        self.collection.delete(ids=[doc_id])
