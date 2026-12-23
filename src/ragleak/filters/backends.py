"""Vector stores reached through LlamaIndex or LangChain filter APIs.

Each backend loads records, runs one filter and returns an Outcome:

    ("ok", frozenset(ids))        the query ran
    ("error", "Type: message")    the query crashed
    ("unsupported", message)      the adapter refused this operator or shape
    ("rejected", message)         input validation refused the filter value
    ("insert-error", message)     the records could not be stored

Names: ``llamaindex:simple``, ``llamaindex:chroma``, ``llamaindex:qdrant``,
``llamaindex:pgvector``, ``langchain:chroma``, ``langchain:pgvector`` (v1
``PGVector``) and ``langchain:pgvector-v2`` (``PGVectorStore``). Postgres
backends need ``--pg-url``; ``--qdrant-url`` uses a Qdrant server instead of
the in-process local mode.
"""

from __future__ import annotations

import os
import re
import uuid
import warnings
from typing import Any

Outcome = tuple[str, Any]

os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")

_UNSUPPORTED = re.compile(
    r"(operator|condition).{0,60}not supported|nested metadatafilters are not supported|"
    r"unsupported|invalid condition|not implemented",
    re.I,
)


# Query-time validation of a filter value (no stored data involved).
_REJECTED = re.compile(
    r"expected operand|expected where|validation error|invalid where clause", re.I
)


class Unsupported(Exception):
    pass


def classify(exc: BaseException) -> Outcome:
    text = str(exc)
    message = f"{type(exc).__name__}: {text.splitlines()[0][:200] if text else ''}"
    if "between instances" in text:  # a Python comparison crash, e.g. str < int
        return ("error", message)
    if isinstance(exc, (NotImplementedError, Unsupported)) or _UNSUPPORTED.search(text):
        return ("unsupported", message)
    if _REJECTED.search(text):
        return ("rejected", message)
    return ("error", message)


class Backend:
    name = "?"
    # False when the API cannot express boolean filter values at all, so
    # cases with them would test nothing (LlamaIndex's MetadataFilter types).
    bool_values = True

    def run(self, records: list[dict], f: dict) -> Outcome:
        raise NotImplementedError

    def render(self, f: dict) -> str:
        """The filter as the user would write it for this framework."""
        return repr(f)

    def close(self) -> None:
        pass


# LlamaIndex -------------------------------------------------------------------
class LlamaBackend(Backend):
    bool_values = False

    def __init__(self):
        from llama_index.core.vector_stores import (
            FilterCondition,
            FilterOperator,
            MetadataFilter,
            MetadataFilters,
        )

        self._ops = {
            "eq": FilterOperator.EQ,
            "ne": FilterOperator.NE,
            "gt": FilterOperator.GT,
            "gte": FilterOperator.GTE,
            "lt": FilterOperator.LT,
            "lte": FilterOperator.LTE,
            "in": FilterOperator.IN,
            "nin": FilterOperator.NIN,
        }
        self._conds = {
            "and": FilterCondition.AND,
            "or": FilterCondition.OR,
            "not": FilterCondition.NOT,
        }
        self._MF, self._MFs = MetadataFilter, MetadataFilters

    def to_filters(self, f: dict) -> Any:
        def leaf(x):
            return self._MF(key=x["key"], operator=self._ops[x["op"]], value=x["value"])

        def build(x):
            kids = [build(c) if "children" in c else leaf(c) for c in x["children"]]
            return self._MFs(filters=kids, condition=self._conds[x["cond"]])

        if "children" not in f:
            return self._MFs(filters=[leaf(f)], condition=self._conds["and"])
        return build(f)

    def render(self, f: dict) -> str:
        try:
            return repr(self.to_filters(f))
        except Exception:  # noqa: BLE001
            return repr(f)

    def make_store(self, dim: int) -> Any:
        raise NotImplementedError

    def drop_store(self, store: Any) -> None:
        pass

    def run(self, records: list[dict], f: dict) -> Outcome:
        from llama_index.core.schema import TextNode
        from llama_index.core.vector_stores import VectorStoreQuery

        try:
            filters = self.to_filters(f)
        except Exception as exc:  # noqa: BLE001 - the filter types refuse the value
            # A documented API limit (e.g. MetadataFilter has no bool values),
            # so this is "unsupported"; the report warns when it is common.
            return ("unsupported", f"building the filter: {classify(exc)[1]}")
        store = self.make_store(len(records[0]["embedding"]))
        try:
            nodes = [
                TextNode(
                    id_=r["id"],
                    text=f"record {r['id'][:8]}",
                    embedding=r["embedding"],
                    metadata=dict(r["metadata"]),
                )
                for r in records
            ]
            try:
                store.add(nodes)
            except Exception as exc:  # noqa: BLE001
                return ("insert-error", f"{type(exc).__name__}: {str(exc)[:160]}")
            query = VectorStoreQuery(
                query_embedding=records[0]["embedding"],
                similarity_top_k=len(records) + 5,
                filters=filters,
            )
            try:
                result = store.query(query)
            except Exception as exc:  # noqa: BLE001
                return classify(exc)
            ids = result.ids if result.ids is not None else [n.node_id for n in result.nodes or []]
            return ("ok", frozenset(ids))
        finally:
            self.drop_store(store)


class LlamaSimple(LlamaBackend):
    name = "llamaindex:simple"

    def make_store(self, dim):
        from llama_index.core.vector_stores import SimpleVectorStore

        return SimpleVectorStore()


class LlamaChroma(LlamaBackend):
    name = "llamaindex:chroma"

    def __init__(self):
        super().__init__()
        import chromadb
        from llama_index.vector_stores.chroma import ChromaVectorStore

        self.client = chromadb.EphemeralClient()
        self.cls = ChromaVectorStore

    def make_store(self, dim):
        self.collection = "c" + uuid.uuid4().hex[:12]
        col = self.client.create_collection(self.collection, metadata={"hnsw:space": "cosine"})
        return self.cls(chroma_collection=col)

    def drop_store(self, store):
        self.client.delete_collection(self.collection)


class LlamaQdrant(LlamaBackend):
    name = "llamaindex:qdrant"

    def __init__(self, url: str | None = None):
        super().__init__()
        from llama_index.vector_stores.qdrant import QdrantVectorStore
        from qdrant_client import QdrantClient

        self.client = QdrantClient(url=url) if url else QdrantClient(":memory:")
        self.cls = QdrantVectorStore

    def make_store(self, dim):
        self.collection = "c" + uuid.uuid4().hex[:12]
        return self.cls(collection_name=self.collection, client=self.client)

    def drop_store(self, store):
        try:
            self.client.delete_collection(self.collection)
        except Exception:  # noqa: BLE001
            pass


class LlamaPGVector(LlamaBackend):
    name = "llamaindex:pgvector"

    def __init__(self, pg_url: str):
        super().__init__()
        from llama_index.vector_stores.postgres import PGVectorStore
        from sqlalchemy import make_url

        self.url = make_url(pg_url)
        self.cls = PGVectorStore

    def make_store(self, dim):
        u = self.url
        return self.cls.from_params(
            host=u.host,
            port=str(u.port),
            database=u.database,
            user=u.username,
            password=u.password,
            table_name="t" + uuid.uuid4().hex[:12],
            embed_dim=dim,
        )

    def drop_store(self, store):
        try:
            store.clear()
            store.close()
        except Exception:  # noqa: BLE001
            pass


# LangChain --------------------------------------------------------------------
class _FixedEmbeddings:
    """Return a chosen vector per text, so only the filter decides the result."""

    def __init__(self):
        self.table: dict[str, list[float]] = {}

    def embed_documents(self, texts):
        return [self.table.get(t) or [1.0] * 8 for t in texts]

    def embed_query(self, text):
        return self.table.get(text) or [1.0] * 8


def to_mongo(f: dict, allow_not: bool = True) -> dict:
    """The Mongo-style dict filter accepted by langchain-chroma and langchain-postgres."""
    if "children" in f:
        if f["cond"] == "not" and not allow_not:
            raise Unsupported("$not is not supported")
        kids = [to_mongo(c, allow_not) for c in f["children"]]
        if len(kids) == 1 and f["cond"] != "not":
            return kids[0]
        return {f"${f['cond']}": kids}
    return {f["key"]: {f"${f['op']}": f["value"]}}


class LangChainBackend(Backend):
    allow_not = True

    def __init__(self):
        from langchain_core.embeddings import Embeddings

        class Fixed(_FixedEmbeddings, Embeddings):
            pass

        self.embeddings = Fixed()

    def render(self, f: dict) -> str:
        try:
            return repr(to_mongo(f, self.allow_not))
        except Unsupported as exc:
            return f"<{exc}>"

    def make_store(self, dim: int) -> Any:
        raise NotImplementedError

    def drop_store(self) -> None:
        pass

    def run(self, records: list[dict], f: dict) -> Outcome:
        try:
            flt = to_mongo(f, self.allow_not)
        except Unsupported as exc:
            return ("unsupported", str(exc))
        texts = []
        for r in records:
            text = f"record {r['id']}"
            self.embeddings.table[text] = r["embedding"]
            texts.append(text)
        try:
            try:
                store = self.make_store(len(records[0]["embedding"]))
                store.add_texts(
                    texts,
                    metadatas=[dict(r["metadata"]) for r in records],
                    ids=[r["id"] for r in records],
                )
            except Exception as exc:  # noqa: BLE001
                return ("insert-error", f"{type(exc).__name__}: {str(exc)[:160]}")
            try:
                docs = store.similarity_search_by_vector(
                    records[0]["embedding"], k=len(records) + 5, filter=flt
                )
            except Exception as exc:  # noqa: BLE001
                return classify(exc)
            return ("ok", frozenset(str(d.id or d.metadata.get("id")) for d in docs))
        finally:
            self.drop_store()


class LangChainChroma(LangChainBackend):
    name = "langchain:chroma"
    allow_not = False  # Chroma's where syntax has no $not

    def __init__(self):
        super().__init__()
        import chromadb
        from langchain_chroma import Chroma

        self.client = chromadb.EphemeralClient()
        self.cls = Chroma

    def make_store(self, dim):
        self.collection = "c" + uuid.uuid4().hex[:12]
        return self.cls(
            client=self.client,
            collection_name=self.collection,
            embedding_function=self.embeddings,
            collection_metadata={"hnsw:space": "cosine"},
        )

    def drop_store(self):
        try:
            self.client.delete_collection(self.collection)
        except Exception:  # noqa: BLE001
            pass


class LangChainPGVector(LangChainBackend):
    name = "langchain:pgvector"

    def __init__(self, pg_url: str):
        super().__init__()
        import sqlalchemy
        from langchain_postgres import PGVector

        self.engine = sqlalchemy.create_engine(pg_url)
        self.cls = PGVector
        self.store = None

    def make_store(self, dim):
        self.store = self.cls(
            embeddings=self.embeddings,
            collection_name="c" + uuid.uuid4().hex[:12],
            connection=self.engine,
            use_jsonb=True,
        )
        return self.store

    def drop_store(self):
        if self.store is not None:
            try:
                self.store.delete_collection()
            except Exception:  # noqa: BLE001
                pass


class LangChainPGVectorV2(LangChainBackend):
    name = "langchain:pgvector-v2"

    def __init__(self, pg_url: str):
        super().__init__()
        from langchain_postgres import PGEngine, PGVectorStore

        self.engine = PGEngine.from_connection_string(url=pg_url)
        self.cls = PGVectorStore
        self.table = None

    def make_store(self, dim):
        self.table = "t" + uuid.uuid4().hex[:12]
        self.engine.init_vectorstore_table(table_name=self.table, vector_size=dim)
        return self.cls.create_sync(
            engine=self.engine, table_name=self.table, embedding_service=self.embeddings
        )

    def drop_store(self):
        if self.table:
            try:
                self.engine.drop_table(self.table)
            except Exception:  # noqa: BLE001
                pass


BACKENDS = {
    "llamaindex:simple": lambda o: LlamaSimple(),
    "llamaindex:chroma": lambda o: LlamaChroma(),
    "llamaindex:qdrant": lambda o: LlamaQdrant(o.get("qdrant_url")),
    "llamaindex:pgvector": lambda o: LlamaPGVector(_need(o, "pg_url")),
    "langchain:chroma": lambda o: LangChainChroma(),
    "langchain:pgvector": lambda o: LangChainPGVector(_need(o, "pg_url")),
    "langchain:pgvector-v2": lambda o: LangChainPGVectorV2(_need(o, "pg_url")),
}


def _need(options: dict, key: str) -> str:
    if not options.get(key):
        raise ValueError(f"this backend needs --{key.replace('_', '-')}")
    return options[key]


def make_backends(names: list[str], **options: Any) -> list[Backend]:
    out = []
    for name in names:
        if name not in BACKENDS:
            raise ValueError(f"unknown backend {name!r}; choose from: {', '.join(BACKENDS)}")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                out.append(BACKENDS[name](options))
        except ImportError as exc:
            module = (exc.name or "").split(".")
            pip = PIP_NAMES.get(".".join(module[:3])) or PIP_NAMES.get(module[0]) or exc.name
            raise ImportError(
                f"{name} needs a package that is not installed: pip install {pip}"
            ) from exc
    return out


# Python module -> pip package, for install hints.
PIP_NAMES = {
    "llama_index.core": "llama-index-core",
    "llama_index.vector_stores.chroma": "llama-index-vector-stores-chroma",
    "llama_index.vector_stores.qdrant": "llama-index-vector-stores-qdrant",
    "llama_index.vector_stores.postgres": "llama-index-vector-stores-postgres",
    "llama_index": "llama-index-core",
    "chromadb": "chromadb",
    "qdrant_client": "qdrant-client",
    "langchain_core": "langchain-core",
    "langchain_chroma": "langchain-chroma",
    "langchain_postgres": "langchain-postgres",
    "sqlalchemy": "sqlalchemy",
    "psycopg": "'psycopg[binary]'",
}
