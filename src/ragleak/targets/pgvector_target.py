"""Reference pgvector integration that enforces access in the WHERE clause.

Use it to check a Postgres deployment or as a pattern to copy. The access
condition for a principal is::

    (tenant IS NULL OR tenant = %(tenant)s)
    AND (public OR %(user)s = ANY(users) OR groups && %(groups)s)

Every value is a bound parameter. The search is exact (no HNSW or IVFFlat
index), so it does not test filtering on an approximate index.

Requires ``pip install "ragleak[pgvector]"`` and a server with pgvector.

Safety: ragleak marks its table with a comment and refuses to touch a table
without that mark.
"""

from __future__ import annotations

from typing import Any

from ..embed import HashEmbedder
from ..model import Document, Hit, Principal
from .base import Target

MARK = "created by ragleak"

# One WHERE clause, used for every search.
ACCESS = """
    (tenant IS NULL OR tenant = %(tenant)s)
    AND (public OR %(user)s = ANY(users) OR groups && %(groups)s::text[])
"""


class PgvectorTarget(Target):
    name = "pgvector"

    def __init__(self, url: str = "", table: str = "ragleak", dim: int = 256):
        try:
            import psycopg
            from psycopg import sql
        except ImportError as exc:  # pragma: no cover - depends on extras
            raise ImportError('the pgvector target needs: pip install "ragleak[pgvector]"') from exc
        # SQLAlchemy-style URLs are common in RAG apps; psycopg wants the plain one.
        url = url.replace("postgresql+psycopg://", "postgresql://", 1)
        self.embedder = HashEmbedder(dim)
        self.sql = sql
        self.table = sql.Identifier(table)
        # An empty url uses the PGHOST, PGUSER, PGPASSWORD, ... variables.
        self.conn = psycopg.connect(url, autocommit=True)
        try:
            self._create(table, dim)
        except Exception:
            self.conn.close()
            raise
        info = self.conn.info
        self.name = f"pgvector:{info.host}:{info.port}/{info.dbname}/{table}"

    def _create(self, table: str, dim: int) -> None:
        row = self.conn.execute(
            "SELECT obj_description(c.oid, 'pg_class') FROM pg_class c "
            "WHERE c.oid = to_regclass(quote_ident(%s))",
            (table,),
        ).fetchone()
        if row and row[0] != MARK:
            raise ValueError(
                f"Postgres table {table!r} was not created by ragleak. ragleak never touches "
                "your own tables: set `table` to a new name (default 'ragleak')"
            )
        self._run("CREATE EXTENSION IF NOT EXISTS vector")
        with self.conn.transaction():
            self._run("DROP TABLE IF EXISTS {table}")
            self._run(
                "CREATE TABLE {table} (id text PRIMARY KEY, body text NOT NULL, tenant text, "
                "users text[] NOT NULL, groups text[] NOT NULL, public boolean NOT NULL, "
                f"embedding vector({int(dim)}) NOT NULL)"
            )
            self._run(f"COMMENT ON TABLE {{table}} IS '{MARK}'")

    def _run(self, query: str, params: Any = None) -> Any:
        return self.conn.execute(self.sql.SQL(query).format(table=self.table), params)

    def _vector(self, text: str) -> str:
        return "[" + ",".join(map(repr, self.embedder(text))) + "]"

    def update_doc(self, doc: Document) -> None:
        self._run(
            "INSERT INTO {table} VALUES (%s, %s, %s, %s::text[], %s::text[], %s, %s::vector) "
            "ON CONFLICT (id) DO UPDATE SET body = excluded.body, tenant = excluded.tenant, "
            "users = excluded.users, groups = excluded.groups, public = excluded.public, "
            "embedding = excluded.embedding",
            (
                doc.id,
                doc.text,
                doc.tenant,
                sorted(doc.users),
                sorted(doc.groups),
                doc.public,
                self._vector(doc.text),
            ),
        )

    def ingest(self, docs: list[Document]) -> None:
        with self.conn.transaction():
            for doc in docs:
                self.update_doc(doc)

    def delete_doc(self, doc_id: str) -> None:
        self._run("DELETE FROM {table} WHERE id = %s", (doc_id,))

    def retrieve(self, principal: Principal, query: str, k: int) -> list[Hit]:
        rows = self._run(
            "SELECT id, body, 1 - (embedding <=> %(vec)s::vector) FROM {table} "
            "WHERE" + ACCESS + "ORDER BY embedding <=> %(vec)s::vector, id LIMIT %(k)s",
            {
                "vec": self._vector(query),
                "tenant": principal.tenant,
                "user": principal.id,
                "groups": sorted(principal.groups),
                "k": k,
            },
        ).fetchall()
        return [Hit(doc_id=i, text=body, score=score) for i, body, score in rows]

    def close(self) -> None:
        self.conn.close()
