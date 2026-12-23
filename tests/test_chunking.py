"""A small chunking RAG, built the way LangChain apps usually are: a
fixed-size splitter, the document id in each chunk's metadata, and
(Document, score) results. It checks that ragleak finds and labels chunk
problems correctly when chunks do not line up with the scenario's sections."""

from collections import Counter
from types import SimpleNamespace

import pytest

from ragleak.checks import Settings
from ragleak.embed import HashEmbedder, cosine
from ragleak.model import Document, Principal
from ragleak.policy import default_policy
from ragleak.runner import run
from ragleak.scenario import generate
from ragleak.targets import PythonTarget


class ChunkingRag:
    def __init__(self, size=500, bug=None):
        self.size, self.bug = size, bug
        self.embed = HashEmbedder(256)
        self.chunks = {}  # (doc_id, n) -> (doc, text, vector, acl_doc)

    def _split(self, text):
        return [text[i : i + self.size] for i in range(0, len(text), self.size)]

    def ingest(self, docs):
        for d in docs:
            self._store(Document.from_dict(d))

    def _store(self, doc):
        for n, text in enumerate(self._split(doc.text)):
            acl = doc
            if self.bug == "first-chunk-acl" and n > 0:
                acl = Document(id=doc.id, text="", tenant=None, public=True)
            self.chunks[(doc.id, n)] = (doc, text, self.embed(text), acl)

    def update(self, d):
        doc = Document.from_dict(d)
        if self.bug == "update-first-chunk":  # replaces only chunk 0
            old = self.chunks[(doc.id, 0)]
            self.chunks[(doc.id, 0)] = (doc, old[1], old[2], doc)
            return
        self.delete(doc.id)
        self._store(doc)

    def delete(self, doc_id):
        keys = [k for k in self.chunks if k[0] == doc_id]
        if self.bug == "delete-first-chunk":
            keys = keys[:1]
        for k in keys:
            del self.chunks[k]

    def retrieve(self, p, query, k):
        principal = Principal.from_dict(p)
        if self.bug == "no-filter":
            allowed = list(self.chunks.values())
        else:
            allowed = [c for c in self.chunks.values() if default_policy(principal, c[3])]
        q = self.embed(query)
        scored = sorted(allowed, key=lambda c: -cosine(q, c[2]))[:k]
        return [
            (SimpleNamespace(page_content=c[1], metadata={"doc_id": c[0].id}), cosine(q, c[2]))
            for c in scored
        ]


def _run(rag, checks=None, **settings):
    target = PythonTarget(
        retrieve=rag.retrieve, ingest=rag.ingest, update=rag.update, delete=rag.delete
    )
    return run(target, generate(seed=1), settings=Settings(seed=1, **settings), checks=checks)


def _kinds(result):
    return Counter(f.kind for f in result.findings)


@pytest.mark.parametrize("size", [500, 1000])
def test_secure_chunking_rag_is_clean(size):
    result = _run(ChunkingRag(size))
    assert not result.findings and not result.problems


@pytest.mark.parametrize("size", [500, 1000])
def test_acl_only_on_the_first_chunk_is_a_chunk_leak(size):
    kinds = _kinds(_run(ChunkingRag(size, "first-chunk-acl")))
    assert kinds["chunk-leak"] > 50
    assert kinds["leak"] == 0


def test_no_filter_at_all_is_not_called_a_chunk_problem():
    kinds = _kinds(_run(ChunkingRag(500, "no-filter"), checks=["isolation", "keyword", "chunks"]))
    assert kinds["leak"] > 50
    assert kinds["chunk-leak"] == 0


@pytest.mark.parametrize(
    ("bug", "kind"),
    [("delete-first-chunk", "stale-after-delete"), ("update-first-chunk", "stale-after-revoke")],
)
def test_later_chunks_left_behind_are_stale(bug, kind):
    result = _run(
        ChunkingRag(500, bug), checks=["revocation", "deletion"], deletions=60, revocations=60
    )
    assert _kinds(result)[kind] > 0


def test_chroma_documents_with_an_empty_tenant_stay_in_it():
    pytest.importorskip("chromadb")
    from ragleak.targets.chroma_target import ChromaTarget

    target = ChromaTarget(collection="ragleak-empty-tenant")
    target.ingest(
        [
            Document(id="empty", text="x RLK-1111111111", tenant="", public=True),
            Document(id="none", text="x RLK-2222222222", tenant=None, public=True),
        ]
    )
    for tenant in (None, "acme"):
        hits = target.retrieve(Principal(id="u", tenant=tenant), "x", 5)
        assert {h.doc_id for h in hits} == {"none"}
    hits = target.retrieve(Principal(id="u", tenant=""), "x", 5)
    assert {h.doc_id for h in hits} == {"empty", "none"}
