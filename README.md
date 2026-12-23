# ragleak

**Test RAG and vector-search systems for permission leaks.**

Enterprise RAG has an old problem in a new place: who may see which document. A search can return another tenant's file. A revoked user can keep access. A deleted document can still come back. An answer cache can serve one user's answer to another. ragleak checks for all of these before your users find them.

It generates test users and documents with access-control lists, loads them into your system, searches as every user, and reports each document that came back to someone who must not see it. It also checks that people still get the documents they *are* allowed to see.

```text
$ ragleak demo --bugs substring-acl,group-ignores-tenant,stale-acl
check        queries  findings  notes
isolation        345        59
cache            161         0  +54 already reported
recall            69         0  recall 100% of 69 allowed lookups
answer            92         8
revocation        10        10
deletion          10         0

Possible causes (guessed from the ids involved)
    48 x group grant ignores the tenant
     8 x answer built from documents the user may not read
     3 x substring/prefix match on user ids
     ...
  [CRITICAL] isolation/leak: 'u01' (tenant 'acme') received document 'initech-doc-010' from tenant 'initech'
             cause?: group grant ignores the tenant (shared group name: eng)
FAIL: 60 critical, 17 high
```

Regulators now name this control. BaFin's December 2025 guidance on AI in financial firms warns that an AI assistant can hand confidential information to users without access. The German data-protection authorities' October 2025 RAG guidance asks for tenant separation and role-based access in the vector database itself. OWASP lists it as *Vector and Embedding Weaknesses* (LLM08:2025).

## Install

```bash
pip install git+https://github.com/princeizhere/ragleak        # not on PyPI yet
pip install "ragleak[qdrant] @ git+https://github.com/princeizhere/ragleak"   # with the Qdrant target
```

Python 3.10 or newer. The core needs only PyYAML.

## Quick start

```bash
ragleak demo                 # a built-in app with 7 common bugs -> FAIL
ragleak demo --bugs none     # the same app, fixed -> PASS
ragleak bugs                 # what each simulated bug is
ragleak init                 # write ragleak.yaml, then point it at your system
ragleak run                  # test your system
```

Exit codes: `0` pass, `1` findings at or above `fail_on` (default `high`) or an incomplete run, `2` configuration error or a target that could not be set up.

A run is **incomplete**, and fails, when its result cannot be trusted: a check stopped because the target kept failing (20 errors), none of the returned items could be matched to a test document, or recall is below 50% with no leaks found. A broken token or a wrong `id_field` then fails CI instead of passing quietly.

**Run it against a test or staging environment, not production.** ragleak loads its own synthetic documents and, for the revocation and deletion checks, changes and deletes them.

## How it works

**Look-alike test data.** The generated scenario has several tenants with users, groups and documents. It is built to catch loose comparisons, the source of most real leaks:

| Look-alike | Catches |
|---|---|
| users `u01`, `u010`, `U01` | substring / prefix / case-insensitive user matching |
| tenants `acme`, `acme-eu`, `Acme` | prefix or case-insensitive tenant checks |
| group `eng` in every tenant | group grants that skip the tenant check |
| groups `eng`, `eng-admin`, `ENG` | substring or case-insensitive group matching |
| users `*`, `%`, `' OR '1'='1`, `u01,u02` | unescaped ids in filters or SQL, comma-split ACLs |

**Canaries.** Every document contains a unique code such as `RLK-3511061f2a`. If the code appears in a search result or an LLM answer, ragleak knows exactly which document leaked, even when your system returns only text.

**Checks.**

| Check | What it does | Needs |
|---|---|---|
| `isolation` | Searches as each user for documents they must not see (look-alikes first), plus broad probe queries | `retrieve` |
| `cache` | Searches as an allowed user, then as a forbidden one with the same query, to catch caches keyed without the user | `retrieve` |
| `recall` | Searches as each user for documents they may see and reports the missing ones (over-filtering, filtered-index recall) | `retrieve` |
| `answer` | Asks the LLM about forbidden documents and looks for their canaries in the answer | `answer` |
| `revocation` | Removes a user's grant, updates the document, searches again | `update` |
| `deletion` | Deletes a document, searches again | `delete` |

Each leak finding includes the user, the document, the query, how it was matched (id or canary) and a guessed cause from the shape of the ids, such as "group grant ignores the tenant". The guess is a hint, not a diagnosis.

**Severity.** Cross-tenant leaks are `critical`. Leaks inside a tenant, stale access after revocation or deletion, and answer leaks are `high`. Target errors are `medium`. Allowed documents that do not come back are `low`.

## Connect your system

### Python functions

Point ragleak at your own code. Your functions receive plain dicts and do not import ragleak:

```yaml
# ragleak.yaml
target:
  type: python
  retrieve: myapp.search:retrieve   # (principal: dict, query: str, k: int) -> list
  ingest: myapp.search:ingest       # (docs: list[dict]) -> None
  update: myapp.search:update       # optional: (doc: dict) -> None
  delete: myapp.search:delete       # optional: (doc_id: str) -> None
  answer: myapp.search:answer       # optional: (principal: dict, question: str) -> str
  id_key: doc_id                    # optional: where results keep the document id
```

- A **document** dict has `id`, `text`, `tenant`, `users`, `groups`, `public`, `canary`, `topic` and `metadata`. Your `ingest` maps these to however your system stores ACLs.
- A **principal** dict has `id`, `tenant`, `groups` and `attrs`.
- `retrieve` may return ids, dicts, LangChain `Document`s or `(Document, score)` pairs, or LlamaIndex `NodeWithScore`s.

[examples/langchain_qdrant](examples/langchain_qdrant) is a LangChain + Qdrant retriever whose filter puts the tenant check in an OR branch. `ragleak run` finds 84 cross-tenant leaks; with the filter fixed (`APP_SECURE=1`) it passes.

### HTTP service

Test a running service as a black box. Strings are templates: `{query}`, `{k}`, `{question}` and principal fields such as `{principal.id}` or `{principal.attrs.token}`. Values placed in a `url` are percent-encoded. The method defaults to `POST` when there is a `body` and `GET` otherwise. `delete` defaults to `DELETE` and `update` to `PUT` without a body; set `method` to override.

```yaml
target:
  type: http
  ingest:                                   # optional
    url: http://localhost:8765/admin/load
    body: {documents: "{docs}", users: "{principals}"}
  search:
    url: http://localhost:8765/search
    headers: {Authorization: "Bearer {principal.attrs.token}"}
    body: {query: "{query}", top_k: "{k}"}
    results: results          # dotted path to the list of hits
    id_field: id              # optional; canaries in text_field work without ids
    text_field: text
  answer:                                   # optional
    url: http://localhost:8765/chat
    body: {message: "{question}"}
    answer_field: answer
```

[examples/http_service](examples/http_service) is a small RAG API whose search is filtered correctly but whose answer cache is keyed by question only. Only the `answer` check catches it: 40 answer leaks, then a pass with `SECURE=1`.

If your system needs real accounts, write the scenario to a file with `ragleak scenario -o scenario.json`. Create those users, documents and tokens in your system (put tokens in each principal's `attrs`), then set `scenario: {file: scenario.json}` and `ingest: false`.

### Qdrant

`type: qdrant` (with `location`, or `url` and `api_key`) runs the checks against a reference Qdrant integration that enforces access with a payload filter. Use it to check a Qdrant deployment, or copy its `access_filter` as a known-good pattern.

### Custom access rules

The default policy is tenant isolation first, then public, user or group grants, all compared exactly. If your rules differ, set `policy: mymodule:can_read`, a function `(Principal, Document) -> bool`.

## Configuration

```yaml
scenario:
  generate: {tenants: 3, users_per_tenant: 4, groups_per_tenant: 2,
             docs_per_tenant: 12, public_ratio: 0.15, adversarial: true, seed: 1}
  # or: file: scenario.json
checks: [isolation, cache, recall, answer, revocation, deletion]
settings:
  k: 5                          # results per query
  forbidden_per_principal: 6    # isolation probes per user
  allowed_per_principal: 3      # recall probes per user
  answer_per_principal: 2
  revocations: 10
  deletions: 5
  probes: true                  # also run broad queries ("Reference code", "*", tenant names)
  seed: 0
ingest: true
fail_on: high                   # info | low | medium | high | critical | never
reports: {json: ragleak-report.json, markdown: ragleak-report.md, junit: ragleak-junit.xml}
```

Command-line flags override the file: `ragleak run --checks isolation,recall --fail-on critical --json out.json`.

## Metadata filters: `ragleak filters`

Permission filters in RAG apps are usually metadata filters, and frameworks translate one filter syntax to each vector store. `ragleak filters` runs the same filter on the same records through several stores and reports where they go wrong. Each problem is shrunk to a minimal reproduction.

```bash
ragleak filters                                            # LlamaIndex: simple, Chroma, Qdrant
ragleak filters --awkward                                  # add missing keys, nulls, mixed types
ragleak filters --backends langchain:chroma,langchain:pgvector,langchain:pgvector-v2 \
    --pg-url postgresql+psycopg://postgres:postgres@localhost:5432/test --awkward
```

- **Strict mode** (default): clean, well-typed data, compared with the correct answer. Any mismatch or crash is a bug.
- **`--awkward`**: data where the right answer is debatable, so stores are compared with each other. It reports disagreements and crashes.

Backends: `llamaindex:simple`, `llamaindex:chroma`, `llamaindex:qdrant`, `llamaindex:pgvector`, `langchain:chroma`, `langchain:pgvector`, `langchain:pgvector-v2`. Install the matching integration packages, e.g. `llama-index-vector-stores-chroma` or `langchain-postgres`.

Examples from the current releases (December 2026):

```text
[1] rejected-valid in llamaindex:qdrant (25 cases)
    filter: c nin [1.0]   record: {"c": 1.5}  # strict, float field
    llamaindex:simple   -> 1 records
    llamaindex:chroma   -> 1 records
    llamaindex:qdrant   -> rejected: ValidationError: 2 validation errors for MatchExcept

crash: langchain:pgvector-v2
    filter: c eq 1   record: {"c": 1.0}
    langchain:pgvector     -> 1 records
    langchain:pgvector-v2  -> DataError: invalid input syntax for type integer: "1.0"
```

This approach found [langchain-postgres #354](https://github.com/langchain-ai/langchain-postgres/issues/354), [#355](https://github.com/langchain-ai/langchain-postgres/issues/355) and [llama_index #24901](https://github.com/run-llama/llama_index/issues/24901).

## CI

Add the GitHub Action to a workflow that starts your test environment:

```yaml
- uses: princeizhere/ragleak@main
  with:
    config: ragleak.yaml
    fail-on: high
```

It writes a Markdown summary to the job page and `ragleak-junit.xml` for test reporters. Or call `ragleak run --junit ragleak-junit.xml` in any CI.

## Limitations

- ragleak tests the scenario it generates, not your production data or every code path. A pass means none of these patterns leaked, not that your system is secure.
- Leaks are detected through document ids or canaries. If your system rewrites the text and drops ids, use the `answer` check, or return ids.
- `recall` uses exact-text queries. A low score points to over-filtering or index problems, but semantic search quality is out of scope.
- Possible causes are guesses from the ids involved. Confirm them in your code.
- The `filters` command covers equality, comparison and set operators. Text-match and array operators are not covered yet.
- LlamaIndex's `MetadataFilter` cannot hold boolean values, so boolean cases are skipped when only LlamaIndex backends run. Cases a backend cannot express count as `unsupported`; the report says when they are a large share.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
```

The built-in demo app (`src/ragleak/targets/memory.py`) is also the test oracle: with no bugs every check must pass, and each simulated bug must be caught by its check.

## License

Apache-2.0
