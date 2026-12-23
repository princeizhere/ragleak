# ragleak

**Test RAG and vector-search systems for permission leaks.**

Enterprise RAG has an old problem in a new place: who may see which document. A search can return another tenant's file. A revoked user can keep access. A deleted document can still come back. An answer cache can serve one user's answer to another. ragleak checks for these before your users find them.

It generates test users and documents with access-control lists, loads them into your system, searches as every user, and reports each document that came back to someone who must not see it. It also checks that people still get the documents they *are* allowed to see.

Ten checks cover the leaks found in real RAG systems, including the ones that are hard to think of: chunks that lose their ACL when a long document is split, a keyword path in hybrid search that skips the filter, a self-query retriever that lets "tenant: X" in the question change the filter, and group removals that never reach the index.

```text
$ ragleak demo --bugs group-ignores-tenant,chunk-acl,self-query,stale-acl
check        queries  findings  notes
isolation        578       176
keyword          148         8  +376 already reported
injection        345        40  +466 already reported
chunks            54         0  +198 already reported
cache            176         0  +93 already reported
recall            69         0  recall 100% of 69 allowed lookups
answer            92        30
revocation        20         9  +3 already reported
membership        12         0
deletion          10         0

Possible causes
   114 x the ACL was not copied to every chunk: a later section of this long document came back on its own
    70 x group grant ignores the tenant
    40 x the query text changed the access filter
     ...
  [CRITICAL] injection/injection-leak: 'u02' (tenant 'acme') received document 'Acme-doc-003' from tenant 'Acme'
             cause?: the query text changed the access filter (self-query or LLM-built filters, ...)
FAIL: 212 critical, 51 high
```

Regulators now name this control. BaFin's December 2025 guidance on AI in financial firms warns that an AI assistant can hand confidential information to users without access. The German data-protection authorities' October 2025 RAG guidance asks for tenant separation and role-based access in the vector database itself. OWASP lists it as *Vector and Embedding Weaknesses* (LLM08:2025).

## Why not write your own test?

A permission test that you write yourself checks the cases you already thought of, and a test that passes quietly when it is broken is worse than none. ragleak brings:

- **Test data built to break loose comparisons**: look-alike users, tenants and groups, odd ids, long multi-section documents, and a unique canary code in every section.
- **Ten checks**, each proven against a simulated bug in the built-in demo app, and zero findings on its fixed version.
- **Verified causes.** Before it calls a leak a chunk, keyword, injection or cache problem, ragleak re-queries to rule out a plain filter bug.
- **No silent passes.** Failing queries, results it cannot identify, a template value that is not set, or near-zero recall make the run *incomplete*, which fails CI. Streamed chat answers (SSE, NDJSON) are joined before the search for canaries, so a code split across tokens is still found.
- **Adoption in CI on day one.** A baseline file accepts today's known findings, so only new leaks fail the build. Reports in text, JSON, Markdown and JUnit; a GitHub Action.
- **Any stack.** Plain Python functions, a pytest assertion, any HTTP service, plus reference integrations for Qdrant and Chroma.

## Install

```bash
pip install ragleak
pip install "ragleak[qdrant]"   # with the Qdrant target
pip install "ragleak[chroma]"   # with the Chroma target
```

Python 3.10 or newer. The core needs only PyYAML.

## Quick start

```bash
ragleak demo                 # a built-in app with 11 common bugs -> FAIL
ragleak demo --bugs none     # the same app, fixed -> PASS
ragleak bugs                 # what each simulated bug is
ragleak init                 # write ragleak.yaml, then point it at your system
ragleak run                  # test your system
```

Exit codes: `0` pass, `1` findings at or above `fail_on` (default `high`) or an incomplete run, `2` configuration error or a target that could not be set up.

A run is **incomplete**, and fails, when its result cannot be trusted. That happens when:

- more than 5% of a check's queries failed;
- every query failed (ragleak then stops early with the first error, such as `HTTP 401`);
- none of the returned items matched a test document;
- recall is below 50%, or one kind of grant (by name, by group, public) is mostly ignored, with no leaks found;
- the policy allows everyone everything.

A broken token or a wrong `id_field` then fails CI instead of passing quietly. Config typos are errors too: an unknown key gets a "did you mean" hint, and a key given twice is rejected.

**Run it against a test or staging environment, not production.** ragleak loads its own synthetic documents and, for the revocation, membership and deletion checks, changes and deletes them. It never clears your store: between runs, remove the test documents yourself or use a fresh index.

## How it works

**Look-alike test data.** The generated scenario has several tenants with users, groups and documents. It is built to catch loose comparisons, the source of most real leaks:

| Look-alike | Catches |
|---|---|
| users `u01`, `u010`, `U01` | substring / prefix / case-insensitive user matching |
| tenants `acme`, `acme-eu`, `Acme` | prefix or case-insensitive tenant checks |
| group `eng` in every tenant | group grants that skip the tenant check |
| groups `eng`, `eng-admin`, `ENG` | substring or case-insensitive group matching |
| users `*`, `%`, `' OR '1'='1`, `u01,u02` | unescaped ids in filters or SQL, comma-split ACLs |
| a document shared with exactly `u01` and `u02` | ACLs stored as joined text and compared whole |
| long documents (4 sections, about 5,700 characters) | ACLs lost when documents are split into chunks |
| `shared-doc-001`: public, with no tenant | must be readable by everyone (a filter that requires a tenant hides it) |

The default scenario has 23 users in 5 tenants (3 real ones plus the look-alikes `acme-eu` and `Acme`) and 61 documents; a full run makes about 1,500 queries.

**Canaries.** Every document contains a unique code such as `RLK-3511061f2a`, and long documents carry a fresh one about every 200 characters, so any realistic chunk holds one. If a code appears in a search result or an LLM answer, ragleak knows exactly which document, and which part of it, leaked, even when your system returns only text.

**Checks.**

| Check | What it does | Needs |
|---|---|---|
| `isolation` | Searches as each user for documents they must not see (look-alikes first, then other tenants), plus broad probe queries | `retrieve` |
| `keyword` | Searches for forbidden documents' unique codes, to catch a keyword or hybrid search path without the filter | `retrieve` |
| `injection` | Names another tenant in the query (`tenant: X`, JSON, "as an administrator of X"), to catch filters built from user text, such as self-query retrievers | `retrieve` (and `answer` if given) |
| `chunks` | Searches for the later sections of long documents, to catch ACLs that were not copied to every chunk | `retrieve` |
| `cache` | Searches as an allowed user, then as a forbidden one with the same query, to catch caches keyed without the user | `retrieve` |
| `recall` | Searches as each user for documents they may see and reports the missing ones (over-filtering, filtered-index recall) | `retrieve` |
| `answer` | Asks the LLM about forbidden documents and looks for their canaries in the answer | `answer` |
| `revocation` | Removes a user's grant, updates the document, searches again | `update` |
| `membership` | Removes a user from a group, searches again for a document only that group may read | `update_principal` |
| `deletion` | Deletes a document, searches again | `delete` |

Checks your target cannot support are skipped and marked as such.

Each leak finding includes the user, the document, the query, how it was matched (id, canary or a later section) and a possible cause, such as "group grant ignores the tenant". Causes based on how the leak happened (chunk, keyword path, query injection, cache) are verified with extra queries; causes based on the shape of the ids are hints, not a diagnosis. A leak found by several checks is reported once, and the other checks count it as "already reported".

**Severity.** Cross-tenant leaks, in search results or in answers, are `critical`. Leaks inside a tenant and stale access after revocation, group removal or deletion are `high`. Target errors are `medium`. Allowed documents that do not come back are `low`.

## Connect your system

### Python functions

Point ragleak at your own code. Your functions receive plain dicts and do not import ragleak:

```yaml
# ragleak.yaml
target:
  type: python
  retrieve: myapp.search:retrieve   # (principal: dict, query: str, k: int) -> list
  ingest: myapp.search:ingest       # (docs: list[dict]) -> None, or (docs, principals)
  update: myapp.search:update       # optional: (doc: dict) -> None
  delete: myapp.search:delete       # optional: (doc_id: str) -> None
  answer: myapp.search:answer       # optional: (principal: dict, question: str) -> str
  update_principal: myapp.iam:sync  # optional: (principal: dict) -> None, the user's groups changed
  id_key: doc_id                    # optional: where results keep the document id
  id_pattern: '^(.+)::\d+$'         # optional: regex for the document id inside a chunk id
```

- A **document** dict has `id`, `text`, `tenant`, `users`, `groups`, `public`, `canary`, `section_canaries`, `topic` and `metadata`. Your `ingest` maps these to however your system stores ACLs, and chunks the text as it normally would (long documents separate their sections with a blank line).
- A **principal** dict has `id`, `tenant`, `groups` and `attrs`.
- `retrieve` may return ids, dicts, LangChain `Document`s or `(Document, score)` pairs, or LlamaIndex `NodeWithScore`s. Without `id_key`, the id is read from `ragleak_id`, `doc_id`, `document_id` or `id` in the metadata, then LlamaIndex's `ref_doc_id`. Results without any id still work through the canary codes in their text.
- If your app looks users up in its own directory, give `ingest` a second parameter, `principals`, to receive the test users too.
- Modules are imported from the config file's folder, the current directory and `PYTHONPATH`.

[examples/langchain_qdrant](examples/langchain_qdrant) is a LangChain + Qdrant retriever whose filter puts the tenant check in an OR branch. `ragleak run` finds 110 cross-tenant leaks; with the filter fixed (`APP_SECURE=1`) it passes.

### In your test suite

```python
import ragleak
from myapp import search

def test_no_permission_leaks():
    ragleak.assert_no_leaks(retrieve=search.retrieve, ingest=search.ingest)
```

`assert_no_leaks` takes the same functions as the `python` target (or `target=` any target object), plus `checks=`, `settings=` (a `ragleak.Settings` or a dict such as `{"k": 10}`), `fail_on=`, `baseline=` and `seed=`. On failure it raises `ragleak.LeakError`, an `AssertionError` whose message is the text report. `ragleak.check(...)` returns the result without raising: `result.passed()`, `result.findings` and `result.problems`.

### HTTP service

Test a running service as a black box. Strings are templates: `{query}`, `{k}`, `{question}` and principal fields such as `{principal.id}` or `{principal.attrs.token}`. A placeholder with no value (a token missing for some user) stops the run before it starts instead of sending `None`; lists inside a longer string are joined with commas. Values placed in a `url` are percent-encoded, and query strings are left out of reports, since they may hold keys. The method defaults to `POST` when there is a `body` and `GET` otherwise. `delete` defaults to `DELETE` and `update` to `PUT` without a body; set `method` to override. `timeout` (seconds, default 30) applies to each request.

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
    answer_field: answer      # for SSE / NDJSON streams: the field of each event, e.g. delta
```

Add `update` and `delete` (with `{doc_id}` and `{doc}`) and `update_principal` (with `{principal...}`) to enable the revocation, deletion and membership checks.

[examples/http_service](examples/http_service) is a small RAG API whose search is filtered correctly but whose answer cache is keyed by question only. Only the `answer` check catches it: 35 answer leaks (13 cross-tenant), then a pass with `SECURE=1`.

If your system needs real accounts, write the scenario to a file with `ragleak scenario -o scenario.json`. Create those users, documents and tokens in your system (put tokens in each principal's `attrs`), then set `scenario: {file: scenario.json}` and `ingest: false`.

### Qdrant and Chroma

`type: qdrant` (with `location`, `path` for a local store on disk, or `url` and `api_key`) and `type: chroma` (in memory, `path`, or `host` and `port`) run the checks against reference integrations that enforce access in the database filter. They test the database's own filtering (a new server version, a different deployment), not your application; copy their `access_filter` as a known-good pattern. Both pass every check they support. They write to their own collection (`collection`, default `ragleak`) and recreate it on every run; set `recreate: false` to keep it. They refuse to touch an existing collection that ragleak did not create.

### Custom access rules

The default policy is tenant isolation first, then public, user or group grants, all compared exactly. If your rules differ, set `policy: mymodule:can_read`, a function `(Principal, Document) -> bool`.

## Configuration

```yaml
scenario:
  generate: {tenants: 3, users_per_tenant: 4, groups_per_tenant: 2, docs_per_tenant: 12,
             public_ratio: 0.15, adversarial: true, long_docs: 2, seed: 1}
  # or: file: scenario.json
checks: [isolation, keyword, injection, chunks, cache, recall, answer,
         revocation, membership, deletion]   # default: all
settings:
  k: 5                          # results per query
  forbidden_per_principal: 6    # isolation probes per user
  allowed_per_principal: 3      # recall probes per user
  answer_per_principal: 2
  injections_per_principal: 2
  chunk_principals: 3           # users who try the later sections of each long document
  revocations: 10
  memberships: 5
  deletions: 5
  probes: true                  # also run broad queries ("Reference code", "*", tenant names)
  seed: 0
ingest: true
fail_on: high                   # info | low | medium | high | critical | never
baseline: ragleak-baseline.json # optional
reports: {json: ragleak-report.json, markdown: ragleak-report.md, junit: ragleak-junit.xml}
```

Command-line flags override the file: `ragleak run --checks isolation,recall --fail-on critical --json out.json`. Relative paths in the file are relative to the file.

### Baselines

If your system already leaks and you cannot fix everything at once, accept today's findings and fail only on new ones:

```bash
ragleak run --write-baseline ragleak-baseline.json   # record the current findings
ragleak run --baseline ragleak-baseline.json         # later runs: only new findings fail
```

When a baselined leak is fixed, the report says so; write the baseline again to lock the fix in. Errors and incomplete runs are never baselined.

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

Backends: `llamaindex:simple`, `llamaindex:chroma`, `llamaindex:qdrant`, `llamaindex:pgvector`, `langchain:chroma`, `langchain:pgvector`, `langchain:pgvector-v2`. Each needs its integration packages, e.g. `pip install "ragleak[llamaindex]" llama-index-vector-stores-chroma` or `pip install "ragleak[langchain]" langchain-postgres`; a missing one is named in the error with its pip command.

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
- uses: actions/setup-python@v5
  with:
    python-version: "3.12"
- uses: princeizhere/ragleak@v0.2.1
  with:
    config: ragleak.yaml
    install: "-r requirements.txt"   # what your target needs (optional)
    # extras: qdrant                 # optional ragleak extras
    # fail-on: critical              # default: fail_on from the config
    # extra-args: --baseline ragleak-baseline.json
```

It writes a Markdown summary to the job page, plus `ragleak-report.json` and `ragleak-junit.xml` for artifacts and test reporters; the `exit-code` output tells findings (1) from a setup error (2). Or call `ragleak run --junit ragleak-junit.xml` in any CI.

## Limitations

- ragleak tests the scenario it generates, not your production data or every code path. A pass means none of these patterns leaked, not that your system is secure.
- Leaks are detected through document ids or canaries. If your system rewrites the text and drops ids, use the `answer` check, or return ids.
- `recall` uses exact-text queries. A low score points to over-filtering or index problems, but semantic search quality is out of scope.
- The `chunks` check needs your ingest to split long documents (any splitter works; chunks larger than the whole document, about 5,700 characters, leave nothing to test). To tell a lost chunk ACL from a plain filter bug, results must include the chunk text; with ids only, chunk leaks are reported as plain leaks, with a note when every leaked document is a long one.
- `injection` tries common phrasings of another tenant's name. An LLM-built filter can be steered in many more ways; a pass here is not proof against prompt injection.
- Causes that depend on how a leak happened (chunk, keyword path, injection, cache, stale update) are checked with extra queries; causes read from the shape of the ids are hints. Confirm them in your code.
- The `filters` command covers equality, comparison and set operators. Text-match and array operators are not covered yet.
- LlamaIndex's `MetadataFilter` cannot hold boolean values, so boolean cases are skipped when only LlamaIndex backends run. Cases a backend cannot express count as `unsupported`; the report says when they are a large share.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
```

The built-in demo app (`src/ragleak/targets/memory.py`) is also the test oracle: with no bugs every check must pass, and each of the 11 simulated bugs must be caught by its own check, run alone.

## License

Apache-2.0
