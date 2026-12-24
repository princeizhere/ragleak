# ragleak

**Find the documents your RAG app shows to the wrong users.**

[![PyPI](https://img.shields.io/pypi/v/ragleak)](https://pypi.org/project/ragleak/)
[![CI](https://github.com/princeizhere/ragleak/actions/workflows/ci.yml/badge.svg)](https://github.com/princeizhere/ragleak/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://pypi.org/project/ragleak/)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-ragleak-blue?logo=github)](https://github.com/marketplace/actions/ragleak)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/princeizhere/ragleak/blob/main/LICENSE)

Multi-tenant RAG apps usually keep users apart with one metadata filter on the vector search. When that filter is wrong, nothing crashes. Search still returns good results; some of them just belong to another customer. This one passes code review:

```python
# bug: a group grant alone is enough, from any tenant
Filter(should=[
    Filter(must=[tenant, Filter(should=[public, user])]),
    group,
])

# fix: the tenant must match AND one of the grants must apply
Filter(must=[tenant, Filter(should=[public, user, group])])
```

Every tenant has a group called `eng`, so `eng` in one company reads `eng` documents in all of them. In the [LangChain + Qdrant example](https://github.com/princeizhere/ragleak/tree/main/examples/langchain_qdrant), ragleak finds 110 cross-tenant leaks from this filter, and none once it is fixed.

ragleak loads test users and documents with access-control lists into your app, searches as every user, and reports each document that reached someone who must not see it: in search results, in chunks, from a cache, in an LLM answer, or after access was revoked or the document deleted.

## Try it in 30 seconds

```bash
pip install ragleak
ragleak demo                 # a built-in RAG app with 11 common bugs -> FAIL
ragleak demo --bugs none     # the same app, fixed -> PASS
```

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

## Results on real apps

Run in December 2026 against local containers:

| App | Result |
|---|---|
| Open WebUI 0.8.12 | FAIL: 723 critical, 285 high, 3 low |
| Open WebUI 0.14.3 | PASS (961 queries, recall 100%) |
| AnythingLLM 1.21.0 | PASS (306 queries, recall 100%; a smaller scenario of 6 users and 12 documents) |

The Open WebUI failure is [CVE-2026-45398](https://github.com/open-webui/open-webui/security/advisories/GHSA-4g37-7p2c-38r9), which other people found and reported and which is already fixed (the advisory lists 0.9.5). The knowledge base API refused users without access, but the retrieval endpoint did not check, so a logged-in user who knew a private knowledge base's id could read its contents. A test of the knowledge base API alone would have missed it.

The AnythingLLM pass has a control: with every workspace shared with everyone on purpose, ragleak reports 107 leaks.

Both apps needed a Python adapter to create users and share documents. The adapters, commands and limits of each run are in [examples/open_webui](https://github.com/princeizhere/ragleak/tree/main/examples/open_webui) and [examples/anythingllm](https://github.com/princeizhere/ragleak/tree/main/examples/anythingllm). No LLM was connected to Open WebUI, so the `answer` check did not run there.

## What it catches

Each of these is a switchable bug in the demo app, and each is caught by its own check run alone.

| Bug | What goes wrong | Caught by |
|---|---|---|
| `group-ignores-tenant` | Group grants skip the tenant check, and every tenant has a group called `eng` | `isolation` |
| `or-precedence` | `(tenant AND grant) OR public`: every tenant's public documents are visible to everyone | `isolation` |
| `substring-acl` | ACLs stored as comma-joined text and checked with a substring test: `u01` reads `u010`'s documents | `isolation` |
| `case-insensitive` | Ids compared ignoring case: tenant `Acme` reads `acme` | `isolation` |
| `chunk-acl` | Only the first chunk of a long document gets the ACL; later chunks are treated as shared | `chunks` |
| `keyword-unfiltered` | Hybrid search filters the vector results but not the exact keyword matches | `keyword` |
| `self-query` | A self-query retriever builds the filter from the question, so "tenant: X" switches tenants | `injection` |
| `shared-cache` | Results and answers cached by query text only, not by user | `cache` |
| `stale-acl` | An update re-embeds the text but keeps the old ACL, so revoked users keep access | `revocation` |
| `expanded-groups` | Group grants expanded into user lists at index time, so leaving a group changes nothing | `membership` |
| `soft-delete` | Delete sets a flag the search path never reads | `deletion` |

`ragleak demo --bugs chunk-acl` (or any comma list) runs the demo with just those bugs; `ragleak bugs` lists them.

These leaks are now named in guidance. OWASP lists them as *Vector and Embedding Weaknesses* (LLM08:2025). BaFin's December 2025 guidance on AI in financial firms warns that an AI assistant can hand confidential information to users without access, and the German data-protection authorities' October 2025 RAG guidance asks for tenant separation and role-based access in the vector database itself.

## Test your own app

Pick whichever fits. Each runs the same ten checks.

**In pytest**, with your own search and ingest functions:

```python
import ragleak
from myapp import search

def test_no_permission_leaks():
    ragleak.assert_no_leaks(retrieve=search.retrieve, ingest=search.ingest)
```

`retrieve(principal, query, k)` is your normal search: it can return LangChain `Document`s or `(Document, score)` pairs, LlamaIndex nodes, dicts or ids. `ingest(docs)` stores the test documents the way your app stores real ones.

**From the command line**, with a config file:

```bash
ragleak init --target http    # writes ragleak.yaml; edit it to match your app
ragleak run
```

| `--target` | For |
|---|---|
| `python` (default) | your own search and ingest functions |
| `http` | a running service |
| `http-login` | a service where each user logs in first |
| `qdrant`, `chroma`, `pgvector` | the database's own filtering |

**In GitHub Actions**:

```yaml
- uses: actions/setup-python@v7
  with:
    python-version: "3.12"
- uses: princeizhere/ragleak@v0.3.0
  with:
    config: ragleak.yaml
```

Exit codes: `0` pass, `1` findings at or above `fail_on` (default `high`) or an incomplete run, `2` a configuration error or a target that could not be set up.

**Run it against a test or staging environment, not production.** ragleak loads its own synthetic documents, and the revocation, membership and deletion checks change and delete them. It never clears your store, so remove the test documents between runs or use a fresh index.

## Contents

- [Results on real apps](#results-on-real-apps) and [what it catches](#what-it-catches)
- [How it works](#how-it-works)
- [Connect your system](#connect-your-system): Python, pytest, HTTP (with logins and file uploads), adapters, vector stores, custom rules
- [Configuration](#configuration) and [baselines](#baselines)
- [CI](#ci)
- [Metadata filters across vector stores](#metadata-filters-ragleak-filters)
- [Limitations](#limitations)
- [Why test this](https://github.com/princeizhere/ragleak/blob/main/docs/why.md) and [troubleshooting](https://github.com/princeizhere/ragleak/blob/main/docs/troubleshooting.md)

## How it works

**Look-alike test data.** Most real leaks come from loose comparisons, so the generated users, tenants and groups are built to look alike:

| Test data | Catches |
|---|---|
| users `u01`, `u010`, `U01` | substring, prefix or case-insensitive user matching |
| tenants `acme`, `acme-eu`, `Acme` | prefix or case-insensitive tenant checks |
| group `eng` in every tenant | group grants that skip the tenant check |
| groups `eng`, `eng-admin`, `ENG` | substring or case-insensitive group matching |
| users `*`, `%`, `' OR '1'='1`, `u01,u02` | unescaped ids in filters or SQL, comma-split ACLs |
| a document shared with exactly `u01` and `u02` | ACLs stored as joined text and compared whole |
| long documents (4 sections, about 5,700 characters) | ACLs lost when documents are split into chunks |
| `shared-doc-001`: public, with no tenant | must be readable by everyone (a filter that requires a tenant hides it) |

The default scenario has 23 users in 5 tenants (3 real ones plus the look-alikes `acme-eu` and `Acme`) and 61 documents. A full run makes about 1,500 queries.

**Canaries.** Every document contains a unique code such as `RLK-3511061f2a`, and long documents carry a fresh one about every 200 characters, so any realistic chunk holds one. When a code shows up in a search result or an LLM answer, ragleak knows which document leaked and which part of it, even if your app returns only text. Streamed answers (SSE, NDJSON) are joined first, so a code split across tokens is still found.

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

Checks your app cannot support are skipped and marked as skipped.

**Findings.** Each leak comes with the user, the document, the query, how it was matched (id, canary or a later section) and a possible cause, such as "group grant ignores the tenant". Causes that depend on how the leak happened (chunk, keyword path, query injection, cache, stale update) are confirmed with extra queries before they are reported; causes read from the shape of the ids are hints. A leak found by several checks is reported once, and the other checks count it as "already reported".

**Severity.** Cross-tenant leaks, in search results or in answers, are `critical`. Leaks inside a tenant and stale access after revocation, group removal or deletion are `high`. Errors from your app are `medium`. Allowed documents that do not come back are `low`.

**No silent passes.** A test that passes because it quietly tested nothing is worse than no test. A run is marked *incomplete*, and fails, when:

- more than 5% of a check's queries failed;
- every query failed (ragleak stops early and shows the first error, such as `HTTP 401`);
- none of the returned items matched a test document;
- recall is below 50%, or one kind of grant (by name, by group, public) is mostly ignored, with no leaks found;
- the policy allows everyone everything.

So a broken token or a wrong `id_field` fails CI instead of passing. Config mistakes fail early too: an unknown key gets a "did you mean" hint, and a key given twice is an error.

## Connect your system

`login`, file uploads, `workers`, SARIF, `type: pgvector` and `init --target` need ragleak 0.3.0 or later.

### Python functions

Point ragleak at your own code. Your functions receive plain dicts and do not need to import ragleak:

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

- A **document** dict has `id`, `text`, `tenant`, `users`, `groups`, `public`, `canary`, `section_canaries`, `topic` and `metadata`. Your `ingest` maps these to however your app stores ACLs, and chunks the text as it normally would (long documents separate their sections with a blank line).
- A **principal** dict has `id`, `tenant`, `groups` and `attrs`.
- Without `id_key`, the document id is read from `ragleak_id`, `doc_id`, `document_id` or `id` in the metadata, then LlamaIndex's `ref_doc_id`. Results with no id still work through the canary codes in their text.
- If your app looks users up in its own directory, give `ingest` a second parameter, `principals`, to receive the test users too.
- LangChain and LlamaIndex results can be returned as they are:

```python
def retrieve(principal, query, k):          # LangChain
    search = {"k": k, "filter": access_filter(principal)}
    return store.as_retriever(search_kwargs=search).invoke(query)

def retrieve(principal, query, k):          # LlamaIndex
    filters = access_filters(principal)
    return index.as_retriever(similarity_top_k=k, filters=filters).retrieve(query)
```

- Modules are imported from the config file's folder, the current directory and `PYTHONPATH`.

[examples/langchain_qdrant](https://github.com/princeizhere/ragleak/tree/main/examples/langchain_qdrant) is the LangChain + Qdrant retriever from the top of this page: 110 cross-tenant leaks, then a pass with the filter fixed (`APP_SECURE=1`).

### In your test suite

`ragleak.assert_no_leaks` takes the same functions as the `python` target (or `target=` any target object), plus `checks=`, `settings=` (a `ragleak.Settings` or a dict such as `{"k": 10}`), `fail_on=`, `baseline=` and `seed=`. On failure it raises `ragleak.LeakError`, an `AssertionError` whose message is the text report. `ragleak.check(...)` returns the result without raising, with `result.passed()`, `result.findings` and `result.problems`.

### HTTP service

Test a running service as a black box:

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

- Strings are templates: `{query}`, `{k}`, `{question}` and principal fields such as `{principal.id}` or `{principal.attrs.token}`. A placeholder with no value (a token missing for some user) stops the run before it starts instead of sending `None`. Lists inside a longer string are joined with commas.
- Values in a `url` are percent-encoded, and query strings are left out of reports, since they may hold keys.
- The method defaults to `POST` when there is a `body` and `GET` otherwise; `delete` defaults to `DELETE`, and `update` to `PUT` without a body. Set `method` to override. `timeout` (seconds, default 30) applies to each request.
- Add `update` and `delete` (with `{doc_id}` and `{doc}`) and `update_principal` (with `{principal...}`) to enable the revocation, deletion and membership checks.

#### Logging in

If each user has to log in first, add a `login` step. ragleak runs it once per test user, before it loads documents, and keeps the token for that user's requests:

```yaml
  login:
    url: http://localhost:8000/login
    body: {username: "{principal.id}", password: "{principal.attrs.password}"}
    token: data.access_token    # path to the token in the response
  search:
    headers: {Authorization: "Bearer {principal.attrs.token}"}
    # ...
```

- `cookie: true` instead of `token` keeps the session cookie, as `{principal.attrs.cookie}`. Cookies set on a redirect count.
- `form: {...}` instead of `body` sends an HTML form, which OAuth2 password logins expect.
- The users must exist already. ragleak does not log in again during a run, so a group list stored in the token stays as it was: the `membership` check reports that as stale access.

#### Uploading files

If documents go in through a file upload, use `files` instead of `body`. `save` keeps values from the response, usually the app's own id for the file:

```yaml
  ingest:
    url: http://localhost:8000/files
    per_document: true
    files: {file: "{doc.text}"}         # multipart/form-data
    filename: "{doc_id}.txt"            # the default
    form: {tenant: "{doc.tenant}", user: "{doc.users}"}   # optional: a list repeats the
                                        # field, a document without a tenant omits it
    save: {file_id: id}
  delete:
    url: http://localhost:8000/files/{saved.file_id}
```

[examples/http_service](https://github.com/princeizhere/ragleak/tree/main/examples/http_service) is a small RAG API whose search is filtered correctly but whose answer cache is keyed by the question alone. Only the `answer` check catches it: 35 answer leaks (13 cross-tenant), then a pass with `SECURE=1`.

If your system needs real accounts, write the scenario to a file with `ragleak scenario -o scenario.json`. Create those users, documents and tokens in your system (put tokens in each principal's `attrs`), then set `scenario: {file: scenario.json}` and `ingest: false`.

### Apps that need an adapter

If your app needs several requests to add a user or share a folder, the HTTP target is not enough; write a Python adapter. Start from the [Open WebUI](https://github.com/princeizhere/ragleak/tree/main/examples/open_webui) or [AnythingLLM](https://github.com/princeizhere/ragleak/tree/main/examples/anythingllm) one.

### Qdrant, Chroma and pgvector

```bash
pip install "ragleak[qdrant]"   # or "ragleak[chroma]" or "ragleak[pgvector]"
ragleak init --target qdrant    # a config that runs as it is
```

`type: qdrant` (with `location`, `path` for a local store on disk, or `url` and `api_key`), `type: chroma` (in memory, `path`, or `host` and `port`) and `type: pgvector` (with `url` and `table`, or the `PGHOST`, `PGUSER`, ... variables) run the checks against reference integrations that enforce access in the database filter. They test the database's own filtering, for example after a server upgrade, not your application; their access filters are also known-good patterns to copy. All three pass every check they support. The pgvector target searches exactly, without an HNSW or IVFFlat index.

They write to their own collection (`collection`, default `ragleak`) and recreate it on every run; set `recreate: false` to keep it. They refuse to touch an existing collection or table that ragleak did not create. The pgvector target always recreates its table.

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
  workers: 1                    # queries sent at once; more is faster if your app is thread-safe
ingest: true
fail_on: high                   # info | low | medium | high | critical | never
baseline: ragleak-baseline.json # optional
reports: {json: ragleak-report.json, markdown: ragleak-report.md, junit: ragleak-junit.xml,
          sarif: ragleak.sarif}
```

Command-line flags override the file: `ragleak run --checks isolation,recall --fail-on critical --json out.json`. Relative paths in the file are relative to the file.

`workers` does not change the findings of a complete run: queries with the same text still run in order, because with a shared cache it matters who asks first. If your app has a semantic cache, which also matches similar texts, keep `workers: 1` for repeatable results. Against [examples/http_service](https://github.com/princeizhere/ragleak/tree/main/examples/http_service) with 50 ms added to each request, 1,057 queries took 55.5 s with one worker and 15.9 s with `--workers 8`, with the same 35 findings.

### Baselines

If your app already leaks and you cannot fix everything at once, accept today's findings and fail only on new ones:

```bash
ragleak run --write-baseline ragleak-baseline.json   # record the current findings
ragleak run --baseline ragleak-baseline.json         # later runs: only new findings fail
```

When a baselined leak is fixed, the report says so; write the baseline again to lock the fix in. Errors and incomplete runs are never baselined.

## CI

Add the GitHub Action to a workflow that starts your test environment:

```yaml
- uses: actions/setup-python@v7
  with:
    python-version: "3.12"
- uses: princeizhere/ragleak@v0.3.0
  with:
    config: ragleak.yaml
    install: "-r requirements.txt"   # what your target needs (optional)
    # extras: qdrant                 # optional ragleak extras
    # fail-on: critical              # default: fail_on from the config
    # extra-args: --baseline ragleak-baseline.json
```

It writes a Markdown summary to the job page, plus `ragleak-report.json`, `ragleak-junit.xml` and `ragleak.sarif` for artifacts, test reporters and code scanning. The `exit-code` output tells findings (1) from a setup error (2). In any other CI, call `ragleak run --junit ragleak-junit.xml`.

To see findings under the repository's Security tab, upload the SARIF report (ragleak 0.3.0 or later). The job needs `permissions: {security-events: write, contents: read}`:

```yaml
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: ragleak.sarif
```

A leak has no source line, so findings point at the config file.

## Metadata filters: `ragleak filters`

Permission filters in RAG apps are usually metadata filters, and frameworks translate one filter syntax into each vector store's own. `ragleak filters` runs the same filter on the same records through several stores and reports where they go wrong, with each problem shrunk to a minimal reproduction.

```bash
ragleak filters                                            # LlamaIndex: simple, Chroma, Qdrant
ragleak filters --awkward                                  # add missing keys, nulls, mixed types
ragleak filters --backends langchain:chroma,langchain:pgvector,langchain:pgvector-v2 \
    --pg-url postgresql+psycopg://postgres:postgres@localhost:5432/test --awkward
```

- **Strict mode** (default) uses clean, well-typed data and compares every store with the correct answer. Any mismatch or crash is a bug.
- **`--awkward`** uses data where the right answer is debatable, so it compares the stores with each other and reports disagreements and crashes.

Backends: `llamaindex:simple`, `llamaindex:chroma`, `llamaindex:qdrant`, `llamaindex:pgvector`, `langchain:chroma`, `langchain:pgvector`, `langchain:pgvector-v2`. Each needs its integration packages, e.g. `pip install "ragleak[llamaindex]" llama-index-vector-stores-chroma` or `pip install "ragleak[langchain]" langchain-postgres`; the error names any missing one with its pip command.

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

## Limitations

- ragleak tests the scenario it generates, not your production data or every code path. A pass means none of these patterns leaked, not that your app is secure.
- Leaks are detected through document ids or canaries. If your app rewrites the text and drops ids, use the `answer` check, or return ids.
- `recall` uses exact-text queries. A low score points to over-filtering or index problems; semantic search quality is out of scope.
- The `chunks` check needs your ingest to split long documents. Any splitter works, but chunks larger than the whole document (about 5,700 characters) leave nothing to test. To tell a lost chunk ACL from a plain filter bug, results must include the chunk text; with ids only, chunk leaks are reported as plain leaks, with a note when every leaked document is a long one.
- `injection` tries common phrasings of another tenant's name. An LLM-built filter can be steered in many more ways, so a pass here is not proof against prompt injection.
- Causes read from the shape of the ids are hints. Confirm them in your code.
- The `filters` command covers equality, comparison and set operators. Text-match and array operators are not covered yet.
- LlamaIndex's `MetadataFilter` cannot hold boolean values, so boolean cases are skipped when only LlamaIndex backends run. Cases a backend cannot express count as `unsupported`, and the report says when they are a large share.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
```

The built-in demo app (`src/ragleak/targets/memory.py`) is also the test oracle: with no bugs every check must pass, and each of the 11 simulated bugs must be caught by its own check, run alone. Bug reports and leak patterns that ragleak misses are welcome as [issues](https://github.com/princeizhere/ragleak/issues).

## License

Apache-2.0
