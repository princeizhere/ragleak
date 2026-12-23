# Changelog

## Unreleased

New:

- HTTP target: a `login` step that logs in each test user and keeps the token or session cookie; `form` bodies; file uploads with `files`, and `save` to keep the app's file id for `update` and `delete`.
- `workers` setting and `--workers`: send queries in parallel. Queries with the same text stay in order, so the findings of a complete run do not change (a semantic cache is the exception).
- `type: pgvector`, a reference target that filters in the `WHERE` clause.
- SARIF reports (`--sarif`, `reports.sarif`) for GitHub code scanning; the Action writes `ragleak.sarif`.
- `ragleak init --target http|http-login|qdrant|chroma|pgvector`.
- Examples for Open WebUI and AnythingLLM; docs on why to test this, and troubleshooting.

Changed:

- The `injection` check numbers its queries differently. An app that already leaks may show slightly different counts for that check (the full demo: 24 instead of 22).

## 0.2.1

Fixes from testing ragleak against real LangChain and LlamaIndex apps, a hostile HTTP service and broken configs.

Wrong or missed findings:

- Plain filter bugs were sometimes labelled chunk, keyword or injection leaks when a splitter cut the first section into several chunks. The plain-leak check now searches the start of the document.
- `cache-leak` is reported only for documents the warm user actually received and that an uncached search does not return.
- A revocation is not reported as stale when someone who never had access also gets the document; that is reported as a plain leak. When a tenant has no such user to compare with, the finding says so.
- Revocation and deletion samples always include a long document, so deletes and updates that miss chunks are caught every time.
- The scenario includes a document shared with exactly `u01` and `u02`, for ACLs stored as joined text.
- Streamed answers (SSE, NDJSON) are joined before the search for canaries. A leak split across tokens was missed.
- Leaks through the answer path are told apart from injection leaks; the "later chunk" cause on answer leaks is verified.
- Results depended on Python's hash seed (revocation picked users from a set), so baselines could flake in CI.
- Better causes: "a tenant match alone grants access" for same-tenant leaks with no grant, and run-wide corrections of look-alike tenant and special-character guesses.

No silent passes:

- More than 5% failed queries in a check makes the run incomplete. When every query fails, ragleak stops early with one problem and the first error.
- Low recall for one kind of grant (by name, by group, public), a policy that allows everything, and only-empty answers are problems.
- HTTP: a template value that is not set (`{principal.attrs.token}`) stops the run before it starts instead of sending `None`; unknown placeholders and keys are config errors; a missing `results` path or a non-JSON response is a clear error.
- JUnit reports a failure for every incomplete run. `fail_on: never` still shows INCOMPLETE.
- Notes when the chunks check could not see chunks, when every leaked document is a long one, and when `answer_field` was not in the response.

Safety and robustness:

- The Qdrant and Chroma targets refuse to recreate an existing collection that ragleak did not create.
- Query strings are left out of reports (they may hold keys). Control characters are stripped from every report; Markdown escapes HTML.
- Config: unknown keys get a "did you mean"; duplicate keys, wrong types and quoted booleans are errors; the baseline file is read before the run.
- Exit code 2 (not a traceback) for target setup failures, a raising policy, unwritable report or baseline paths; the result is printed before reports are written. Ctrl-C exits 130. Output folders are created.
- The GitHub Action passes inputs through the environment, takes `extras` and `install`, uses `fail_on` from the config unless `fail-on` is set, and has an `exit-code` output.

New:

- Python target: `ingest(docs, principals)`, LlamaIndex `ref_doc_id`, and `id_pattern` for chunk ids.
- Python API: `settings=` takes a dict; `ragleak.Settings`; `result.passed()`; arguments are checked before the run.
- `ragleak scenario --groups --long-docs`; help text for every option; the demo says when the selected checks cannot catch a selected bug.
- Text report: findings sampled across every kind, identical errors grouped; Markdown lists up to 10 rows per kind.

## 0.2.0

New leak classes:

- `keyword` check: searches for forbidden documents' unique codes, to catch a keyword or hybrid search path that skips the access filter.
- `injection` check: names another tenant in the query (`tenant: X`, JSON, "as an administrator of X"), to catch self-query retrievers and other filters built from user text. Also asks `answer` when available.
- `chunks` check and long documents in the scenario (four sections, one canary each), to catch ACLs that are not copied to every chunk.
- `membership` check and the optional `update_principal` hook (Python, HTTP and custom targets), to catch group removals that do not reach the index.
- The demo app chunks long documents, runs a hybrid search and has four new bugs: `chunk-acl`, `keyword-unfiltered`, `self-query`, `expanded-groups`.

Trust and adoption:

- Causes that depend on how a leak happened (chunk, keyword path, injection, cache) are verified with extra queries before they are reported.
- A leak found by several checks is reported once; other checks count it as "already reported".
- Baselines: `ragleak run --write-baseline` / `--baseline` (or `baseline:` in the config) accept known findings so only new ones fail.
- Python API: `ragleak.check(...)` and `ragleak.assert_no_leaks(...)` for use in a test suite.
- Reference Chroma target (`type: chroma`, `pip install "ragleak[chroma]"`).
- Release workflow for PyPI trusted publishing.

## 0.1.0

First version.

- Scenario generator with look-alike tenants, users and groups, and a unique canary per document.
- Checks: isolation, cache, recall, answer, revocation and deletion.
- Targets: Python functions, HTTP services, a reference Qdrant integration, and an in-memory demo app with seven switchable bugs.
- Reports: console, JSON, Markdown and JUnit XML. Exit code 1 when findings reach `fail_on`; incomplete runs (a target that keeps failing, results that match no test document, very low recall) fail too.
- `ragleak filters`: strict (reference) and awkward (differential) testing of metadata filters through LlamaIndex and LangChain vector stores, with shrinking and grouping.
- GitHub Action and CI workflow.
