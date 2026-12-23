# Changelog

## 0.2.0 (unreleased)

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
