# Changelog

## 0.1.0 (unreleased)

First version.

- Scenario generator with look-alike tenants, users and groups, and a unique canary per document.
- Checks: isolation, cache, recall, answer, revocation and deletion.
- Targets: Python functions, HTTP services, a reference Qdrant integration, and an in-memory demo app with seven switchable bugs.
- Reports: console, JSON, Markdown and JUnit XML. Exit code 1 when findings reach `fail_on`.
- `ragleak filters`: strict (reference) and awkward (differential) testing of metadata filters through LlamaIndex and LangChain vector stores, with shrinking and grouping.
- GitHub Action and CI workflow.
