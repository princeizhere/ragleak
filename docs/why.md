# Why test RAG permissions

A RAG app copies documents out of systems that enforce access (a wiki, a drive, a ticket tracker) into an index that does not. From then on, the only thing between a user and someone else's document is a filter your team wrote. When the filter is wrong, no error is raised: the search works, and the answer reads well.

**Unit tests tend to miss it.** The usual test has two users with unrelated names, one document each, and one query. Against the app in `ragleak demo`, a test like that misses 10 of the 11 bugs (it catches `keyword-unfiltered`), because most of them need a user called `u01` next to `u010`, a group name shared by two tenants, a document long enough to be split, or an update after indexing.

**The filter is only one of the paths.** Access also breaks in the keyword half of hybrid search, in a cache keyed by the question, in chunks that lost their document's ACL, and in copies left behind by an update or a delete.

**A real case.** Open WebUI versions before 0.9.5 are listed as affected by [CVE-2026-45398](https://github.com/open-webui/open-webui/security/advisories/GHSA-4g37-7p2c-38r9). Its knowledge API refused users who had no access to a knowledge base, but the search endpoint did not check. A test of the knowledge API alone passes. [examples/open_webui](../examples/open_webui) runs ragleak against an affected version and a fixed one.

**Guidance now names it.** OWASP's Top 10 for LLM applications lists it under [LLM08:2025 Vector and Embedding Weaknesses](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/).

A pass from ragleak means that none of these patterns leaked in the test data. It does not prove that an app is secure.
