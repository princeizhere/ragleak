# LangChain + Qdrant example

`app.py` is a multi-tenant retriever. Its Qdrant filter puts the tenant check in an OR branch, so a document shared with group `eng` in one tenant is visible to every tenant's `eng` group.

```bash
pip install "ragleak[qdrant]" langchain-qdrant
cd examples/langchain_qdrant
ragleak run                  # FAIL: 110 critical (group grant ignores the tenant)
APP_SECURE=1 ragleak run     # PASS: the tenant check is in `must`
```

`ragleak.yaml` points ragleak at `app:retrieve` and `app:ingest`. `ingest` receives ragleak's test documents as dicts and stores the ACL fields in each document's metadata, as a real app would.
