# HTTP service example

`server.py` is a small RAG API (standard library only). Search is access-filtered correctly, but the answer cache is keyed by the question alone, so an answer generated for one user is served to the next user who asks the same thing.

```bash
cd examples/http_service
python server.py &           # http://127.0.0.1:8765
ragleak run                  # FAIL: 35 answer leaks (13 critical); the search checks pass
kill %1
SECURE=1 python server.py &  # cache keyed by user and question
ragleak run                  # PASS
```

The service trusts an `X-User-Id` header, as it would behind an auth gateway. `ragleak.yaml` loads ragleak's users and documents through `/admin/load` and sends that header on every request.
