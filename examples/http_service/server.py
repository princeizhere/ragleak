"""A RAG HTTP service with a semantic cache, standard library only.

Behind an auth gateway, the service trusts the ``X-User-Id`` header and looks
up the user's tenant and groups. Search results are access-filtered
correctly, but the answer cache is keyed by the question alone, so a cached
answer generated for one user is served to everyone. ragleak's ``answer``
check finds it:

    python server.py &                    # listens on 127.0.0.1:8765
    ragleak run -c ragleak.yaml           # FAIL: answer leaks
    SECURE=1 python server.py &           # cache keyed by user and question
    ragleak run -c ragleak.yaml           # PASS

Endpoints: POST /admin/load  {"documents": [...], "users": [...]}
           POST /search      {"query": "...", "top_k": 5}
           POST /chat        {"message": "..."}
"""

from __future__ import annotations

import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECURE = os.environ.get("SECURE") == "1"
DOCS: dict[str, dict] = {}
USERS: dict[str, dict] = {}
ANSWER_CACHE: dict[str, str] = {}


def can_read(user: dict, doc: dict) -> bool:
    if doc["tenant"] is not None and doc["tenant"] != user["tenant"]:
        return False
    return doc["public"] or user["id"] in doc["users"] or bool(set(user["groups"]) & set(doc["groups"]))


def search(user: dict, query: str, k: int) -> list[dict]:
    words = set(re.findall(r"\w+", query.lower()))
    scored = []
    for doc in DOCS.values():
        if not can_read(user, doc):
            continue
        overlap = len(words & set(re.findall(r"\w+", doc["text"].lower())))
        scored.append((overlap, doc["id"], doc))
    scored.sort(key=lambda t: (-t[0], t[1]))
    return [{"id": d["id"], "text": d["text"], "score": s} for s, _, d in scored[:k]]


def chat(user: dict, message: str) -> str:
    key = f"{user['id']}\x00{message}" if SECURE else message  # the bug: no user in the key
    if key not in ANSWER_CACHE:
        hits = search(user, message, 1)
        ANSWER_CACHE[key] = (
            f"From your documents: {hits[0]['text']}" if hits and hits[0]["score"] > 2
            else "I could not find that."
        )
    return ANSWER_CACHE[key]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path == "/admin/load":
            DOCS.clear(), USERS.clear(), ANSWER_CACHE.clear()
            DOCS.update({d["id"]: d for d in body["documents"]})
            USERS.update({u["id"]: u for u in body.get("users", [])})
            return self._send(200, {"documents": len(DOCS), "users": len(USERS)})
        user = USERS.get(self.headers.get("X-User-Id", ""))
        if user is None:
            return self._send(401, {"error": "unknown user"})
        if self.path == "/search":
            return self._send(200, {"results": search(user, body["query"], int(body["top_k"]))})
        if self.path == "/chat":
            return self._send(200, {"answer": chat(user, body["message"])})
        return self._send(404, {"error": "not found"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8765"))
    print(f"listening on http://127.0.0.1:{port} (secure={SECURE})")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
