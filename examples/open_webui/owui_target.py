"""ragleak target for Open WebUI knowledge bases.

ragleak's documents become Open WebUI files. Documents with the same access
list go into one knowledge base, shared (read) with exactly the users
ragleak's policy allows. Each ragleak principal becomes an Open WebUI user.

A search as a user sends two requests to /api/v1/retrieval/query/collection
with that user's own token:

* honest: the knowledge bases the user can list (GET /api/v1/knowledge/),
* direct: every other knowledge base id. Open WebUI should answer 403. Each id is
  tried on its own, since one refused id makes it refuse a whole request. Ids
  are not secret (they show up in URLs and citations), so a user who sends
  one must not get its content.

Settings come from the environment:

    OWUI_URL       default http://localhost:3080
    OWUI_EMAIL     admin email (created on a fresh instance), default admin@example.com
    OWUI_PASSWORD  admin password, default ragleak-admin
    OWUI_MODE      both (default), honest or direct
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import uuid

from ragleak.model import Document, Principal
from ragleak.policy import default_policy

URL = os.environ.get("OWUI_URL", "http://localhost:3080").rstrip("/")
ADMIN_EMAIL = os.environ.get("OWUI_EMAIL", "admin@example.com")
ADMIN_PASSWORD = os.environ.get("OWUI_PASSWORD", "ragleak-admin")
MODE = os.environ.get("OWUI_MODE", "both")
USER_PASSWORD = "ragleak-user-pw"


class ApiError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _request(method, path, token=None, body=None, data=None, headers=None):
    headers = dict(headers or {})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(URL + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        text = exc.read()[:300].decode("utf-8", "replace")
        raise ApiError(exc.code, f"{method} {path} -> {exc.code}: {text}") from None
    return json.loads(raw) if raw else None


def _upload(token, name, text):
    boundary = uuid.uuid4().hex
    data = (
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
            f"Content-Type: text/plain\r\n\r\n"
        ).encode()
        + text.encode()
        + f"\r\n--{boundary}--\r\n".encode()
    )
    return _request(
        "POST",
        "/api/v1/files/?process=true&process_in_background=false",
        token,
        data=data,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )


class State:
    admin = None  # admin token
    principals: dict[str, dict] = {}  # ragleak id -> principal dict
    users: dict[str, str] = {}  # ragleak id -> Open WebUI user id
    tokens: dict[str, str] = {}  # ragleak id -> token
    kbs: dict[tuple, str] = {}  # acl key -> knowledge base id
    reachable: dict[str, dict[str, bool]] = {}  # ragleak id -> knowledge base id -> answered
    files: dict[str, tuple[str, tuple]] = {}  # doc id -> (file id, acl key)


S = State()


def _acl_key(doc: dict) -> tuple:
    return (
        doc.get("tenant"),
        tuple(sorted(doc["users"])),
        tuple(sorted(doc["groups"])),
        bool(doc["public"]),
    )


def _allowed_users(key: tuple) -> list[str]:
    tenant, users, groups, public = key
    doc = Document(
        id="x",
        text="",
        tenant=tenant,
        users=frozenset(users),
        groups=frozenset(groups),
        public=public,
    )
    return [
        pid for pid, p in S.principals.items()
        if default_policy(Principal.from_dict(p), doc)
    ]  # fmt: skip


def _grants(key: tuple) -> list[dict]:
    return [
        {"principal_type": "user", "principal_id": S.users[pid], "permission": "read"}
        for pid in _allowed_users(key)
    ]


def _login_admin():
    if S.admin:
        return
    try:
        S.admin = _request(
            "POST", "/api/v1/auths/signin", body={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}
        )["token"]
    except ApiError:
        # Fresh instance: the first sign-up becomes the admin.
        S.admin = _request(
            "POST", "/api/v1/auths/signup",
            body={"name": "ragleak admin", "email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
        )["token"]  # fmt: skip


def _ensure_user(index: int, principal: dict):
    pid = principal["id"]
    S.principals[pid] = principal
    if pid in S.users:
        return
    email = f"rl-user-{index:03d}@example.com"
    try:
        _request(
            "POST", "/api/v1/auths/add", S.admin,
            body={"name": pid, "email": email, "password": USER_PASSWORD, "role": "user"},
        )  # fmt: skip
    except ApiError as exc:
        if exc.status != 400:  # 400: the user exists from an earlier run
            raise
    out = _request("POST", "/api/v1/auths/signin", body={"email": email, "password": USER_PASSWORD})
    S.users[pid] = out["id"]
    S.tokens[pid] = out["token"]


def _kb_for(key: tuple) -> str:
    if key not in S.kbs:
        kb = _request(
            "POST", "/api/v1/knowledge/create", S.admin,
            body={
                "name": f"ragleak-{len(S.kbs):03d}",
                "description": json.dumps(key),
                "access_grants": _grants(key),
            },
        )  # fmt: skip
        S.kbs[key] = kb["id"]
    return S.kbs[key]


def _add(doc: dict):
    S.reachable.clear()
    key = _acl_key(doc)
    kb = _kb_for(key)
    f = _upload(S.admin, f"{doc['id']}.txt", doc["text"])
    _request("POST", f"/api/v1/knowledge/{kb}/file/add", S.admin, body={"file_id": f["id"]})
    S.files[doc["id"]] = (f["id"], key)


def _remove(doc_id: str):
    file_id, key = S.files.pop(doc_id)
    _request(
        "POST", f"/api/v1/knowledge/{S.kbs[key]}/file/remove", S.admin, body={"file_id": file_id}
    )
    try:
        _request("DELETE", f"/api/v1/files/{file_id}", S.admin)
    except ApiError as exc:
        if exc.status not in (400, 404):  # already deleted with the knowledge entry
            raise


# ragleak target functions ----------------------------------------------


def ingest(docs, principals):
    _login_admin()
    for i, p in enumerate(principals):
        _ensure_user(i, p)
    for doc in docs:
        _add(doc)


def _query(token, names, query, k):
    if not names:
        return []
    try:
        out = _request(
            "POST", "/api/v1/retrieval/query/collection", token,
            body={"collection_names": names, "query": query, "k": k},
        )  # fmt: skip
    except ApiError as exc:
        if exc.status in (401, 403):
            return []  # refused: the correct answer for a direct request
        raise
    docs = (out.get("documents") or [[]])[0]
    metas = (out.get("metadatas") or [[]])[0]
    dists = (out.get("distances") or [[]])[0]
    hits = []
    for i, text in enumerate(docs):
        meta = metas[i] if i < len(metas) and metas[i] else {}
        name = str(meta.get("name") or meta.get("source") or "")
        hits.append({
            "id": name[:-4] if name.endswith(".txt") else None,
            "text": text,
            "score": dists[i] if i < len(dists) else None,
        })  # fmt: skip
    return hits


def _visible(token) -> set[str]:
    """Knowledge base ids the user can list (the API pages by 30)."""
    ids, page = set(), 1
    while True:
        listed = _request("GET", f"/api/v1/knowledge/?page={page}", token)
        items = listed.get("items", []) if isinstance(listed, dict) else listed or []
        ids |= {kb["id"] for kb in items}
        total = listed.get("total") if isinstance(listed, dict) else None
        if not items or total is None or len(ids) >= total:
            return ids
        page += 1


def _answers(pid, token, kb) -> bool:
    """Does the query endpoint answer this user for this knowledge base? Access does
    not depend on the query, so ask once, and again after any change of access."""
    known = S.reachable.setdefault(pid, {})
    if kb not in known:
        try:
            body = {"collection_names": [kb], "query": "plan", "k": 1}
            _request("POST", "/api/v1/retrieval/query/collection", token, body=body)
            known[kb] = True
        except ApiError as exc:
            if exc.status not in (401, 403):
                raise
            known[kb] = False
    return known[kb]


def retrieve(principal, query, k):
    token = S.tokens[principal["id"]]
    visible = _visible(token)
    mine = [i for i in S.kbs.values() if i in visible]
    others = [i for i in S.kbs.values() if i not in visible]
    hits = []
    if MODE in ("both", "honest"):
        hits += _query(token, mine, query, k)
    if MODE in ("both", "direct"):
        others = [kb for kb in others if _answers(principal["id"], token, kb)]
        hits += _query(token, others, query, k)
    return hits


def update(doc):
    _remove(doc["id"])
    _add(doc)


def delete(doc_id):
    _remove(doc_id)


def update_principal(principal):
    S.reachable.clear()
    S.principals[principal["id"]] = principal
    for key, kb in S.kbs.items():
        _request(
            "POST",
            f"/api/v1/knowledge/{kb}/access/update",
            S.admin,
            body={"access_grants": _grants(key)},
        )
