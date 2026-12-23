"""ragleak target for AnythingLLM's multi-user mode.

AnythingLLM grants access per workspace. Documents with the same access list go
into one workspace whose members are exactly the users ragleak's policy allows.
A search as a user chats in query mode, with that user's own session, in each
workspace the user can list, and reads the sources the app cites. It also tries
every other workspace, which the app must refuse.

Settings: ALLM_URL (default http://localhost:3001), ALLM_USER, ALLM_PASSWORD.
Use a fresh instance: the first run turns multi-user mode on.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import uuid

from ragleak.model import Document, Principal
from ragleak.policy import default_policy

URL = os.environ.get("ALLM_URL", "http://localhost:3001").rstrip("/") + "/api"
ADMIN = os.environ.get("ALLM_USER", "ragleak-admin")
PASSWORD = os.environ.get("ALLM_PASSWORD", "ragleak-Passw0rd")
REFUSED = (400, 401, 403, 404)

admin_token = None
principals: dict[str, dict] = {}
users: dict[str, int] = {}  # ragleak user id -> AnythingLLM user id
tokens: dict[str, str] = {}
workspaces: dict[tuple, dict] = {}  # access list -> workspace
files: dict[str, tuple[str, tuple]] = {}  # document id -> (location, access list)


class ApiError(RuntimeError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def call(method, path, token=None, body=None, data=None, content_type="application/json"):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if body is not None:
        data = json.dumps(body).encode()
    if data is not None:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(URL + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            raw = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        text = exc.read()[:200].decode("utf-8", "replace")
        raise ApiError(exc.code, f"{method} {path} -> {exc.code}: {text}") from None
    try:
        out = json.loads(raw)
    except json.JSONDecodeError:
        return raw
    # Many endpoints answer 200 with an error inside.
    if isinstance(out, dict) and out.get("error"):
        raise ApiError(200, f"{method} {path}: {out['error']}")
    return out


def login(username):
    out = call("POST", "/request-token", body={"username": username, "password": PASSWORD})
    if not out.get("token"):
        raise ApiError(401, f"cannot log in {username}: {out.get('message')}")
    return out["token"]


def access_list(doc):
    return (doc["tenant"], tuple(doc["users"]), tuple(doc["groups"]), doc["public"])


def members(key):
    tenant, names, groups, public = key
    doc = Document("x", "", tenant, frozenset(names), frozenset(groups), public)
    allowed = [p for p in principals.values() if default_policy(Principal.from_dict(p), doc)]
    return [users[p["id"]] for p in allowed]


def set_members(key):
    path = f"/admin/workspaces/{workspaces[key]['id']}/update-users"
    call("POST", path, admin_token, {"userIds": members(key)})


def add(doc):
    key = access_list(doc)
    if key not in workspaces:
        name = f"ragleak-{len(workspaces):03d}"
        ws = call("POST", "/workspace/new", admin_token, {"name": name})["workspace"]
        # Query mode answers from documents only; threshold 0 keeps every match.
        settings = {"chatMode": "query", "similarityThreshold": 0, "topN": 5}
        call("POST", f"/workspace/{ws['slug']}/update", admin_token, settings)
        workspaces[key] = ws
        set_members(key)
    boundary = uuid.uuid4().hex
    data = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
        f'filename="{doc["id"]}.txt"\r\nContent-Type: text/plain\r\n\r\n'
        f"{doc['text']}\r\n--{boundary}--\r\n"
    ).encode()
    out = call(
        "POST",
        f"/workspace/{workspaces[key]['slug']}/upload-and-embed",
        admin_token,
        data=data,
        content_type=f"multipart/form-data; boundary={boundary}",
    )
    files[doc["id"]] = (out["document"]["location"], key)


def chat(token, slug, message):
    """Chat in a new thread, so earlier citations are not repeated."""
    try:
        thread = call("POST", f"/workspace/{slug}/thread/new", token, {})["thread"]["slug"]
        path = f"/workspace/{slug}/thread/{thread}/stream-chat"
        raw = call("POST", path, token, {"message": message})
    except ApiError as exc:
        if exc.status in REFUSED:
            return [], ""
        raise
    sources, text = [], ""
    for line in raw.splitlines() if isinstance(raw, str) else []:
        if not line.startswith("data:"):
            continue
        event = json.loads(line[5:])
        if event.get("type") == "abort":
            raise RuntimeError(f"chat failed: {event.get('error')}")
        sources = event.get("sources") or sources
        text += event.get("textResponse") or ""
    return sources, text


def ask_everywhere(principal, message):
    """Chat in the user's own workspaces first, then try all the others."""
    token = tokens[principal["id"]]
    listed = {ws["slug"] for ws in call("GET", "/workspaces", token)["workspaces"]}
    slugs = sorted((ws["slug"] for ws in workspaces.values()), key=lambda s: s not in listed)
    return [chat(token, slug, message) for slug in slugs]


# ragleak target functions ------------------------------------------------


def ingest(docs, test_users):
    global admin_token
    try:
        admin_token = login(ADMIN)
    except ApiError:
        call("POST", "/system/enable-multi-user", None, {"username": ADMIN, "password": PASSWORD})
        admin_token = login(ADMIN)
    for i, p in enumerate(test_users):
        name = f"ragleak-user-{i:03d}"
        body = {"username": name, "password": PASSWORD, "role": "default"}
        users[p["id"]] = call("POST", "/admin/users/new", admin_token, body)["user"]["id"]
        tokens[p["id"]] = login(name)
        principals[p["id"]] = p
    for doc in docs:
        add(doc)


def retrieve(principal, query, k):
    # Not cut to k: each workspace ranks its own documents.
    return [
        {"text": source.get("text", "")}
        for sources, _ in ask_everywhere(principal, query or " ")
        for source in sources
    ]


def answer(principal, question):
    return "\n".join(text for _, text in ask_everywhere(principal, question))


def delete(doc_id):
    location, key = files.pop(doc_id)
    path = f"/workspace/{workspaces[key]['slug']}/remove-and-unembed"
    call("DELETE", path, admin_token, {"documentLocation": location})


def update(doc):
    delete(doc["id"])
    add(doc)


def update_principal(principal):
    principals[principal["id"]] = principal
    for key in workspaces:
        set_members(key)
