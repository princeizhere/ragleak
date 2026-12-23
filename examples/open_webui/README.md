# Open WebUI knowledge-base permissions

Test an [Open WebUI](https://github.com/open-webui/open-webui) instance's
knowledge-base access control with ragleak.

`owui_target.py` loads ragleak's documents as Open WebUI files, grouped into
knowledge bases by access list and shared (read) with exactly the users
ragleak's policy allows. Each ragleak principal becomes an Open WebUI user.
A search runs as that user, with the user's own token, against the retrieval
query endpoint.

There are two things a user can do, set with `OWUI_MODE`:

- `honest`: search only the knowledge bases the user can list. This tests that
  sharing is set up correctly.
- `direct`: name every other knowledge base id directly. Ids are not secret
  (they appear in URLs and chat citations), so a user who names one must still
  be refused. This tests the retrieval path for access-control bypasses.
- `both` (default): run both.

## Run it

Start a test instance on your own machine (this version has the known bug below):

```
docker run -d --name owui -p 127.0.0.1:3080:8080 \
  -e WEBUI_SECRET_KEY=ragleak-test \
  -e ENABLE_OLLAMA_API=false -e ENABLE_OPENAI_API=false \
  ghcr.io/open-webui/open-webui:v0.8.12
```

Wait for `curl -sf localhost:3080/health`, then from this folder:

```
pip install ragleak
ragleak run -c ragleak.yaml
```

The first run creates the admin account (`OWUI_EMAIL` / `OWUI_PASSWORD`,
default `admin@example.com` / `ragleak-admin`). Point ragleak at another host
with `OWUI_URL`.

## What it found

December 2026, with the scenario in `ragleak.yaml` (23 users, 61 documents):

| Version | Result |
| --- | --- |
| v0.8.12 | FAIL: 723 critical, 285 high, 3 low |
| v0.14.3 | PASS: no findings (961 queries, recall 100%) |

The counts on v0.8.12 vary a little between runs (an earlier one gave 725
critical and 249 high).

On v0.8.12, a non-admin user who names another knowledge base's id in the
retrieval query endpoint receives its chunks, though the knowledge API denies
the same user. This is [CVE-2026-45398](https://github.com/open-webui/open-webui/security/advisories/GHSA-4g37-7p2c-38r9).
The advisory lists 0.9.5 as the fixed version. With `OWUI_MODE=honest`, a small
scenario (4 users, 8 documents) passes on v0.8.12, so sharing itself works.

The `answer` check does not run, because this example has no LLM.

Use a fresh container for each run.

## Settings

| env var | default | meaning |
| --- | --- | --- |
| `OWUI_URL` | `http://localhost:3080` | instance URL |
| `OWUI_EMAIL` | `admin@example.com` | admin email (created on a fresh instance) |
| `OWUI_PASSWORD` | `ragleak-admin` | admin password |
| `OWUI_MODE` | `both` | `both`, `honest` or `direct` |
