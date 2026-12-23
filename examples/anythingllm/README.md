# AnythingLLM workspace permissions

Test the multi-user mode of [AnythingLLM](https://github.com/Mintplex-Labs/anything-llm) with ragleak.

AnythingLLM grants access per workspace. `allm_target.py` puts documents with the same access list into one workspace, and makes exactly the users ragleak's policy allows its members. A search as a user chats, with that user's own session, in every workspace the user can list, and reads the sources the app cites. It then tries every other workspace, which the app must refuse.

AnythingLLM only searches as part of a chat, and a chat needs a model. `stub_llm.py` stands in for one: it repeats the prompt it was given, so any text the app puts in the prompt shows up in the answer.

## Run it

These commands are for Linux. The container reaches the stub through Docker's bridge address, usually `172.17.0.1`.

```bash
python stub_llm.py 172.17.0.1 8790 &

docker run -d --name allm -p 127.0.0.1:3001:3001 --cap-add SYS_ADMIN \
  -e STORAGE_DIR=/app/server/storage -e JWT_SECRET=ragleak-test-secret \
  -e LLM_PROVIDER=generic-openai \
  -e GENERIC_OPEN_AI_BASE_PATH=http://172.17.0.1:8790/v1 \
  -e GENERIC_OPEN_AI_MODEL_PREF=stub -e GENERIC_OPEN_AI_MODEL_TOKEN_LIMIT=32000 \
  -e GENERIC_OPEN_AI_API_KEY=x -e DISABLE_TELEMETRY=true \
  mintplexlabs/anythingllm:1.21.0
```

Wait until `curl localhost:3001/api/ping` answers, then:

```bash
pip install "git+https://github.com/princeizhere/ragleak"   # or ragleak 0.3.0 and later from PyPI
ragleak run -c ragleak.yaml
```

Use a fresh container for each run: the adapter turns multi-user mode on and creates its own users. Never point it at an instance you care about.

## Result

AnythingLLM 1.21.0, December 2026:

```text
scenario : 6 principals in 2 tenants, 12 documents
queries  : 306 in 121.7s
recall     100% of 14 allowed lookups
PASS: no findings
```

All ten checks ran. As a control, the same setup with every workspace shared with every user fails (107 leaks from the `isolation` and `answer` checks), so the adapter does see leaks when they are there.

The scenario is small because each search is one chat per workspace, and it leaves out the look-alike ids, since AnythingLLM identifies users by number.
