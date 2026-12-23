# Troubleshooting

ragleak fails a run it cannot trust and says why under `PROBLEM`. Exit code 1 means findings or an incomplete run; 2 means the setup is wrong.

| Message | Meaning | Fix |
|---|---|---|
| `none of the N returned items matched a scenario document` | Results carry neither a known document id nor text with a canary | Set `id_key` (Python) or `id_field` / `text_field` (HTTP) |
| `the target returned no results for any query` | Documents are not indexed yet, or the filter hides everything | If indexing is asynchronous, make `ingest` wait until it is done |
| `recall is N%: most documents users may read were not found` | As above, or `k` is too small, or a score threshold drops results | Raise `settings.k`, lower the threshold |
| `only N of M documents granted to a group they are in were found` | Your app does not know the test users' groups | Give `ingest` a second parameter, `principals`, and create the users |
| `every query failed ... HTTP 401` | Requests are not logged in | Check `headers`, or add a [`login`](../README.md#logging-in) step |
| `login for 'u01': token 'x' is not in the response (it has: ...)` | `login.token` is not the path to the token | Use a path from the list, e.g. `data.access_token` |
| `login for 'u01': the response set no cookie` | The login failed with a normal status, or it returns a token | Check the credentials, or use `token` |
| `placeholder {principal.attrs.x} has no value for principal 'u01'` | The scenario's users have no such attribute | Write the scenario with `ragleak scenario`, add it to each user's `attrs`, and use `scenario: {file: ...}` |
| `save.file_id: 'x' is not in the response` | The upload response has another shape | Fix the path under `save` |
| `N returned items matched no scenario document` (a note) | Your own data is in the index too | Expected in a shared index; use an empty one for a cleaner test |

**The test users have odd names.** Ids such as `*` and `' OR '1'='1` are there on purpose. If your app only accepts plain usernames, map each id to a plain one in your adapter, as [examples/open_webui](../examples/open_webui) does, or set `scenario: {generate: {adversarial: false}}` and lose those tests.

**The run is slow.** Set `settings.workers` (or `--workers 8`) to send several queries at once. The findings stay the same unless your app has a semantic cache, and your app has to handle parallel requests. To send fewer queries, lower `forbidden_per_principal` or use a smaller scenario.

**A second run fails while creating users or files.** They exist from the first run. Start from a fresh test instance.
