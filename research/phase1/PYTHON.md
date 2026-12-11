# Reproduce the Python fixtures

The four signed GET requests in `fixtures.json` come from
[aauth-python-library at d2950a2](https://github.com/christian-posta/aauth-python-library/tree/d2950a29d866691e4143ad106250e54f14b5cc80)
(`aauth` 0.6.0, `aauth-signing` 0.3.0). This independent implementation targets IETF draft -11.
The comparison covers the shared Agent Identity flow in
[AAuth Protocol draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html)
§§5.3 and 11.3, with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html)
HTTP signatures. No conclusion about other flows or complete conformance follows.

Run these commands from the directory containing `generate.py` and `fixtures.json`.
Setup uses Git, uv and network access to download the pinned source and packages.
The generator runs offline. The original run used CPython 3.12.16 and uv 0.13.13.

```sh
set -eu
work=$(mktemp -d)
src="$work/upstream"
revision=d2950a29d866691e4143ad106250e54f14b5cc80
git clone https://github.com/christian-posta/aauth-python-library.git "$src"
git -C "$src" checkout --detach "$revision"
test "$(git -C "$src" rev-parse HEAD)" = "$revision"
(
  cd "$src"
  uv sync --frozen --python 3.12.16 --no-dev --no-install-project --no-install-package aauth-signing
)
PYTHONPATH="$src:$src/aauth-signing" "$src/.venv/bin/python" generate.py > "$work/reproduced.json"
cmp fixtures.json "$work/reproduced.json"
```

The upstream lockfile supplies the dependencies. Both AAuth packages are imported
directly from that checkout. The script calls `aauth.create_agent_token`,
`AgentRequestSigner.sign_request` and `RequestVerifier.verify_request`.
It checks each agent ID with an in-memory issuer key set before writing JSON.
The comparison should be silent and return status 0. SHA-256 of the original JSON
is `9d0058a4a48337109a50246f10d8cfebd6caec96d13a14f447acc6888f3cb4e2`.

All four requests use the same synthetic Agent Token. The signer independently signs
`?quantity=3`, `?quantity=4`, a URL without a query, and a URL with an encoded slash and repeated parameters. The leading question mark belongs to `@query`.
Only HTTP header names are converted to lowercase for storage.
The injected verification time is 2026-01-01 00:00:00 UTC (`now` in the JSON).
These deterministic keys, timestamps and identifiers are public test data.
Never trust them outside this offline test. No private key appears in the JSON.
