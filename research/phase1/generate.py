"""Generate offline, deterministic test vectors with christian-posta/aauth-python-library.

See the pinned upstream commit and instructions in PYTHON.md. These publicly
reproducible keys and the fixed clock are for test fixtures only.
"""

import hashlib
import json
from unittest.mock import patch
from uuid import UUID

import aauth
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NOW = 1_767_225_600  # 2026-01-01 00:00:00 UTC
ISSUER = "https://provider.example"
AGENT_ID = "aauth:buyer@provider.example"
HOST = "shop.example"
PATH = "/prices/tea"
TOKEN_ID = UUID("b6dd5f10-dc39-4bee-b9af-80fb88146941")
UPSTREAM_COMMIT = "d2950a29d866691e4143ad106250e54f14b5cc80"


def test_key(role):
    label = f"aauth-ruby/phase1/{role}/public-test-data-only"
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


def generate():
    provider = test_key("issuer")
    agent = test_key("agent")
    jwks = {"keys": [aauth.public_key_to_jwk(provider.public_key(), kid="provider-1")]}
    token = aauth.create_agent_token(
        ISSUER, AGENT_ID, aauth.public_key_to_jwk(agent.public_key()),
        provider, "provider-1", exp=NOW + 1800,
    )
    signer = aauth.AgentRequestSigner(agent, agent_token=token)

    def lookup(issuer, dwk, kid):
        if (issuer, dwk, kid) != (ISSUER, "aauth-agent.json", "provider-1"):
            raise ValueError("Unexpected fixture key request")
        return jwks

    verifier = aauth.RequestVerifier(
        canonical_authorities=[HOST], resource_id=f"https://{HOST}", jwks_fetcher=lookup
    )
    requests = []
    for query in ("?quantity=3", "?quantity=4", "", "?sku=tea%2Fleaf&tag=first&tag=second&quantity=3"):
        url = f"https://{HOST}{PATH}{query}"
        headers = signer.sign_request("GET", url, {})
        result = verifier.verify_request("GET", url, headers.copy(), require_identity=True)
        if not result["valid"] or result["agent_id"] != AGENT_ID:
            raise RuntimeError("Python reference check failed")
        requests.append({
            "method": "GET", "authority": HOST, "path": PATH, "query": query,
            "headers": {name.lower(): value for name, value in headers.items()},
        })
    return {
        "source": f"https://github.com/christian-posta/aauth-python-library/tree/{UPSTREAM_COMMIT}",
        "now": NOW, "issuer": ISSUER, "agent_id": AGENT_ID, "jwks": jwks,
        "requests": requests,
    }


if __name__ == "__main__":
    with patch("time.time", return_value=NOW), patch("uuid.uuid4", return_value=TOKEN_ID):
        print(json.dumps(generate(), indent=2))
