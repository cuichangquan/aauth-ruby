#!/usr/bin/env python3
"""Generate a controlled -11 overlap POST using published aauth 0.6.0."""
import base64
import hashlib
import inspect
import json
from types import SimpleNamespace
from uuid import UUID

import aauth
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from importlib.metadata import version

assert version("aauth") == "0.6.0"
assert version("aauth-signing") == "0.3.0"
NOW = 1800000000
ISSUER = "https://python-sdk.example"
AGENT_ID = "aauth:interop@python-sdk.example"
AUTHORITY = "shop.example"
TARGET = "/prices/tea?tag=python"
BODY = '{"tea": "玉露", "quantity": 5}\n'.encode()
def key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(("public python SDK fixture:" + label).encode()).digest())
def jwk(private, kid):
    return {"kty": "OKP", "crv": "Ed25519", "alg": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(private.public_key().public_bytes_raw()).decode().rstrip("=")}
issuer_key, agent_key = key("issuer"), key("agent")
# Pin only test harness time and token UUID, not wire logic or SDK crypto.
token_module = inspect.getmodule(aauth.create_agent_token)
token_module.time = SimpleNamespace(time=lambda: NOW)
token_module.uuid = SimpleNamespace(uuid4=lambda: UUID(int=1))
wire_signer_module = inspect.getmodule(aauth.sign_request)
wire_signer_module.time = SimpleNamespace(time=lambda: NOW)
token = aauth.create_agent_token(ISSUER, AGENT_ID, jwk(agent_key, "py-sdk-agent"),
                                 issuer_key, "py-sdk-issuer", exp=NOW + 300)
headers = {"Content-Type": "application/json"}
signer = aauth.AgentRequestSigner(agent_key, agent_token=token)
headers.update(signer.sign_request("POST", "https://" + AUTHORITY + TARGET, headers, BODY,
                                   additional_signature_components=["content-digest", "content-type"]))
assert f"created={NOW}" in headers["Signature-Input"]
print(json.dumps({"language": "python-sdk", "now": NOW, "issuer": ISSUER,
                  "agent_id": AGENT_ID, "method": "POST", "authority": AUTHORITY, "target": TARGET,
                  "body_b64": base64.b64encode(BODY).decode(), "headers": headers,
                  "jwks": {"keys": [jwk(issuer_key, "py-sdk-issuer")]}}, indent=2))
