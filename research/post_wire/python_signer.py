#!/usr/bin/env python3
"""Generate a benign, deterministic draft-00 POST fixture; test keys only."""
import base64
import hashlib
import json
import pathlib
import subprocess
import tempfile
from urllib.parse import urlsplit

NOW = 1800000000
ISSUER = "https://python-issuer.example"
AGENT_ID = "aauth:interop@python-issuer.example"
AUTHORITY = "shop.example"
TARGET = "/prices/tea?tag=umami&tag=%E8%8C%B6"
BODY = '{"tea": "玉露", "quantity": 2}\n'.encode("utf-8")
MEDIA_TYPE = "Application/JSON"
PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def b64(data):
    return base64.b64encode(data).decode("ascii")


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def wire_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def openssl(*args, data=None):
    return subprocess.run(("openssl", *args), input=data, capture_output=True, check=True).stdout


def public_key(private, kid):
    public = openssl("pkey", "-inform", "DER", "-in", str(private), "-pubout", "-outform", "DER")
    assert public.startswith(SPKI_PREFIX) and len(public) == len(SPKI_PREFIX) + 32
    return {"kty": "OKP", "crv": "Ed25519", "alg": "Ed25519", "kid": kid, "x": b64url(public[len(SPKI_PREFIX):])}


def sign(private, message, tmp):
    # The OpenSSL Ed25519 one-shot API requires a seekable message file.
    data = tmp / "message"
    data.write_bytes(message)
    signature = openssl("pkeyutl", "-sign", "-inkey", str(private), "-keyform", "DER", "-rawin", "-in", str(data))
    assert len(signature) == 64
    return signature


def fixture(tmp):
    issuer_private = tmp / "issuer.der"
    agent_private = tmp / "agent.der"
    for file, label in ((issuer_private, b"issuer"), (agent_private, b"agent")):
        file.write_bytes(PKCS8_PREFIX + hashlib.sha256(b"public python fixture:" + label).digest())
    issuer_jwk = public_key(issuer_private, "python-issuer")
    agent_jwk = public_key(agent_private, "python-agent")
    fields = (
        {"alg": "Ed25519", "kid": "python-issuer", "typ": "aa-agent+jwt"},
        {"iss": ISSUER, "sub": AGENT_ID, "iat": NOW, "exp": NOW + 300,
         "jti": "python-controlled-fixture", "dwk": "aauth-agent.json", "cnf": {"jwk": agent_jwk}},
    )
    jwt_base = ".".join(b64url(wire_json(value)) for value in fields)
    token = jwt_base + "." + b64url(sign(issuer_private, jwt_base.encode("ascii"), tmp))
    target = urlsplit(TARGET)
    digest = "sha-256=:" + b64(hashlib.sha256(BODY).digest()) + ":"
    sig_key = f'py=jwt;jwt="{token}"'
    values = {
        "@method": "POST", "@authority": AUTHORITY, "@path": target.path,
        "@query": "?" + target.query, "signature-key": sig_key,
        "content-digest": digest, "content-type": MEDIA_TYPE,
    }
    covered = ["@method", "@authority", "@path", "@query", "signature-key", "content-digest", "content-type"]
    params = "(" + " ".join(json.dumps(component) for component in covered) + ")"
    params += f';created={NOW};keyid="python-agent";nonce="python-post-1"'
    signature_base = "\n".join([f"{json.dumps(component)}: {values[component]}" for component in covered]
                               + [f'"@signature-params": {params}'])
    signed = sign(agent_private, signature_base.encode("ascii"), tmp)
    return {
        "language": "python", "now": NOW, "issuer": ISSUER, "agent_id": AGENT_ID,
        "jwks": {"keys": [issuer_jwk]}, "method": "POST", "authority": AUTHORITY,
        "target": TARGET, "body_b64": b64(BODY), "signature_base": signature_base,
        "headers": {"Signature-Key": sig_key, "Signature-Input": "py=" + params,
                    "Signature": "py=:" + b64(signed) + ":", "Content-Type": MEDIA_TYPE,
                    "Content-Digest": digest},
    }


with tempfile.TemporaryDirectory() as tmp:
    print(json.dumps(fixture(pathlib.Path(tmp)), indent=2, ensure_ascii=False))
