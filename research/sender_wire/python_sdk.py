"""Controlled upstream -11 overlap. Run with the pinned upstream dependencies."""
import argparse
import base64
import json
import sys
import time
from urllib.parse import urlsplit

import aauth
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

ISSUER = "https://python-sender.example"
AGENT_ID = "aauth:test@python-sender.example"
ISSUER_KID = "python-interop-issuer"
AUTHORITY = "shop.example"


def credential():
    provider, agent = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    now = int(time.time())
    token = aauth.create_agent_token(
        ISSUER, AGENT_ID, aauth.public_key_to_jwk(agent.public_key(), kid="python-interop-agent"),
        provider, ISSUER_KID, exp=now + 300,
    )
    metadata = {
        "issuer": ISSUER, "agent_id": AGENT_ID, "now": now,
        "jwks": {"keys": [aauth.public_key_to_jwk(provider.public_key(), kid=ISSUER_KID)]},
    }
    return agent, token, metadata


def make_requests():
    agent, token, metadata = credential()
    signer = aauth.AgentRequestSigner(agent, agent_token=token)
    requests = []
    for method, target, body in (
        ("GET", "/prices/tea?tag=first&tag=%E8%8C%B6", None),
        ("POST", "/prices/tea?tag=first&tag=%E8%8C%B6", '{"tea": "玉露", "quantity": 2}\n'.encode()),
    ):
        headers = {"Content-Type": "application/json"} if body is not None else {}
        required = ["content-digest", "content-type"] if body is not None else []
        headers.update(signer.sign_request(method, f"https://{AUTHORITY}{target}", headers, body,
                                           additional_signature_components=required))
        requests.append({"method": method, "target": target, "authority": AUTHORITY, "headers": headers,
                         "body_b64": None if body is None else base64.b64encode(body).decode()})
    print(json.dumps({**metadata, "requests": requests}))


def verify_requests(data):
    key = data["jwks"]["keys"][0]
    if data["issuer"] != ISSUER or key["kid"] != ISSUER_KID or data["agent_id"] != AGENT_ID:
        raise RuntimeError("unexpected synthetic issuer or key")

    def lookup(issuer, well_known, kid):
        if (issuer, well_known, kid) != (ISSUER, "aauth-agent.json", ISSUER_KID):
            raise ValueError("unexpected synthetic key request")
        return data["jwks"]

    count = {"GET": 0, "POST": 0}
    for request in data["requests"]:
        method = request["method"]
        if request["authority"] != AUTHORITY:
            raise RuntimeError("unexpected request authority")
        url = f"https://{AUTHORITY}{request['target']}"
        body = None if request["body_b64"] is None else base64.b64decode(request["body_b64"], validate=True)
        required = ["content-digest", "content-type"] if method == "POST" else []
        if urlsplit(url).query:
            required.append("@query")
        verifier = aauth.RequestVerifier(
            canonical_authorities=[AUTHORITY], resource_id=f"https://{AUTHORITY}",
            jwks_fetcher=lookup, additional_signature_components=required,
        )
        result = verifier.verify_request(method, url, request["headers"], body, require_identity=True)
        if not result["valid"] or result["agent_id"] != AGENT_ID:
            # Do not surface raw upstream exceptions, credentials, or keys.
            raise RuntimeError(f"Ruby {method} not accepted by Python ({result.get('error_code')})")
        count[method] += 1
        print(f"PASS Ruby -> Python: {method} {request['target']}")
    if count != {"GET": 2, "POST": 2}:
        raise RuntimeError("incomplete Ruby request matrix")
    print("PASS Ruby -> upstream Python: 2 GET, 2 POST (issuer token, HTTP signature and body)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("credentials", "generate", "verify"))
    args = parser.parse_args()
    if args.action == "credentials":
        agent, token, metadata = credential()
        # Caller saves this only in a private, temporary test directory.
        print(json.dumps({**metadata, "token": token, "agent_private_pem":
            agent.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("ascii")}))
    elif args.action == "generate":
        make_requests()
    else:
        verify_requests(json.load(sys.stdin))


if __name__ == "__main__":
    main()
