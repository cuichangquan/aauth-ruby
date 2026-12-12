"""Opt-in public Sidecat quickstart check. Synthetic keys; no accounts or Person flow."""
import argparse
import base64
import hashlib
import http.client
import json
import os
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import uuid

from aauth_signing.signature_key import build_signature_key_header
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

AP = "ap.aauth.sidecat.dev"
ISSUER = "https://" + AP
AUTHORITIES = ("api.aauth.sidecat.dev", "go-api.aauth.sidecat.dev")
DISCOVERY = ISSUER + "/.well-known/aauth-agent.json"
JWKS = ISSUER + "/.well-known/jwks.json"
TARGET = "/whoami"
LIMIT = 32_768


def json_bytes(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def jwk(key):
    return {"kty": "OKP", "crv": "Ed25519", "alg": "Ed25519",
            "x": b64(key.public_key().public_bytes_raw())}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
tls.load_default_certs()
tls.keylog_filename = None
opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=tls))


def call(stage, url, *, method="GET", headers=None, body=None, expected=200):
    req = urllib.request.Request(url, method=method, headers={
        "Accept": "application/json", "Accept-Encoding": "identity", **(headers or {}),
    }, data=body)
    with opener.open(req, timeout=12) as res:
        if res.status != expected or res.headers.get("Content-Encoding", "identity") != "identity":
            raise ValueError(stage)
        data = res.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError(stage)
        print(f"{stage}: HTTP {res.status}", flush=True)
        return json.loads(data)


def bootstrap(stage, key, signature_key, body, status):
    path = "/bootstrap/" + stage
    headers = {
        "signature-key": "sig=" + signature_key,
        "content-type": "application/json",
        "content-digest": "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":",
    }
    components = {"@method": "POST", "@authority": AP, "@path": path, **headers}
    params = "(" + " ".join(json.dumps(k) for k in components) + f");created={int(time.time())}"
    signed = [f'{json.dumps(k)}: {v}' for k, v in components.items()]
    signed.append(f'"@signature-params": {params}')
    headers["signature-input"] = "sig=" + params
    headers["signature"] = "sig=:" + base64.b64encode(key.sign("\n".join(signed).encode())).decode() + ":"
    return call(stage, ISSUER + path, method="POST", headers=headers, body=body, expected=status)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--public-sandbox", action="store_true", required=True,
                     help="explicitly opt into one synthetic enrollment and refresh")
    cli.add_argument("--ruby", action="append", nargs=2, required=True, metavar=("BIN", "GEM_HOME"))
    args = cli.parse_args()
    metadata = call("discovery", DISCOVERY)
    if not isinstance(metadata, dict) or (metadata.get("issuer"), metadata.get("jwks_uri")) != (ISSUER, JWKS):
        raise ValueError("unexpected discovery; review the sandbox before continuing")
    keys = call("JWKS", JWKS)
    durable, ephemeral = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    durable_jwk = jwk(durable)
    thumbprint = b64(hashlib.sha256(json_bytes({k: durable_jwk[k] for k in ("crv", "kty", "x")})).digest())
    agent = bootstrap("enroll", durable, build_signature_key_header("hwk", durable).removeprefix("sig="),
                      b"{}", 201)["agent"]
    if agent != f"aauth:{thumbprint}@{AP}":
        raise ValueError("unexpected synthetic enrollment identity")
    now = int(time.time())
    delegation = ".".join(b64(json_bytes(segment)) for segment in (
        {"alg": "Ed25519", "typ": "jkt-s256+jwt", "jwk": durable_jwk},
        {"iss": "urn:jkt:sha-256:" + thumbprint, "iat": now, "exp": now + 45,
         "jti": uuid.uuid4().hex, "cnf": {"jwk": jwk(ephemeral)}},
    ))
    delegation += "." + b64(durable.sign(delegation.encode()))
    token = bootstrap("refresh", ephemeral, 'jkt-jwt;jwt="' + delegation + '"', b"{}", 200)["agent_token"]
    # Test only: validate normal traffic locally; make no public negative requests.
    import aauth
    signer = aauth.AgentRequestSigner(ephemeral, agent_token=token)
    requests = []
    authority = "shop.example"
    target = "/prices/tea?tag=first&tag=%E8%8C%B6"
    body = b'{"quantity":3}\n'
    for method, data in (("GET", None), ("POST", body)):
        headers = {} if data is None else {"Content-Type": "application/json"}
        headers.update(signer.sign_request(method, "https://" + authority + target, headers, data,
                       additional_signature_components=[] if data is None else ["content-type", "content-digest"]))
        requests.append({"method": method, "target": target, "authority": authority, "headers": headers,
                         "body_b64": None if data is None else base64.b64encode(data).decode()})

    runner = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sidecat.rb")
    for ruby, home in args.ruby:
        pem = ephemeral.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
        env = {k: v for k, v in os.environ.items() if k not in ("RUBYLIB", "RUBYOPT", "BUNDLE_GEMFILE", "RUBYGEMS_GEMDEPS", "SSLKEYLOGFILE", "NODE_OPTIONS")}
        env.update(GEM_HOME=home, GEM_PATH=home)
        process = subprocess.run([ruby, runner], input=json_bytes(
            {"agent_id": agent, "token": token, "private_pem": pem, "metadata": metadata, "keys": keys, "requests": requests}),
            capture_output=True, env=env, timeout=45)
        for line in process.stderr.decode(errors="replace").splitlines():
            if line.startswith(("PASS ", "FAIL ", "LIMIT ")):
                print(line, flush=True)
        if process.returncode != 0:
            print("FAIL Ruby probe stopped; no request data logged", flush=True)
            raise SystemExit(1)
        outbound = json.loads(process.stdout)
        for authority, headers in zip(AUTHORITIES, outbound, strict=True):
            stage = authority + " signed GET"
            try:
                answer = call(stage, "https://" + authority + TARGET, headers=headers)
                if answer.get("sub") != agent:
                    raise ValueError(stage)
                print(f"PASS Ruby -> {authority}: exact issued subject", flush=True)
            except (urllib.error.HTTPError, urllib.error.URLError, ValueError, TimeoutError, http.client.HTTPException) as exc:
                code = exc.code if isinstance(exc, urllib.error.HTTPError) else type(exc).__name__
                print(f"FAIL {stage}: {code}", flush=True)
                raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()
    except (urllib.error.HTTPError, urllib.error.URLError, ValueError, KeyError, TimeoutError,
            http.client.HTTPException, subprocess.TimeoutExpired) as exc:
        code = exc.code if isinstance(exc, urllib.error.HTTPError) else type(exc).__name__
        path = urlsplit(exc.url).path if isinstance(exc, urllib.error.HTTPError) else ""
        raise SystemExit(f"FAIL live probe stopped ({path or 'stage above'}): {code}; no credentials logged") from None
