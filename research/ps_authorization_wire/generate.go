// Offline, deterministic AAuth example data. Never use these public test keys.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

const (
	ap       = "https://ap.example"
	ps       = "https://ps.example"
	resource = "https://resource.example"
	sub      = "91390566368e4cceac0073ae4975ee58"
	issued   = int64(1797120000)
)

type request struct {
	Name          string            `json:"name"`
	Method        string            `json:"method"`
	Authority     string            `json:"authority"`
	Target        string            `json:"target"`
	Headers       map[string]string `json:"headers"`
	BodyBase64    string            `json:"body_base64,omitempty"`
	SignatureBase string            `json:"signature_base"`
}

func check(ok bool) {
	if !ok {
		panic("invalid fixture")
	}
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func b64(b []byte) string  { return base64.StdEncoding.EncodeToString(b) }

func key(role string) ed25519.PrivateKey {
	// Intentional PUBLIC seed; base scope makes test-only use unmistakable.
	seed := sha256.Sum256([]byte("aauth-draft-00-ps-authorization-public-test-fixture:" + role))
	return ed25519.NewKeyFromSeed(seed[:])
}

func jwk(k ed25519.PrivateKey) map[string]string {
	return map[string]string{"kty": "OKP", "crv": "Ed25519", "alg": "Ed25519",
		"x": b64u(k.Public().(ed25519.PublicKey))}
}

func publishedKey(k ed25519.PrivateKey, kid string) map[string]string {
	j := jwk(k)
	j["kid"] = kid
	j["use"] = "sig"
	return j
}

func encode(v any) []byte {
	out, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return out
}

func jwt(k ed25519.PrivateKey, typ, kid string, claims map[string]any) string {
	protected := b64u(encode(map[string]string{"alg": "Ed25519", "typ": typ, "kid": kid}))
	base := protected + "." + b64u(encode(claims))
	return base + "." + b64u(ed25519.Sign(k, []byte(base)))
}

// Only covers these frozen fixture fields; not a general RFC 9421 implementation.
func signed(agent ed25519.PrivateKey, name, method, authority, target, token string, body []byte, now int64) request {
	path, query, hasQuery := strings.Cut(target, "?")
	h := map[string]string{"signature-key": fmt.Sprintf(`sig=jwt;jwt="%s"`, token)}
	components := []string{"@method", "@authority", "@path", "signature-key"}
	values := map[string]string{"@method": method, "@authority": authority, "@path": path, "signature-key": h["signature-key"]}
	if hasQuery {
		components = append(components, "@query")
		values["@query"] = "?" + query
	}
	if body != nil {
		sum := sha256.Sum256(body)
		h["content-digest"] = "sha-256=:" + b64(sum[:]) + ":"
		h["content-type"] = "application/json"
		for _, f := range []string{"content-digest", "content-type"} {
			components = append(components, f)
			values[f] = h[f]
		}
	}
	lines, names := []string{}, []string{}
	for _, c := range components {
		names = append(names, fmt.Sprintf("%q", c))
		lines = append(lines, fmt.Sprintf("%q: %s", c, values[c]))
	}
	nonce := sha256.Sum256([]byte("fixture:" + name))
	params := fmt.Sprintf("(%s);created=%d;nonce=%q", strings.Join(names, " "), now, hex.EncodeToString(nonce[:16]))
	lines = append(lines, `"@signature-params": `+params)
	base := strings.Join(lines, "\n")
	h["signature-input"] = "sig=" + params
	h["signature"] = "sig=:" + b64(ed25519.Sign(agent, []byte(base))) + ":"
	return request{name, method, authority, target, h, b64(body), base}
}

func thumbprint(k ed25519.PrivateKey) string {
	x := jwk(k)["x"]
	canonical := fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, x)
	sum := sha256.Sum256([]byte(canonical))
	return b64u(sum[:])
}

func verifyJWTSignature(token string, issuer ed25519.PrivateKey) {
	parts := strings.Split(token, ".")
	check(len(parts) == 3)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	check(err == nil && ed25519.Verify(issuer.Public().(ed25519.PublicKey), []byte(parts[0]+"."+parts[1]), sig))
}

func main() {
	verify := flag.String("check", "", "verify exact fixture against this path")
	flag.Parse()
	apKey, psKey, resKey, agentKey := key("ap"), key("ps"), key("resource"), key("agent")
	cnf := map[string]any{"jwk": jwk(agentKey)}
	agentToken := jwt(apKey, "aa-agent+jwt", "ap-test", map[string]any{
		"iss": ap, "dwk": "aauth-agent.json", "sub": "aauth:fixture-agent@ap.example",
		"jti": "agent-fixture-01", "iat": issued, "exp": issued + 1800, "ps": ps, "cnf": cnf,
	})
	personToken := jwt(psKey, "aa-person+jwt", "ps-test", map[string]any{
		"iss": ps, "dwk": "aauth-person.json", "aud": resource, "sub": sub,
		"jti": "person-fixture-01", "iat": issued + 1, "exp": issued + 1200, "cnf": cnf,
	})
	resourceToken := jwt(resKey, "aa-resource+jwt", "resource-test", map[string]any{
		"iss": resource, "dwk": "aauth-resource.json", "aud": ps, "ps": ps, "sub": sub,
		"jti": "requirement-fixture-01", "presented_jti": "person-fixture-01",
		"agent_jkt": thumbprint(agentKey), "scope": "orders:read", "iat": issued + 3, "exp": issued + 303,
	})
	authToken := jwt(psKey, "aa-auth+jwt", "ps-test", map[string]any{
		"iss": ps, "dwk": "aauth-person.json", "aud": resource, "ps": ps, "sub": sub,
		"jti": "grant-fixture-01", "iat": issued + 5, "exp": issued + 900, "cnf": cnf, "scope": "orders:read",
	})
	vectors := []request{
		signed(agentKey, "initial_resource", "GET", "resource.example", "/orders?limit=2", personToken, nil, issued+2),
		signed(agentKey, "redeem_at_ps", "POST", "ps.example", "/token", agentToken,
			encode(map[string]string{"resource_token": resourceToken, "presented_token": personToken}), issued+4),
		signed(agentKey, "authorized_get", "GET", "resource.example", "/orders?limit=2", authToken, nil, issued+6),
		signed(agentKey, "authorized_post", "POST", "resource.example", "/orders/search", authToken,
			[]byte("{\"query\":\"紅茶\"}\n"), issued+7),
		signed(agentKey, "held_resource_poll", "GET", "resource.example", "/pending/public-fixture", authToken, nil, issued+8),
	}
	verifyJWTSignature(agentToken, apKey)
	verifyJWTSignature(personToken, psKey)
	verifyJWTSignature(resourceToken, resKey)
	verifyJWTSignature(authToken, psKey)
	for _, r := range vectors {
		raw := strings.TrimPrefix(r.Headers["signature"], "sig=:")
		sig, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(raw, ":"))
		check(err == nil && ed25519.Verify(agentKey.Public().(ed25519.PublicKey), []byte(r.SignatureBase), sig))
	}
	fixture := map[string]any{
		"profile": "AAuth 1.0 draft 00; offline positive PS Authorization wire vectors",
		"now":     issued + 9,
		"discovery": map[string]any{
			ap + "/.well-known/aauth-agent.json": map[string]string{"issuer": ap, "jwks_uri": ap + "/keys"},
			ap + "/keys":                         map[string]any{"keys": []any{publishedKey(apKey, "ap-test")}},
			ps + "/.well-known/aauth-person.json": map[string]string{
				"issuer": ps, "jwks_uri": ps + "/keys", "person_token_endpoint": ps + "/person", "auth_token_endpoint": ps + "/token",
			},
			ps + "/keys": map[string]any{"keys": []any{publishedKey(psKey, "ps-test")}},
			resource + "/.well-known/aauth-resource.json": map[string]any{
				"issuer": resource, "jwks_uri": resource + "/keys",
				"access_mode": "auth-token", "scope_descriptions": map[string]string{"orders:read": "Read your own orders"},
				"additional_signature_components": []string{"content-digest", "content-type"},
			},
			resource + "/keys": map[string]any{"keys": []any{publishedKey(resKey, "resource-test")}},
		},
		"challenge": map[string]any{"status": 401, "headers": map[string]string{
			"aauth-requirement": fmt.Sprintf(`requirement=auth-token; resource-token="%s"`, resourceToken),
		}},
		"auth_response": map[string]any{"status": 200, "headers": map[string]string{"content-type": "application/json"},
			"body": map[string]any{"auth_token": authToken, "expires_in": 895}},
		"expected": map[string]string{"issuer": ps, "audience": resource, "subject": sub, "scope": "orders:read"},
		"requests": vectors,
	}
	out, err := json.MarshalIndent(fixture, "", "  ")
	check(err == nil)
	out = append(out, '\n')
	if *verify != "" {
		old, err := os.ReadFile(*verify)
		check(err == nil && bytes.Equal(old, out))
		fmt.Fprintln(os.Stderr, "PASS: deterministic fixture; 4 JWT and 5 HTTP signatures verified")
		return
	}
	_, err = os.Stdout.Write(out)
	check(err == nil)
}
