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
	seed := sha256.Sum256([]byte("aauth-draft-00-public-test-fixture:" + role))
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

func verifyJWT(token string, issuer ed25519.PrivateKey, expectedAgent string) {
	parts := strings.Split(token, ".")
	check(len(parts) == 3)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	check(err == nil && ed25519.Verify(issuer.Public().(ed25519.PublicKey), []byte(parts[0]+"."+parts[1]), sig))
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	check(err == nil)
	var claims struct {
		Confirmation struct {
			JWK struct {
				X string `json:"x"`
			} `json:"jwk"`
		} `json:"cnf"`
	}
	check(json.Unmarshal(raw, &claims) == nil && claims.Confirmation.JWK.X == expectedAgent)
}

func main() {
	verify := flag.String("check", "", "verify exact fixture against this path")
	flag.Parse()
	apKey, psKey, agentKey := key("ap"), key("ps"), key("agent")
	agentJWK := jwk(agentKey)
	cnf := map[string]any{"jwk": agentJWK}
	agentToken := jwt(apKey, "aa-agent+jwt", "ap-test", map[string]any{
		"iss": ap, "dwk": "aauth-agent.json", "sub": "aauth:fixture-agent@ap.example",
		"jti": "at-fixture-01", "iat": issued, "exp": issued + 1800, "ps": ps, "cnf": cnf,
	})
	personToken := jwt(psKey, "aa-person+jwt", "ps-test", map[string]any{
		"iss": ps, "dwk": "aauth-person.json", "aud": resource, "sub": sub,
		"jti": "pt-fixture-01", "iat": issued + 1, "exp": issued + 1201, "cnf": cnf,
	})
	// UTF-8 and one final LF are deliberate; reserializing changes the signed bytes.
	resourceBody := []byte("{\"member_view\":\"会員向け\",\"limit\":2}\n")
	vectors := []request{
		signed(agentKey, "agent_to_ps", "POST", "ps.example", "/person", agentToken,
			[]byte(`{"resource":"https://resource.example"}`), issued+1),
		signed(agentKey, "person_to_resource_get", "GET", "resource.example", "/members/items?section=%E8%8C%B6&limit=2", personToken, nil, issued+2),
		signed(agentKey, "person_to_resource_post", "POST", "resource.example", "/members/search", personToken, resourceBody, issued+3),
	}
	verifyJWT(agentToken, apKey, agentJWK["x"])
	verifyJWT(personToken, psKey, agentJWK["x"])
	for _, r := range vectors {
		raw := strings.TrimPrefix(r.Headers["signature"], "sig=:")
		sig, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(raw, ":"))
		check(err == nil && ed25519.Verify(agentKey.Public().(ed25519.PublicKey), []byte(r.SignatureBase), sig))
	}
	fixture := map[string]any{
		"profile": "AAuth 1.0 draft 00; offline positive Person Identity test vectors",
		"now":     issued + 4,
		"discovery": map[string]any{
			ap + "/.well-known/aauth-agent.json": map[string]string{"issuer": ap, "jwks_uri": ap + "/keys"},
			ap + "/keys":                         map[string]any{"keys": []any{publishedKey(apKey, "ap-test")}},
			ps + "/.well-known/aauth-person.json": map[string]string{
				"issuer": ps, "jwks_uri": ps + "/keys", "person_token_endpoint": ps + "/person", "auth_token_endpoint": ps + "/token"},
			ps + "/keys": map[string]any{"keys": []any{publishedKey(psKey, "ps-test")}},
			resource + "/.well-known/aauth-resource.json": map[string]any{
				"issuer": resource, "access_mode": "person-token",
				"additional_signature_components": []string{"content-digest", "content-type"}},
		},
		"person_response": map[string]any{"status": 200, "headers": map[string]string{"content-type": "application/json"},
			"body": map[string]any{"person_token": personToken, "expires_in": 1200}},
		"person_required":   map[string]any{"status": 401, "headers": map[string]string{"aauth-requirement": "requirement=person-token"}},
		"expected_identity": map[string]string{"issuer": ps, "audience": resource, "subject": sub},
		"requests":          vectors,
	}
	out, err := json.MarshalIndent(fixture, "", "  ")
	check(err == nil)
	out = append(out, '\n')
	if *verify != "" {
		old, err := os.ReadFile(*verify)
		check(err == nil && bytes.Equal(old, out))
		fmt.Fprintln(os.Stderr, "PASS: deterministic fixture; 2 JWT proofs and 3 HTTP signatures verified")
		return
	}
	_, err = os.Stdout.Write(out)
	check(err == nil)
}
