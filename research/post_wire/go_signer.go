// Generates a benign, deterministic draft-00 POST fixture; test keys only.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

const (
	now       = 1800000000
	issuer    = "https://go-issuer.example"
	agentID   = "aauth:interop@go-issuer.example"
	authority = "shop.example"
	target    = "/prices/%74ea?"
	body      = "{\"tea\":\"玄米茶\",\"quantity\":4}\n"
	mediaType = "application/json"
)

func wireJSON(value any) []byte {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return encoded
}

func rawURL(bytes []byte) string { return base64.RawURLEncoding.EncodeToString(bytes) }

func key(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("public go fixture:" + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func jwk(key ed25519.PrivateKey, kid string) map[string]string {
	return map[string]string{"kty": "OKP", "crv": "Ed25519", "alg": "Ed25519", "kid": kid,
		"x": rawURL(key.Public().(ed25519.PublicKey))}
}

func main() {
	issuerKey, agentKey := key("issuer"), key("agent")
	protected := map[string]string{"alg": "Ed25519", "kid": "go-issuer", "typ": "aa-agent+jwt"}
	claims := map[string]any{"iss": issuer, "sub": agentID, "iat": now, "exp": now + 300,
		"jti": "go-controlled-fixture", "dwk": "aauth-agent.json", "cnf": map[string]any{"jwk": jwk(agentKey, "go-agent")}}
	jwtBase := rawURL(wireJSON(protected)) + "." + rawURL(wireJSON(claims))
	token := jwtBase + "." + rawURL(ed25519.Sign(issuerKey, []byte(jwtBase)))

	req, err := http.NewRequest(http.MethodPost, "https://"+authority+target, strings.NewReader(body))
	if err != nil {
		panic(err)
	}
	if !req.URL.ForceQuery || req.URL.RequestURI() != target {
		panic("empty query delimiter or escaped path not preserved")
	}
	hash := sha256.Sum256([]byte(body))
	req.Header.Set("Content-Type", mediaType)
	req.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(hash[:])+":")
	req.Header.Set("Signature-Key", "go=jwt;jwt="+fmt.Sprintf("%q", token))
	covered := []string{"@method", "@authority", "@path", "@query", "content-type", "content-digest", "signature-key"}
	values := map[string]string{"@method": req.Method, "@authority": req.URL.Host,
		"@path": req.URL.EscapedPath(), "@query": "?" + req.URL.RawQuery}
	var names, lines []string
	for _, component := range covered {
		value, derived := values[component]
		if !derived {
			value = req.Header.Get(component)
		}
		names = append(names, fmt.Sprintf("%q", component))
		lines = append(lines, fmt.Sprintf("%q: %s", component, value))
	}
	params := fmt.Sprintf("(%s);created=%d;keyid=\"go-agent\"", strings.Join(names, " "), now)
	signatureBase := strings.Join(append(lines, fmt.Sprintf("\"@signature-params\": %s", params)), "\n")
	sig := ed25519.Sign(agentKey, []byte(signatureBase))
	if !ed25519.Verify(agentKey.Public().(ed25519.PublicKey), []byte(signatureBase), sig) {
		panic("fixture signature self-check failed")
	}
	req.Header.Set("Signature-Input", "go="+params)
	req.Header.Set("Signature", "go=:"+base64.StdEncoding.EncodeToString(sig)+":")
	headers := map[string]string{}
	for name, values := range req.Header {
		headers[name] = values[0]
	}
	out := map[string]any{"language": "go", "now": now, "issuer": issuer, "agent_id": agentID,
		"method": req.Method, "authority": req.URL.Host, "target": req.URL.RequestURI(),
		"body_b64": base64.StdEncoding.EncodeToString([]byte(body)), "signature_base": signatureBase,
		"headers": headers, "jwks": map[string]any{"keys": []any{jwk(issuerKey, "go-issuer")}}}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(out); err != nil {
		panic(err)
	}
}
