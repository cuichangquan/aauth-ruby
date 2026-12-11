// Controlled -11 overlap fixture; no HTTP traffic leaves this signer.
package main

import (
    "crypto/ed25519"
    "crypto/sha256"
    "encoding/base64"
    "encoding/json"
    "net/http"
    "os"
    "regexp"
    "strconv"
    "strings"
    "time"

    aauth "github.com/aauth-dev/aauth-go"
    "github.com/golang-jwt/jwt/v5"
)

func fixtureKey(label string) ed25519.PrivateKey {
    seed := sha256.Sum256([]byte("public go SDK fixture:" + label))
    return ed25519.NewKeyFromSeed(seed[:])
}

func main() {
    const issuer, identity, authority = "https://go-sdk.example", "aauth:interop@go-sdk.example", "shop.example"
    const target = "/prices/tea?tag=go&tag=%E8%8C%B6"
    const body = "{\"tea\":\"玄米茶\",\"quantity\":6}\n"
    issuerKey, agentKey := fixtureKey("issuer"), fixtureKey("agent")
    issuerJWK := aauth.NewEd25519JWK(issuerKey.Public().(ed25519.PublicKey))
    agentJWK := aauth.NewEd25519JWK(agentKey.Public().(ed25519.PublicKey))
    now := time.Now().UTC().Truncate(time.Second)
    claims := aauth.AgentClaims{
        DWK: "aauth-agent.json", Cnf: aauth.Cnf{JWK: &agentJWK},
        RegisteredClaims: jwt.RegisteredClaims{Issuer: issuer, Subject: identity,
            ID: "go-sdk-fixture", IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(5*time.Minute))},
    }
    token, err := aauth.MintAgentToken(claims, issuerKey, issuerJWK.Kid)
    if err != nil { panic(err) }
    req, err := http.NewRequest(http.MethodPost, "https://"+authority+target, strings.NewReader(body))
    if err != nil { panic(err) }
    req.Header.Set("Content-Type", "application/json")
    aauth.AttachSignatureKey(req, token)
    if err := aauth.SignRequestCovering(req, agentKey, agentJWK.Kid, []string{"content-digest", "content-type"}); err != nil { panic(err) }
    headers := map[string]string{}
    for field, values := range req.Header { headers[field] = values[0] }
    createdMatch := regexp.MustCompile(`(?:^|;)created=([0-9]+)(?:;|$)`).FindStringSubmatch(req.Header.Get("Signature-Input"))
    if len(createdMatch) != 2 { panic("created timestamp missing") }
    created, err := strconv.ParseInt(createdMatch[1], 10, 64)
    if err != nil { panic(err) }
    output := map[string]any{"language": "go-sdk", "now": created, "issuer": issuer, "agent_id": identity,
        "method": req.Method, "authority": req.URL.Host, "target": req.URL.RequestURI(),
        "body_b64": base64.StdEncoding.EncodeToString([]byte(body)), "headers": headers, "jwks": aauth.JWKS{Keys: []aauth.JWK{issuerJWK}}}
    encoder := json.NewEncoder(os.Stdout)
    encoder.SetIndent("", "  ")
    if err := encoder.Encode(output); err != nil { panic(err) }
}
