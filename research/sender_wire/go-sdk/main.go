// Controlled draft -11 overlap: use aauth-go as the independent signer/verifier.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/golang-jwt/jwt/v5"
)

const (
	authority           = "shop.example"
	goIssuer            = "https://go-sender.example"
	goIdentity          = "aauth:test@go-sender.example"
	rubyFixtureIssuer   = "https://python-sender.example"
	rubyFixtureIdentity = "aauth:test@python-sender.example"
)

type wireRequest struct {
	Method    string            `json:"method"`
	Authority string            `json:"authority"`
	Target    string            `json:"target"`
	Headers   map[string]string `json:"headers"`
	Body      *string           `json:"body_b64"`
}
type wireBatch struct {
	Issuer   string        `json:"issuer"`
	Identity string        `json:"agent_id"`
	Now      int64         `json:"now"`
	JWKS     aauth.JWKS    `json:"jwks"`
	Requests []wireRequest `json:"requests"`
}
type fixedResolver struct{ jwk aauth.JWK }

func (r fixedResolver) ResolveKey(_ context.Context, iss, dwk, kid string, _ *aauth.JWK) (crypto.PublicKey, error) {
	if iss != rubyFixtureIssuer || dwk != "aauth-agent.json" || kid != r.jwk.Kid || kid != "python-interop-issuer" {
		return nil, errors.New("unexpected synthetic issuer or key")
	}
	return r.jwk.PublicKey()
}
func generate() error {
	issuerPub, issuerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	agentPub, agentKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	issuerJWK, agentJWK := aauth.NewEd25519JWK(issuerPub), aauth.NewEd25519JWK(agentPub)
	now := time.Now().UTC().Truncate(time.Second)
	claims := aauth.AgentClaims{
		DWK: "aauth-agent.json", Cnf: aauth.Cnf{JWK: &agentJWK},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: goIssuer, Subject: goIdentity, ID: "go-sender-fixture",
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		},
	}
	token, err := aauth.MintAgentToken(claims, issuerKey, issuerJWK.Kid)
	if err != nil {
		return err
	}
	data := wireBatch{Issuer: goIssuer, Identity: goIdentity, Now: now.Unix(), JWKS: aauth.JWKS{Keys: []aauth.JWK{issuerJWK}}}
	for _, method := range []string{"GET", "POST"} {
		var body io.Reader
		var encoded *string
		var components []string
		if method == "POST" {
			const content = "{\"tea\":\"玄米茶\",\"quantity\":5}\n"
			body = strings.NewReader(content)
			value := base64.StdEncoding.EncodeToString([]byte(content))
			encoded = &value
			components = []string{"content-digest", "content-type"}
		}
		req, err := http.NewRequest(method, "https://"+authority+"/prices/tea?tag=first&tag=%E8%8C%B6", body)
		if err != nil {
			return err
		}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/json")
		}
		aauth.AttachSignatureKey(req, token)
		if err := aauth.SignRequestCovering(req, agentKey, agentJWK.Kid, components); err != nil {
			return err
		}
		headers := map[string]string{}
		for field, values := range req.Header {
			if len(values) != 1 {
				return errors.New("unexpected multi-value signed header")
			}
			headers[field] = values[0]
		}
		data.Requests = append(data.Requests, wireRequest{Method: method, Authority: authority, Target: req.URL.RequestURI(), Headers: headers, Body: encoded})
	}
	// The upstream signer uses the actual clock, possibly one second ahead of issuance.
	data.Now = time.Now().Unix()
	return json.NewEncoder(os.Stdout).Encode(data)
}

func verify() error {
	var data wireBatch
	if err := json.NewDecoder(os.Stdin).Decode(&data); err != nil {
		return err
	}
	if data.Issuer != rubyFixtureIssuer || data.Identity != rubyFixtureIdentity || len(data.JWKS.Keys) != 1 {
		return errors.New("unexpected synthetic issuer or identity")
	}
	count := map[string]int{}
	for _, wire := range data.Requests {
		if (wire.Method != "GET" && wire.Method != "POST") || wire.Authority != authority {
			return errors.New("unexpected request method or authority")
		}
		var read io.Reader
		var body []byte
		if wire.Body != nil {
			var err error
			body, err = base64.StdEncoding.DecodeString(*wire.Body)
			if err != nil {
				return err
			}
			read = bytes.NewReader(body)
		}
		req, err := http.NewRequest(wire.Method, "https://"+authority+wire.Target, read)
		if err != nil {
			return err
		}
		if req.URL.RequestURI() != wire.Target {
			return errors.New("Go URL differs from exact signed target")
		}
		for field, value := range wire.Headers {
			req.Header.Set(field, value)
		}
		var components []string
		if strings.Contains(wire.Target, "?") {
			components = []string{"@query"}
		}
		claims, err := aauth.VerifyAndExtractAgent(context.Background(), req, aauth.VerifyAgentTokenOptions{
			Resolver: fixedResolver{jwk: data.JWKS.Keys[0]}, RequireProviderClaims: true,
			Signature: aauth.RequestVerifyOptions{Authority: authority, RequireBodyCoverage: true, RequiredComponents: components},
		})
		if err != nil {
			return fmt.Errorf("Go rejected Ruby %s request: %w", wire.Method, err)
		}
		if claims.Subject != rubyFixtureIdentity {
			return errors.New("wrong verified agent identity")
		}
		if wire.Method == "POST" {
			actual, err := io.ReadAll(req.Body)
			if err != nil || !bytes.Equal(body, actual) {
				return errors.New("unexpected verified POST body")
			}
		}
		count[wire.Method]++
		fmt.Printf("PASS Ruby -> Go: %s %s\n", wire.Method, wire.Target)
	}
	if count["GET"] != 2 || count["POST"] != 2 {
		return errors.New("incomplete Ruby request matrix")
	}
	fmt.Println("PASS Ruby -> upstream Go: 2 GET, 2 POST (issuer token, HTTP signature and exact body)")
	return nil
}

func main() {
	if len(os.Args) != 2 {
		panic("usage: interop generate|verify")
	}
	var err error
	switch os.Args[1] {
	case "generate":
		err = generate()
	case "verify":
		err = verify()
	default:
		err = errors.New("unexpected action")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
