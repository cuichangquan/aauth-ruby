package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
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
)

const resource = "https://resource.example"
const ps = "https://ps.example"
const scope = "orders:read"
const body = "{\"query\":\"紅茶\"}\n"

type frame struct {
	Method  string            `json:"method"`
	Target  string            `json:"target"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body_base64"`
}

type input struct {
	Subject  string  `json:"subject"`
	Auth     string  `json:"auth_token"`
	Requests []frame `json:"requests"`
}

func key(role string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("aauth-draft-00-ps-authorization-public-test-fixture:" + role))
	return ed25519.NewKeyFromSeed(seed[:])
}

type psKey struct{}

func (psKey) ResolveKey(_ context.Context, iss, dwk, kid string, _ *aauth.JWK) (crypto.PublicKey, error) {
	if iss != ps || dwk != "aauth-person.json" || kid != "ps-test" {
		return nil, errors.New("fixture key lookup outside expected trust")
	}
	return key("ps").Public(), nil
}

func ensure(ok bool, label string) {
	if !ok {
		fmt.Fprintln(os.Stderr, label)
		os.Exit(1)
	}
}

func makeRequest(method, target string, b []byte) *http.Request {
	req, err := http.NewRequest(method, resource+target, bytes.NewReader(b))
	ensure(err == nil, "request construction failed")
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func main() {
	var in input
	ensure(json.NewDecoder(io.LimitReader(os.Stdin, 262144)).Decode(&in) == nil, "invalid input frame")
	ensure(len(in.Requests) == 2 && in.Requests[0].Method == "GET" && in.Requests[1].Method == "POST", "wrong test cases")
	for _, f := range in.Requests {
		b, err := base64.StdEncoding.DecodeString(f.Body)
		ensure(err == nil, "body decoding failed")
		req := makeRequest(f.Method, f.Target, b)
		for k, v := range f.Headers {
			req.Header.Set(k, v)
		}
		claims, err := aauth.VerifyAndExtractAuth(context.Background(), req, resource, aauth.AuthTokenVerifyOptions{
			TokenVerifyOptions: aauth.TokenVerifyOptions{Resolver: psKey{}, Signature: aauth.RequestVerifyOptions{
				Authority: "resource.example", RequireBodyCoverage: true, Now: time.Now,
			}},
		})
		if err != nil {
			// The library error can contain wire material. Only name its type.
			fmt.Fprintf(os.Stderr, "Go rejected Ruby %s (%T)\n", f.Method, err)
			os.Exit(1)
		}
		ensure(claims.Issuer == ps && claims.PS == ps && claims.Subject == in.Subject && claims.Scope == scope,
			"Go extracted an unexpected identity or scope")
		if f.Method == "POST" {
			post, err := io.ReadAll(req.Body)
			ensure(err == nil && string(post) == body, "Go lost POST body bytes")
		}
		fmt.Fprintln(os.Stderr, "PASS Ruby -> Go", f.Method)
	}

	out := []frame{}
	for _, method := range []string{"GET", "POST"} {
		target := "/orders?limit=2"
		var b []byte
		if method == "POST" {
			target, b = "/orders/search", []byte(body)
		}
		req := makeRequest(method, target, b)
		aauth.AttachSignatureKey(req, in.Auth)
		ensure(aauth.SignRequest(req, key("agent"), "") == nil, "Go signing failed")
		h := map[string]string{}
		for name, values := range req.Header {
			ensure(len(values) == 1, "unexpected header list")
			h[strings.ToLower(name)] = values[0]
		}
		out = append(out, frame{method, target, h, base64.StdEncoding.EncodeToString(b)})
	}
	ensure(json.NewEncoder(os.Stdout).Encode(out) == nil, "writing output frame failed")
}
