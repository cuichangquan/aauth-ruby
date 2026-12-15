package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	aauth "gitlab.com/sidecat-dev/aauth-go"
	"gitlab.com/sidecat-dev/aauth-go/accessserver"
	"gitlab.com/sidecat-dev/aauth-go/jose"
	"gitlab.com/sidecat-dev/aauth-go/signaturekey"
)

const (
	as       = "https://as.example"
	ps       = "https://ps.example"
	ap       = "https://ap.example"
	resource = "https://resource.example"
	agent    = "aauth:reader@ap.example"
	subject  = "synthetic-person"
	scope    = "orders:read"
	target   = "/token"
	maxFrame = 64 * 1024
)

type frame struct {
	Method  string            `json:"method,omitempty"`
	Target  string            `json:"target,omitempty"`
	Headers map[string]string `json:"headers"`
	Body    []byte            `json:"body_base64"`
}

type input struct {
	Now  int64  `json:"now"`
	Auth string `json:"auth_token"`
}

type output struct {
	Calls []frame `json:"calls"`
	Wire  frame   `json:"wire"`
}

func check(ok bool, step string) {
	if !ok {
		fmt.Fprintln(os.Stderr, step)
		os.Exit(1)
	}
}

func key(role string) jose.SigningKey {
	seed := sha256.Sum256([]byte("aauth-v080-sidecat-local-fixture:" + role))
	k, err := jose.NewEd25519SigningKey(role+"-test", ed25519.NewKeyFromSeed(seed[:]))
	check(err == nil, "fixture key unavailable")
	return k
}

func keys() signaturekey.StaticKeyResolver {
	out := signaturekey.StaticKeyResolver{}
	for _, ref := range []struct{ issuer, role, document string }{
		{ap, "ap", aauth.AgentDiscoveryDocument},
		{ps, "ps", aauth.PersonDiscoveryDocument},
		{as, "as", aauth.AccessDiscoveryDocument},
		{resource, "resource", aauth.ResourceDiscoveryDocument},
	} {
		out[signaturekey.StaticKeyReference{
			Issuer: ref.issuer, DiscoveryDocument: ref.document, KeyID: ref.role + "-test",
		}] = key(ref.role).PublicJWK()
	}
	return out
}

func request(w frame) *http.Request {
	req := httptest.NewRequest(http.MethodPost, as+target, bytes.NewReader(w.Body))
	for name, value := range w.Headers {
		req.Header.Set(name, value)
	}
	return req
}

func assertGrant(compact string, resolver signaturekey.KeyResolver, clock aauth.Clock, notAfter int64) {
	grant, err := aauth.VerifyAuthToken(context.Background(), compact, resolver, clock)
	check(err == nil, "Go could not verify AS grant")
	check(grant.Issuer == as && grant.DWK == aauth.AccessDiscoveryDocument &&
		grant.Audience == resource && grant.PersonServer == ps && grant.Subject == subject &&
		grant.Confirmation.JWK.Equal(key("agent").PublicJWK()) && grant.Scope == scope &&
		grant.ExpiresAt <= notAfter, "Go got unexpected grant claims")
}

func capture(req *http.Request, body []byte) frame {
	h := make(map[string]string)
	for name, values := range req.Header {
		check(len(values) == 1, "unexpected Go wire header list")
		h[strings.ToLower(name)] = values[0]
	}
	return frame{Method: req.Method, Target: req.URL.RequestURI(), Headers: h, Body: body}
}

func signResourceCalls(grant string, clock aauth.Clock) []frame {
	params := []frame{
		{Method: "GET", Target: "/orders?limit=2"},
		{Method: "POST", Target: "/orders/search", Body: []byte("{\"query\":\"紅茶\"}\n")},
	}
	for i, item := range params {
		req := httptest.NewRequest(item.Method, resource+item.Target, bytes.NewReader(item.Body))
		if item.Method == "POST" {
			req.Header.Set("Content-Type", "application/json")
		}
		err := signaturekey.SignJWTRequest(req, key("agent"), grant, clock)
		check(err == nil, "Go Agent signing failed")
		params[i] = capture(req, item.Body)
	}
	return params
}

func mintExchange(clock aauth.Clock) []byte {
	now := clock.Now()
	agentKey := key("agent").PublicJWK()
	agentJKT, err := agentKey.Thumbprint()
	check(err == nil, "Go Agent thumbprint failed")
	person, err := aauth.MintPersonToken(key("ps"), aauth.PersonTokenClaims{
		Issuer: ps, Audience: resource, Subject: subject, DWK: aauth.PersonDiscoveryDocument,
		Confirmation: aauth.Confirmation{JWK: agentKey}, JTI: "go-person",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(120 * time.Second).Unix(),
	})
	check(err == nil, "Go Person Token fixture failed")
	agentToken, err := aauth.MintAgentToken(ap, key("ap"), aauth.AgentTokenRequest{
		Agent: agent, PersonServer: ps, PublicKey: agentKey, Lifetime: 180 * time.Second,
	}, now, "go-agent")
	check(err == nil, "Go Agent Token fixture failed")
	resourceToken, err := aauth.MintResourceToken(key("resource"), aauth.ResourceTokenClaims{
		Issuer: resource, DWK: aauth.ResourceDiscoveryDocument, Audience: as, JTI: "go-resource",
		PersonServer: ps, Subject: subject, PresentedJTI: "go-person", AgentJKT: agentJKT,
		Scope: scope, IssuedAt: now.Unix(), ExpiresAt: now.Add(60 * time.Second).Unix(),
	})
	check(err == nil, "Go Resource Token fixture failed")
	body, err := json.MarshalIndent(map[string]string{
		"resource_token": resourceToken, "agent_token": agentToken, "presented_token": person,
	}, "", "  ")
	check(err == nil, "Go exchange JSON failed")
	return append(body, '\n')
}

func serve(clock aauth.Clock, resolver signaturekey.KeyResolver) {
	var calls atomic.Uint32
	access, err := accessserver.New(accessserver.Config{
		Issuer: as, SigningKey: key("as"), KeyResolver: resolver, Clock: clock,
		NewID: func() string { return "go-grant" },
		TrustPersonServer: func(_ context.Context, issuer string) error {
			if issuer != ps {
				return errors.New("unexpected Person Server")
			}
			return nil
		},
		Authorize: func(_ context.Context, p accessserver.AuthorizationRequest) (accessserver.Decision, error) {
			calls.Add(1)
			if p.Resource != resource || p.PersonServer != ps || p.Subject != subject ||
				p.Agent.Identifier != agent || !p.Agent.Confirmation.Equal(key("agent").PublicJWK()) ||
				!slices.Equal(p.Scopes, []string{scope}) {
				return accessserver.Decision{}, errors.New("unexpected policy evidence")
			}
			return accessserver.Decision{Scopes: []string{scope}, Lifetime: 10 * time.Minute}, nil
		},
	})
	check(err == nil, "Go AS configuration failed")
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	check(err == nil, "TLS fixture key failed")
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"as.example"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, private)
	check(err == nil, "TLS fixture certificate failed")
	completed := make(chan struct{}, 1)
	handler := access.Handler()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			select {
			case completed <- struct{}{}:
			default:
			}
		}()
		if r.Method != http.MethodPost || r.Host != "as.example" || r.URL.RequestURI() != target {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.Config.ReadTimeout = 5 * time.Second
	server.Config.WriteTimeout = 5 * time.Second
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}},
	}
	server.StartTLS()
	defer server.Close()
	addr := server.Listener.Addr().String()
	check(strings.HasPrefix(addr, "127.0.0.1:"), "TLS test listener must be loopback")
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	check(json.NewEncoder(os.Stdout).Encode(map[string]string{
		"address": addr, "certificate": string(pemCert),
	}) == nil, "TLS descriptor write failed")
	select {
	case <-completed:
		check(calls.Load() == 1, "Go AS policy did not receive exactly one request")
	case <-time.After(15 * time.Second):
		check(false, "Go AS TLS fixture timed out")
	}
}

func main() {
	var in input
	r := json.NewDecoder(io.LimitReader(os.Stdin, maxFrame))
	r.DisallowUnknownFields()
	check(r.Decode(&in) == nil && in.Now > 0 && len(os.Args) == 2, "invalid fixture input")
	clock := aauth.ClockFunc(func() time.Time { return time.Unix(in.Now, 0).UTC() })
	resolver := keys()
	switch os.Args[1] {
	case "serve":
		serve(clock, resolver)
	case "resource-frames":
		assertGrant(in.Auth, resolver, clock, in.Now+120)
		outbound := mintExchange(clock)
		req := request(frame{Body: outbound, Headers: map[string]string{"Content-Type": "application/json"}})
		err := signaturekey.SignJWKSURIRequest(req, key("ps"), ps, aauth.PersonDiscoveryDocument, clock)
		check(err == nil, "Go PS signing failed")
		frames := output{Wire: capture(req, outbound), Calls: signResourceCalls(in.Auth, clock)}
		check(json.NewEncoder(os.Stdout).Encode(frames) == nil, "output write failed")
	case "verify-ruby":
		assertGrant(in.Auth, resolver, clock, in.Now+120)
	default:
		check(false, "unknown peer mode")
	}
}
