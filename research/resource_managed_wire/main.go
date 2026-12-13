package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	aauth "gitlab.com/sidecat-dev/aauth-go"
	agent "gitlab.com/sidecat-dev/aauth-go/agent"
	"gitlab.com/sidecat-dev/aauth-go/agentprovider"
	"gitlab.com/sidecat-dev/aauth-go/jose"
	"gitlab.com/sidecat-dev/aauth-go/resource"
	"gitlab.com/sidecat-dev/aauth-go/signaturekey"
)

const ap = "https://agents.example"
const origin = "https://resource.example"
const goIdentity = "aauth:go-reader@agents.example"
const rubyIdentity = "aauth:ruby-reader@agents.example"
const payload = `{"query":"お茶"}`

type wire struct {
	Action      string      `json:"action,omitempty"`
	Method      string      `json:"method,omitempty"`
	Target      string      `json:"target,omitempty"`
	Headers     http.Header `json:"headers,omitempty"`
	Body        []byte      `json:"body,omitempty"`
	Status      int         `json:"status,omitempty"`
	Session     string      `json:"session,omitempty"`
	Interaction bool        `json:"interaction,omitempty"`
	Error       string      `json:"error,omitempty"`
}
type bridge struct {
	enc   *json.Encoder
	dec   *json.Decoder
	stdin io.WriteCloser
}

func (b bridge) call(w any) (wire, error) {
	if err := b.enc.Encode(w); err != nil {
		return wire{}, err
	}
	var received wire
	if err := b.dec.Decode(&received); err != nil {
		return wire{}, err
	}
	if received.Error != "" {
		return wire{}, errors.New(received.Error)
	}
	return received, nil
}
func (b bridge) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme+"://"+r.URL.Host != origin {
		return nil, errors.New("unexpected transport origin")
	}
	var body []byte
	if r.Body != nil {
		defer r.Body.Close()
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if err != nil {
			return nil, err
		}
	}
	w, err := b.call(wire{Action: "handle", Method: r.Method, Target: r.URL.RequestURI(), Headers: r.Header, Body: body})
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: w.Status, Status: fmt.Sprintf("%d %s", w.Status, http.StatusText(w.Status)), Header: w.Headers,
		Body: io.NopCloser(bytes.NewReader(w.Body)), Request: r}, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "interop failed:", err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: interop /path/to/ruby")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	clock := aauth.ClockFunc(func() time.Time { return now })
	_, providerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	_, goPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	providerKey, err := jose.NewEd25519SigningKey("test-provider", providerPrivate)
	if err != nil {
		return err
	}
	goKey, err := jose.NewEd25519SigningKey("test-go-client", goPrivate)
	if err != nil {
		return err
	}
	var issuance atomic.Int64
	provider, err := agentprovider.New(agentprovider.Config{Issuer: ap, SigningKey: providerKey, Clock: clock, NewID: func() string { return fmt.Sprintf("test-agent-token-%d", issuance.Add(1)) }})
	if err != nil {
		return err
	}
	goToken, err := provider.Issue(ctx, aauth.AgentTokenRequest{Agent: goIdentity, PublicKey: goKey.PublicJWK(), Lifetime: time.Hour})
	if err != nil {
		return err
	}
	_, rubyPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	rubyKey, err := jose.NewEd25519SigningKey("test-ruby-client", rubyPrivate)
	if err != nil {
		return err
	}
	rubyToken, err := provider.Issue(ctx, aauth.AgentTokenRequest{Agent: rubyIdentity, PublicKey: rubyKey.PublicJWK(), Lifetime: time.Hour})
	if err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rubyPrivate)
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, os.Args[1], "bridge.rb")
	stdin, err := command.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	command.Stderr = os.Stderr
	if err = command.Start(); err != nil {
		return err
	}
	defer func() { stdin.Close(); command.Wait() }()
	b := bridge{json.NewEncoder(stdin), json.NewDecoder(stdout), stdin}
	_, err = b.call(map[string]any{"action": "init", "now": now.Unix(), "private_key": pkcs8, "agent_token": rubyToken, "issuer_key": providerKey.PublicJWK()})
	if err != nil {
		return fmt.Errorf("Ruby init: %w", err)
	}
	resolver := signaturekey.StaticKeyResolver{{Issuer: ap, DiscoveryDocument: aauth.AgentDiscoveryDocument, KeyID: providerKey.ID()}: providerKey.PublicJWK()}
	if err = goAgent(ctx, goKey, goToken, resolver, clock, b); err != nil {
		return fmt.Errorf("Go Agent → Ruby Resource: %w", err)
	}
	fmt.Println("PASS Go Agent → Ruby Resource: interaction, poll, protected GET, credential rotation and protected POST")
	if err = rubyAgent(ctx, resolver, clock, b); err != nil {
		return fmt.Errorf("Ruby Agent → Go Resource: %w", err)
	}
	fmt.Println("PASS Ruby Agent → Go Resource: interaction, poll, protected GET and POST")
	return nil
}
func goAgent(ctx context.Context, key jose.SigningKey, token string, resolver signaturekey.KeyResolver, clock aauth.Clock, b bridge) error {
	reader, err := agent.New(ctx, agent.Config{Identifier: goIdentity, SigningKey: key, AgentToken: token, KeyResolver: resolver, HTTPClient: &http.Client{Transport: b}, Clock: clock})
	if err != nil {
		return err
	}
	request, _ := http.NewRequestWithContext(ctx, "GET", origin+"/records", nil)
	headers := http.Header{}
	headers.Set("AAuth-Capabilities", "interaction")
	request.Header = headers.Clone()
	components := []string{"aauth-capabilities"}
	started, err := reader.BeginResourceSessionWithComponents(ctx, request, components)
	if err != nil {
		return err
	}
	pending, ok := started.Pending()
	if !ok {
		return errors.New("expected pending")
	}
	if _, err = b.call(wire{Action: "approve", Target: pending.InteractionURL(), Session: pending.InteractionCode()}); err != nil {
		return err
	}
	terminal, err := reader.PollResourceSessionWithComponents(ctx, pending, headers, components)
	if err != nil {
		return err
	}
	session, ok := terminal.Session()
	if !ok {
		return errors.New("no session after poll")
	}
	if response, ok := terminal.Response(); ok {
		response.Body.Close()
	}
	for _, method := range []string{"GET", "POST"} {
		var content io.Reader
		if method == "POST" {
			content = strings.NewReader(payload)
		}
		request, _ = http.NewRequestWithContext(ctx, method, origin+"/records", content)
		var additional []string
		if method == "POST" {
			request.Header.Set("Content-Type", "application/json")
			additional = []string{"content-type", "content-digest"}
		}
		result, err := reader.DoWithResourceSessionWithComponents(ctx, request, session, additional)
		if err != nil {
			return err
		}
		response, ok := result.Response()
		if !ok {
			return errors.New("missing protected response")
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || string(body) != goIdentity {
			return fmt.Errorf("protected %s: status %d or identity mismatch", method, response.StatusCode)
		}
		if method == "GET" {
			updated, ok := result.Session()
			if !ok || updated.Token() == session.Token() {
				return errors.New("first protected response did not rotate session")
			}
			session = updated
		}
	}
	return nil
}

func rubyAgent(ctx context.Context, resolver signaturekey.KeyResolver, clock aauth.Clock, b bridge) error {
	srv, err := resource.NewResourceManaged(resource.ResourceManagedConfig{
		Issuer: origin, KeyResolver: resolver, Clock: clock, ScopeDescriptions: map[string]string{"records.read": "Read synthetic records"},
		RequiredScopes: func(*http.Request) []string { return []string{"records.read"} },
		Interaction:    resource.SessionInteractionPolicy{URL: origin + "/interaction", Lifetime: time.Minute, MaximumCodeAttempts: 3},
		Sessions:       newMemorySessionStore(),
		Protected: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := resource.SessionPrincipalFromContext(r.Context())
			if !ok || p.Agent != rubyIdentity {
				w.WriteHeader(500)
				return
			}
			if r.Method == "POST" {
				body, e := io.ReadAll(r.Body)
				if e != nil || string(body) != payload {
					w.WriteHeader(500)
					return
				}
			}
			fmt.Fprint(w, p.Agent)
		}),
	})
	if err != nil {
		return err
	}
	send := func(request wire) (wire, error) {
		out, e := b.call(request)
		if e != nil {
			return wire{}, e
		}
		req, e := http.NewRequestWithContext(ctx, out.Method, origin+out.Target, bytes.NewReader(out.Body))
		if e != nil {
			return wire{}, e
		}
		for name, values := range out.Headers {
			for _, value := range values {
				req.Header.Add(name, value)
			}
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return wire{Action: "parse", Target: out.Target, Status: rec.Code, Headers: rec.Header(), Body: rec.Body.Bytes()}, nil
	}
	initial, err := send(wire{Action: "sign", Method: "GET", Target: "/records", Interaction: true})
	if err != nil {
		return err
	}
	if initial.Status != 202 {
		return fmt.Errorf("initial status %d", initial.Status)
	}
	pending, err := b.call(initial)
	if err != nil {
		return err
	}
	u, err := url.Parse(pending.Target)
	if err != nil {
		return err
	}
	ref := strings.TrimPrefix(u.Path, "/interaction/")
	interaction, err := srv.ConsumeSessionInteractionCode(ctx, ref, pending.Session)
	if err != nil {
		return err
	}
	if err = srv.ApproveSessionInteraction(ctx, interaction, resource.SessionGrant{Subject: "user-1", Scope: []string{"records.read"}, Lifetime: time.Minute}); err != nil {
		return err
	}
	terminal, err := send(wire{Action: "sign", Method: "GET", Target: pending.Method})
	if err != nil {
		return err
	}
	if terminal.Status != 200 {
		return fmt.Errorf("terminal status %d", terminal.Status)
	}
	session, err := b.call(terminal)
	if err != nil {
		return err
	}
	if session.Session == "" {
		return errors.New("missing session")
	}
	for _, method := range []string{"GET", "POST"} {
		var body []byte
		if method == "POST" {
			body = []byte(payload)
		}
		result, err := send(wire{Action: "sign", Method: method, Target: "/records", Body: body, Session: session.Session})
		if err != nil {
			return err
		}
		if result.Status != 200 || string(result.Body) != rubyIdentity {
			return fmt.Errorf("protected %s: status %d or identity mismatch", method, result.Status)
		}
	}
	return nil
}
