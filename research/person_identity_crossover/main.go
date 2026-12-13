// Local Person Identity smoke adapted from Sidecat Go example/threeparty at ca7b1026f01e (MIT).
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"time"

	aauth "gitlab.com/sidecat-dev/aauth-go"
	clientagent "gitlab.com/sidecat-dev/aauth-go/agent"
	"gitlab.com/sidecat-dev/aauth-go/agentprovider"
	"gitlab.com/sidecat-dev/aauth-go/jose"
	"gitlab.com/sidecat-dev/aauth-go/personserver"
	"gitlab.com/sidecat-dev/aauth-go/resource"
	"gitlab.com/sidecat-dev/aauth-go/signaturekey"
)

const (
	agentProviderID = "https://agents.example"
	agentID         = "aauth:reader@agents.example"
	personServerID  = "https://person.example"
	resourceID      = "https://resource.example"
)

func main() {
	now := time.Date(2026, 8, 30, 20, 0, 0, 0, time.UTC)
	clock := aauth.ClockFunc(func() time.Time { return now })
	providerKey := newSigningKey("agent-provider-key")
	agentKey := newSigningKey("agent-key")
	rubyKey, rubyPEM := newRubyKey()
	personKey := newSigningKey("person-server-key")
	network := newLogicalTransport()
	httpClient := &http.Client{Transport: network}
	resolver := must(signaturekey.NewHTTPKeyResolver(signaturekey.HTTPKeyResolverConfig{
		Client: httpClient, Clock: clock, Admit: network.Admit,
		// The in-memory network makes no connection. Leave this unset with a
		// network transport, so the resolver checks every destination.
		TransportEnforcesEgress: true,
	}))

	provider := must(agentprovider.New(agentprovider.Config{
		Issuer: agentProviderID, SigningKey: providerKey, Clock: clock,
		NewID: func() string { return "agent-token-1" },
	}))
	agentToken := must(provider.Issue(context.Background(), aauth.AgentTokenRequest{
		Agent: agentID, PersonServer: personServerID,
		PublicKey: agentKey.PublicJWK(), Lifetime: time.Hour,
	}))
	rubyAgent := "aauth:ruby-reader@agents.example"
	rubyAgentToken := must(provider.Issue(context.Background(), aauth.AgentTokenRequest{Agent: rubyAgent, PersonServer: personServerID, PublicKey: rubyKey.PublicJWK(), Lifetime: time.Hour}))
	ids := []string{"person-token-1", "person-token-2"}
	people := must(personserver.NewPSAuthorization(personserver.PSAuthorizationConfig{
		Issuer: personServerID, SigningKey: personKey,
		KeyResolver: resolver, Clock: clock, Tokens: newMemoryTokenStore(),
		NewID: func() string {
			id := ids[0]
			ids = ids[1:]
			return id
		},
		BindPerson: func(_ context.Context, request personserver.PersonTokenRequest) (personserver.Person, error) {
			if (request.Agent != agentID && request.Agent != rubyAgent) || request.Resource != resourceID {
				return personserver.Person{}, errors.New("unexpected person-token request")
			}
			return personserver.Person{Subject: "person-123", Lifetime: time.Hour}, nil
		},
		Authorize: func(_ context.Context, _ personserver.AuthorizationRequest) (personserver.AuthorizationDecision, error) {
			log.Fatal("unexpected authorization operation")
			return personserver.AuthorizationDecision{}, errors.New("authorization is outside this smoke test")
		},
	}))
	const fixtureBody = `{"label":"茶","quantity":3}`
	protected := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		principal, ok := resource.PersonPrincipalFromContext(request.Context())
		if !ok || principal.PersonServer != personServerID || principal.Subject != "person-123" {
			http.Error(response, "unexpected principal", http.StatusInternalServerError)
			return
		}
		if request.Method == http.MethodPost && string(must(io.ReadAll(request.Body))) != fixtureBody {
			http.Error(response, "body bytes differ", http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(response, "verified %s %s %s", request.Method, principal.PersonServer, principal.Subject)
	})
	protectedResource := must(resource.NewPersonIdentity(resource.PersonIdentityConfig{
		Issuer: resourceID, KeyResolver: resolver, Clock: clock, MaxSignedBodyBytes: 65536,
		ResolvePerson: func(_ context.Context, identity resource.PersonIdentity, _ resource.PersonContext) error {
			if identity.Issuer != personServerID || identity.Subject != "person-123" {
				return errors.New("unrecognized person identity")
			}
			return nil
		},
		Protected: protected,
	}))

	network.Handle(agentProviderID, provider.Handler())
	network.Handle(personServerID, people.Handler())
	network.Handle(resourceID, protectedResource.Handler())

	reader := must(clientagent.New(context.Background(), clientagent.Config{
		Identifier: agentID, SigningKey: agentKey, AgentToken: agentToken,
		KeyResolver: resolver, HTTPClient: httpClient, Clock: clock,
	}))
	ctx := context.Background()
	personResult := must(reader.PersonToken(ctx, clientagent.PersonTokenRequest{
		PersonServer: personServerID, Resource: resourceID,
	}))
	personToken, ok := personResult.Token()
	if !ok {
		log.Fatal("example Person Server unexpectedly required interaction")
	}

	if len(os.Args) != 2 {
		log.Fatal("expected Ruby executable")
	}
	ruby := startRuby(os.Args[1])
	defer ruby.close()
	ruby.respond(message{Operation: "setup", Now: now.Unix(), Token: rubyAgentToken, KeyPEM: rubyPEM}, httpClient)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		body := []byte(nil)
		if method == http.MethodPost {
			body = []byte(fixtureBody)
		}
		request := must(http.NewRequestWithContext(ctx, method, resourceID+"/members/tea", bytes.NewReader(body)))

		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
		}
		if err := signaturekey.SignJWTRequest(request, agentKey, personToken, clock); err != nil {
			log.Fatal(err)
		}
		result := ruby.respond(message{Operation: "verify", URL: request.URL.String(), Method: method, Headers: collapse(request.Header), Body: body}, httpClient)
		if result.Issuer != personServerID || result.Subject != "person-123" || !bytes.Equal(result.Body, body) {
			log.Fatal("Ruby Resource authenticated an unexpected principal or byte sequence")
		}
		fmt.Printf("PASS Sidecat Go Agent -> Ruby Resource: %s, directed identity and exact body\n", method)
	}
	ruby.respond(message{Operation: "acquire"}, httpClient)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		body := []byte(nil)
		if method == http.MethodPost {
			body = []byte(fixtureBody)
		}
		p := ruby.respond(message{Operation: "sign", Method: method, URL: resourceID + "/members/tea", Body: body}, httpClient)
		if p.URL != resourceID+"/members/tea" || p.Method != method || !bytes.Equal(p.Body, body) {
			log.Fatal("Ruby Agent returned an unexpected snapshot")
		}
		response := serve(p, httpClient)
		if response.Status != 200 || string(response.Body) != "verified "+method+" "+personServerID+" person-123" {
			log.Fatalf("Go Resource did not accept Ruby %s Person proof (status %d)", method, response.Status)
		}
		fmt.Printf("PASS Ruby Agent -> Sidecat Go Resource: %s, directed identity and exact body\n", method)
	}
}

func newRubyKey() (jose.SigningKey, string) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	der := must(x509.MarshalPKCS8PrivateKey(privateKey))
	return must(jose.NewEd25519SigningKey("ruby-agent-key", privateKey)), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func newSigningKey(id string) jose.SigningKey {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return must(jose.NewEd25519SigningKey(id, privateKey))
}

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return value
}

type memoryTokenStore struct {
	mu      sync.Mutex
	records map[string]personserver.PersonTokenRecord
}

func newMemoryTokenStore() *memoryTokenStore {
	return &memoryTokenStore{records: make(map[string]personserver.PersonTokenRecord)}
}

func (store *memoryTokenStore) Commit(_ context.Context, record personserver.PersonTokenRecord) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	key := record.PersonServer + "\x00" + record.JTI
	if _, exists := store.records[key]; exists {
		return errors.New("person-token record already exists")
	}
	store.records[key] = record
	return nil
}

func (store *memoryTokenStore) Load(_ context.Context, issuer, tokenID string) (personserver.PersonTokenRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, ok := store.records[issuer+"\x00"+tokenID]
	if !ok {
		return personserver.PersonTokenRecord{}, personserver.ErrPersonTokenNotFound
	}
	return record, nil
}

type logicalTransport struct {
	mu     sync.RWMutex
	routes map[string]http.Handler
}

func newLogicalTransport() *logicalTransport {
	return &logicalTransport{routes: make(map[string]http.Handler)}
}

func (transport *logicalTransport) Handle(origin string, handler http.Handler) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.routes[origin] = handler
}

func (transport *logicalTransport) Admit(_ context.Context, endpoint string) error {
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	origin := request.URL.Scheme + "://" + request.URL.Host
	transport.mu.RLock()
	_, ok := transport.routes[origin]
	transport.mu.RUnlock()
	if !ok {
		return fmt.Errorf("discovery is not admitted for %s", origin)
	}
	return nil
}

func (transport *logicalTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	origin := request.URL.Scheme + "://" + request.URL.Host
	transport.mu.RLock()
	handler := transport.routes[origin]
	transport.mu.RUnlock()
	if handler == nil {
		return nil, fmt.Errorf("no handler for %s", origin)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	response := recorder.Result()
	response.Request = request
	return response, nil
}
