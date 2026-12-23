# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth/federated_authorization/resource"
require_relative "../lib/aauth/signer"

class FederatedResourceTest < Minitest::Test
  RESOURCE = "https://orders.example"
  PS = "https://person.example"
  AS = "https://access.example"
  SUBJECT = "directed-member-1"
  READ = "orders:read"
  WRITE = "orders:write"
  Endpoint = AAuth::FederatedAuthorization::Resource

  # Use real Ed25519 HTTP signing with a local fixture credential. No network.
  class FixtureSigner < AAuth::Signer
    private

    def check_token(wire, _public_key)
      [wire, JSON.parse(Base64.urlsafe_decode64(wire.split(".").fetch(1))).fetch("exp"), nil]
    end
  end

  class ReplayStore
    def initialize
      @seen, @mutex = {}, Mutex.new
    end

    def claim(key:, expires_at:)
      @mutex.synchronize do
        return :duplicate if @seen.key?(key)

        @seen[key] = expires_at
        :accepted
      end
    end
  end

  def setup
    @now = 1_797_300_000
    @agent, @resource, @person, @access = Array.new(4) { OpenSSL::PKey.generate_key("ED25519") }
    @retrievals, @observations = [], []
    @status = :active
    @age = 0
    @transport = ->(url) do
      @retrievals << url
      JSON.generate(discovery.fetch(url))
    end
    @handler = Endpoint.new(access_server: AS, **options)
  end

  def test_challenge_targets_access_server_but_preserves_person_server_identity
    result = admit(person_request) { |proof|
      assert_equal :person, proof.credential_kind
      assert_equal [PS, SUBJECT], [proof.issuer, proof.subject]
      Endpoint::Decision.challenge(required_scopes: [READ])
    }
    assert_equal 401, result.status
    refute result.authorized?
    wire = result.response_headers.fetch("AAuth-Requirement").split('"').fetch(1)
    header, claims, signature = wire.split(".")
    assert @resource.verify(nil, Base64.urlsafe_decode64(signature), "#{header}.#{claims}")
    claims = JSON.parse(Base64.urlsafe_decode64(claims))
    assert_equal [RESOURCE, AS, PS, SUBJECT, "person-id", READ],
                 claims.values_at("iss", "aud", "ps", "sub", "presented_jti", "scope")
    refute_includes result.inspect, wire
    assert_equal ["#{PS}/.well-known/aauth-person.json", "#{PS}/jwks"], @retrievals
  end

  def test_access_grant_does_not_authorize_outside_host_policy_and_retains_person_pair
    request = auth_request
    evidence = nil
    denied = admit(request) do |verified|
      evidence = verified
      Endpoint::Decision.deny
    end
    assert_equal 403, denied.status
    refute denied.authorized?
    assert_equal [PS, SUBJECT], [evidence.issuer, evidence.subject]
    assert evidence.frozen?
    assert_equal [{kind: :auth, issuer: AS, jti: "auth-id"}], @observations
    assert_equal ["#{AS}/.well-known/aauth-access.json", "#{AS}/jwks"], @retrievals
    accepted = admit(request)
    assert accepted.authorized?, accepted.error.inspect
    assert_equal [READ], accepted.evidence.scopes
    assert_equal [PS, SUBJECT], [accepted.evidence.issuer, accepted.evidence.subject]
    refute admit(request) { Endpoint::Decision.allow(required_scopes: [WRITE]) }.authorized?
  end

  def test_access_grant_signed_for_other_person_server_never_reaches_policy
    wire = credential(kind: :auth, ps: "https://other-person.example")
    denied = admit(sign(wire)) { flunk "wrong person server must not reach Host policy" }
    assert_equal 401, denied.status
    assert_empty @observations
  end

  def test_grant_with_unpublished_scope_is_rejected_before_policy
    wire = credential(kind: :auth, scopes: "orders:read system:admin")
    denied = admit(sign(wire)) { flunk "unpublished scope must not reach Host policy" }
    refute denied.authorized?
    assert_equal :invalid_scope, denied.error
  end

  def test_nonfederated_grant_is_not_a_federated_grant_and_profiles_do_not_mix
    legacy = AAuth::PSAuthorization::Resource.new(**options)
    legacy_wire = credential(kind: :auth, issuer: PS, dwk: "aauth-person.json", key: @person, kid: "ps")
    rejected = admit(sign(legacy_wire)) { flunk "wrong role must not reach Host policy" }
    assert_equal 401, rejected.status
    assert_empty @retrievals

    rejected = admit(auth_request, handler: legacy) { flunk "v0.7 must not trust a federated grant" }
    assert_equal 401, rejected.status
    assert_empty @retrievals
  end

  def test_json_post_uses_verified_bytes_and_claims_only_once
    body = "{\"order\":\"茶\"}\n"
    request = auth_request(method: "POST", body:)
    calls = 0
    policy = ->(verified) do
      calls += 1
      assert_equal body.b, verified.verified_body
      assert verified.verified_body.frozen?
      Endpoint::Decision.allow(required_scopes: [READ])
    end
    assert admit(request, &policy).authorized?
    assert_equal :replay_detected, admit(request, &policy).error
    assert_equal 1, calls
  end

  def test_freshness_rechecked_and_no_hold_or_poll_authority
    result = admit(auth_request) do
      @status = :revoked
      Endpoint::Decision.allow(required_scopes: [READ])
    end
    assert_equal :revoked_jwt, result.error
    refute result.authorized?

    @status = :active
    @age = 60
    result = admit(auth_request) { flunk "stale observation must not reach policy" }
    assert_equal :revocation_unavailable, result.error
    @age = 0

    result = admit(person_request) { Endpoint::Decision.hold(required_scopes: [READ]) }
    assert_equal :pending_unavailable, result.error
    refute result.response_headers.key?("Location")
    assert_raises(ArgumentError) do
      Endpoint.new(access_server: AS, **options, pending_store: AAuth::PSAuthorization::MemoryPendingStore.new)
    end
    assert_raises(ArgumentError) { Endpoint.new(access_server: PS, **options) }
    assert_raises(ArgumentError) { Endpoint.new(access_server: RESOURCE, **options) }
  end

  def test_federated_hold_preserves_verified_post_and_replays_same_result_without_redispatch
    store = AAuth::PSAuthorization::MemoryPendingStore.new
    handler = held_resource(store)
    body = "{\"query\":\"紅茶\"}\n"
    held = start_hold(handler, body:)
    assert_equal 202, held.status
    assert_equal "application/json", held.response_headers.fetch("Content-Type")
    assert_equal "no-store", held.response_headers.fetch("Cache-Control")
    assert_equal "5", held.response_headers.fetch("Retry-After")
    target = held.response_headers.fetch("Location")
    snapshot = store.read(handle: target.split("/").last, now: @now)
    codec = AAuth::PSAuthorization::FederatedPendingInvocation
    assert_equal snapshot.to_storage, codec.from_storage(JSON.parse(JSON.generate(snapshot.to_storage))).to_storage
    assert_raises(ArgumentError) { AAuth::PSAuthorization::PendingInvocation.from_storage(snapshot.to_storage) }

    calls = 0
    invoke = ->(evidence) do
      calls += 1
      assert_equal ["POST", "/orders?limit=2", body.b, PS, SUBJECT],
                   [evidence.method, evidence.target, evidence.verified_body, evidence.issuer, evidence.subject]
      Endpoint::PendingReceipt.new(status: 200, headers: {"content-type" => "application/json"}, body: '{"preview":1}')
    end
    grant = credential(kind: :auth)
    first = poll_hold(handler, target, wire: grant, invoke:)
    assert_equal [200, '{"preview":1}'], [first.status, first.body]
    second = poll_hold(handler, target, wire: grant, invoke:)
    assert_equal [first.status, first.response_headers, first.body], [second.status, second.response_headers, second.body]
    other = poll_hold(handler, target, wire: credential(kind: :auth, jti: "different"), invoke:)
    assert_equal 410, other.status
    assert_nil other.body
    denied = poll_hold(handler, target, wire: grant, invoke:, allowed: false)
    assert_equal :forbidden, denied.error
    assert_nil denied.body
    @status = :revoked
    revoked = poll_hold(handler, target, wire: grant, invoke:)
    assert_equal :revoked_jwt, revoked.error
    assert_nil revoked.body
    assert_equal 1, calls
  end

  def test_federated_hold_serializes_claims_and_does_not_release_uncertain_dispatch
    store = AAuth::PSAuthorization::MemoryPendingStore.new
    handler = held_resource(store)
    target = start_hold(handler).response_headers.fetch("Location")
    grant = credential(kind: :auth)
    entered, release = Queue.new, Queue.new
    first = Thread.new do
      poll_hold(handler, target, wire: grant, invoke: ->(_evidence) do
        entered << true
        release.pop
        raise IOError, "controlled uncertain completion"
      end)
    end
    entered.pop(timeout: 2) or flunk "valid held invocation did not arrive"
    never = ->(_) { flunk "must not dispatch another operation" }
    overlap = poll_hold(handler, target, wire: grant, invoke: never)
    assert_equal 202, overlap.status
    assert_equal target, overlap.response_headers.fetch("Location")
    assert_equal 410, poll_hold(handler, target, wire: credential(kind: :auth, jti: "different"), invoke: never).status
    release << true
    assert_equal :outcome_unknown, first.value.error
    assert_equal :outcome_unknown, poll_hold(handler, target, wire: grant, invoke: never).error
  ensure
    release << true if first&.alive?
    first&.join(2)
  end

  def test_federated_hold_binds_original_authority_with_shared_store
    store = AAuth::PSAuthorization::MemoryPendingStore.new
    first = held_resource(store)
    alternate = Endpoint.new(access_server: AS, **options.merge(request_origin: "https://alternate.example"),
                             pending_store: store, resource_hold: true)
    target = start_hold(first).response_headers.fetch("Location")
    wire = credential(kind: :auth)
    request = sign(wire, target:, authority: "alternate.example")
    denied = alternate.poll_pending(authority: request.authority, target:, headers: request.headers,
      policy: ->(_) { flunk "changed original authority must not reach policy" },
      invoke: ->(_) { flunk "changed original authority must not dispatch" })
    assert_equal :forbidden, denied.error
    assert_nil denied.body
    assert_equal 200, poll_hold(first, target, wire:, invoke: ->(_) {
      Endpoint::PendingReceipt.new(status: 200, headers: {}, body: "original authority")
    }).status
    after_completion = alternate.poll_pending(authority: request.authority, target:, headers: request.headers,
      policy: ->(_) { flunk "wrong origin cannot read the result" },
      invoke: ->(_) { flunk "wrong origin cannot dispatch" })
    assert_equal :forbidden, after_completion.error
    assert_nil after_completion.body
  end

  def test_federated_hold_retains_result_beyond_unclaimed_deadline_but_not_grant_expiry
    store = AAuth::PSAuthorization::MemoryPendingStore.new
    handler = held_resource(store)
    completed = start_hold(handler).response_headers.fetch("Location")
    abandoned = start_hold(handler).response_headers.fetch("Location")
    wire = credential(kind: :auth, ttl: 600)
    snapshot = store.read(handle: completed.split("/").last, now: @now)
    invoke = ->(_) { Endpoint::PendingReceipt.new(status: 200, headers: {}, body: "retained") }
    assert_equal "retained", poll_hold(handler, completed, wire:, invoke:).body
    @now = snapshot.expires_at + 1
    never = ->(_) { flunk "must not dispatch after initial hold deadline" }
    assert_equal "retained", poll_hold(handler, completed, wire:, invoke: never).body
    assert_equal 410, poll_hold(handler, abandoned, wire:, invoke: never).status
    @now = JSON.parse(Base64.urlsafe_decode64(wire.split(".").fetch(1))).fetch("exp") - 1
    final = sign(wire, target: completed)
    @now += 1
    expired = handler.poll_pending(authority: final.authority, target: completed, headers: final.headers,
                                    policy: never, invoke: never)
    assert_equal :expired_jwt, expired.error
  end

  def test_federated_hold_fails_closed_when_storage_is_unavailable
    store = AAuth::PSAuthorization::MemoryPendingStore.new
    handler = held_resource(store)
    wire = credential(kind: :auth)
    target = start_hold(handler).response_headers.fetch("Location")
    store.define_singleton_method(:complete) { |**| :unavailable }
    calls = 0
    invoke = ->(_) do
      calls += 1
      Endpoint::PendingReceipt.new(status: 200, headers: {}, body: "unconfirmed")
    end
    assert_equal :outcome_unknown, poll_hold(handler, target, wire:, invoke:).error
    pending = poll_hold(handler, target, wire:, invoke:)
    assert_equal 202, pending.status
    assert_equal '{"status":"pending"}', pending.body
    assert_equal 1, calls

    unavailable = AAuth::PSAuthorization::MemoryPendingStore.new
    other = held_resource(unavailable)
    second = start_hold(other).response_headers.fetch("Location")
    unavailable.define_singleton_method(:claim) { |**| :unavailable }
    assert_equal :pending_unavailable, poll_hold(other, second, wire:, invoke:).error
    unavailable.define_singleton_method(:create) { |**| :unavailable }
    refused = start_hold(other)
    assert_equal :pending_unavailable, refused.error
    refute refused.response_headers.key?("Location")
    assert_equal 1, calls
  end

  def test_held_grant_must_match_subject_audience_issuer_key_and_scope
    store = AAuth::PSAuthorization::MemoryPendingStore.new
    handler = held_resource(store)
    target = start_hold(handler).response_headers.fetch("Location")
    never = ->(_) { flunk "unbound grant must not dispatch" }
    alternate_key = OpenSSL::PKey.generate_key("ED25519")
    wrong = [
      [credential(kind: :auth, subject: "another-person"), @agent],
      [credential(kind: :auth, audience: "https://other-resource.example"), @agent],
      [credential(kind: :auth, ps: "https://other-person.example"), @agent],
      [credential(kind: :auth, issuer: "https://other-access.example"), @agent],
      [credential(kind: :auth, agent_key: alternate_key), alternate_key],
      [credential(kind: :auth, scopes: WRITE), @agent],
      [credential(kind: :person), @agent]
    ]
    wrong.each do |wire, signing_key|
      denied = poll_hold(handler, target, wire:, invoke: never, signing_key:)
      assert_includes [401, 403], denied.status
      refute_includes denied.body.to_s, "original result"
    end
    grant = credential(kind: :auth)
    receipt = ->(_) { Endpoint::PendingReceipt.new(status: 200, headers: {}, body: "original result") }
    assert_equal "original result", poll_hold(handler, target, wire: grant, invoke: receipt).body
    wrong.each do |wire, signing_key|
      denied = poll_hold(handler, target, wire:, invoke: never, signing_key:)
      assert_includes [401, 403], denied.status
      refute_includes denied.body.to_s, "original result"
    end
  end

  def test_held_revocation_after_claim_stops_execution_and_consumed_claim_is_not_stolen
    store = AAuth::PSAuthorization::MemoryPendingStore.new
    handler = held_resource(store)
    target = start_hold(handler).response_headers.fetch("Location")
    grant = credential(kind: :auth)
    claim = store.method(:claim)
    revoke = -> { @status = :revoked }
    store.define_singleton_method(:claim) do |**args|
      outcome = claim.call(**args)
      revoke.call if outcome == :claimed
      outcome
    end
    never = ->(_) { flunk "revocation must prevent execution" }
    assert_equal :revoked_jwt, poll_hold(handler, target, wire: grant, invoke: never).error
    @status = :active
    assert_equal 202, poll_hold(handler, target, wire: grant, invoke: never).status
  end

  def test_held_revocation_after_execution_blocks_result_and_keeps_one_invocation
    store = AAuth::PSAuthorization::MemoryPendingStore.new
    handler = held_resource(store)
    target = start_hold(handler).response_headers.fetch("Location")
    grant = credential(kind: :auth)
    calls = 0
    invoke = ->(_) do
      calls += 1
      @status = :revoked
      Endpoint::PendingReceipt.new(status: 200, headers: {}, body: "private result")
    end
    result = poll_hold(handler, target, wire: grant, invoke:)
    assert_equal :revoked_jwt, result.error
    refute_includes result.body.to_s, "private result"
    assert_equal :revoked_jwt, poll_hold(handler, target, wire: grant, invoke:).error
    assert_equal 1, calls
  end

  def test_current_host_policy_rechecked_after_claim_and_after_callback
    store = AAuth::PSAuthorization::MemoryPendingStore.new
    handler = held_resource(store)
    grant = credential(kind: :auth)
    target = start_hold(handler).response_headers.fetch("Location")
    allowed = true
    policy = ->(_) { allowed ? Endpoint::Decision.allow(required_scopes: [READ]) : Endpoint::Decision.deny }
    poll = ->(target, invoke) do
      request = sign(grant, target:)
      handler.poll_pending(authority: request.authority, target:, headers: request.headers, policy:, invoke:)
    end
    claim = store.method(:claim)
    deny = -> { allowed = false }
    store.define_singleton_method(:claim) do |**args|
      outcome = claim.call(**args)
      deny.call if outcome == :claimed
      outcome
    end
    never = ->(_) { flunk "withdrawn host policy must prevent execution" }
    assert_equal :forbidden, poll.call(target, never).error
    allowed = true
    assert_equal 202, poll.call(target, never).status

    other = AAuth::PSAuthorization::MemoryPendingStore.new
    handler = held_resource(other)
    target = start_hold(handler).response_headers.fetch("Location")
    calls = 0
    invoke = ->(_) do
      calls += 1
      allowed = false
      Endpoint::PendingReceipt.new(status: 200, headers: {}, body: "private policy result")
    end
    denied = poll.call(target, invoke)
    assert_equal :forbidden, denied.error
    refute_includes denied.body.to_s, "private policy result"
    assert_equal :forbidden, poll.call(target, invoke).error
    assert_equal 1, calls
  end

  def test_step_up_is_bound_to_verified_prior_grant
    result = admit(auth_request) { Endpoint::Decision.challenge(required_scopes: [WRITE]) }
    assert_equal 401, result.status
    refute result.authorized?
    wire = result.response_headers.fetch("AAuth-Requirement").split('"').fetch(1)
    claims = JSON.parse(Base64.urlsafe_decode64(wire.split(".").fetch(1)))
    assert_equal [AS, PS, SUBJECT, "auth-id", WRITE], claims.values_at("aud", "ps", "sub", "presented_jti", "scope")
  end

  private

  def held_resource(store)
    Endpoint.new(access_server: AS, **options, pending_store: store, resource_hold: true)
  end

  def start_hold(handler, body: nil)
    request = sign(credential(kind: :person), method: body ? "POST" : "GET", body:)
    admit(request, handler:) { Endpoint::Decision.hold(required_scopes: [READ]) }
  end

  def poll_hold(handler, target, wire:, invoke:, allowed: true, signing_key: @agent)
    request = sign(wire, target:, signing_key:)
    policy = ->(_) { allowed ? Endpoint::Decision.allow(required_scopes: [READ]) : Endpoint::Decision.deny }
    handler.poll_pending(authority: request.authority, target:, headers: request.headers, policy:, invoke:)
  end

  def options
    {
      person_server: PS, resource_id: RESOURCE, request_origin: RESOURCE,
      scope_descriptions: {READ => "Read", WRITE => "Write"}, signing_key: @resource, key_id: "rs",
      revocation: ->(**identity) {
        @observations << identity
        Endpoint::Observation.new(@status, @now - @age, @now + 15)
      },
      post: AAuth::PostProfile.new(replay_store: ReplayStore.new, replay_namespace: "federation-resource-test"),
      transport: @transport, clock: -> { @now }
    }
  end

  def jwk(key, kid)
    x = OpenSSL::ASN1.decode(key.public_to_der).value.last.value
    {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "x" => b64(x), "kid" => kid}
  end

  def discovery
    {
      "#{PS}/.well-known/aauth-person.json" => {
        "issuer" => PS, "jwks_uri" => "#{PS}/jwks", "person_token_endpoint" => "#{PS}/person", "auth_token_endpoint" => "#{PS}/token"
      },
      "#{AS}/.well-known/aauth-access.json" => {"issuer" => AS, "jwks_uri" => "#{AS}/jwks", "auth_token_endpoint" => "#{AS}/token"},
      "#{PS}/jwks" => {"keys" => [jwk(@person, "ps")]},
      "#{AS}/jwks" => {"keys" => [jwk(@access, "as")]}
    }
  end

  def b64(bytes) = Base64.urlsafe_encode64(bytes, padding: false)

  def credential(kind:, issuer: AS, ps: PS, dwk: "aauth-access.json", key: @access, kid: "as", scopes: READ, jti: "#{kind}-id", ttl: 100, subject: SUBJECT, audience: RESOURCE, agent_key: @agent)
    if kind == :person
      issuer, dwk, key, kid = PS, "aauth-person.json", @person, "ps"
    end
    header = {"typ" => "aa-#{kind}+jwt", "alg" => "Ed25519", "kid" => kid}
    body = {
      "iss" => issuer, "aud" => audience, "sub" => subject, "dwk" => dwk, "jti" => jti,
      "iat" => @now - 1, "exp" => @now + ttl, "cnf" => {"jwk" => jwk(agent_key, "agent")}
    }
    body.merge!("ps" => ps, "scope" => scopes) if kind == :auth
    input = [header, body].map { |value| b64(JSON.generate(value)) }.join(".")
    "#{input}.#{b64(key.sign(nil, input))}"
  end

  def person_request = sign(credential(kind: :person))
  def auth_request(method: "GET", body: nil) = sign(credential(kind: :auth), method:, body:)

  def sign(wire, method: "GET", body: nil, target: "/orders?limit=2", authority: "orders.example", signing_key: @agent)
    signer = FixtureSigner.new(authority:, private_key: signing_key, agent_token: wire, clock: -> { @now })
    signer.sign_request(method:, target:, body:)
  end

  def admit(request, handler: @handler, &policy)
    policy ||= ->(_) { Endpoint::Decision.allow(required_scopes: [READ]) }
    handler.admit_request(method: request.method, authority: request.authority, target: request.target,
                          headers: request.headers, body: request.body, policy:)
  end
end
