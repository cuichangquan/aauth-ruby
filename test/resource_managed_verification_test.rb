# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require_relative "../lib/aauth"
require_relative "support/post_fixture"

class ResourceManagedVerificationTest < Minitest::Test
  include PostFixture
  RESOURCE = "https://shop.example"
  SESSION = "opaque~demo+session="
  Grant = AAuth::ResourceManaged::SessionGrant

  class TestStore
    attr_reader :seen
    def initialize = @seen = {}

    def claim(key:, expires_at:)
      return :duplicate if @seen.key?(key)

      @seen[key] = expires_at
      :accepted
    end
  end

  def sender
    field = signed.fetch(:headers).fetch("Signature-Key")
    jwt = field.delete_prefix('sig=jwt;jwt="').delete_suffix('"')
    AAuth::Signer.new(authority: "shop.example", private_key: @agent, agent_token: jwt, clock: -> { @now })
  end

  def input(snapshot)
    { method: snapshot.method, authority: snapshot.authority, target: snapshot.target, headers: snapshot.headers,
      origin: RESOURCE, body: snapshot.body }
  end

  def test_identity_entry_is_distinct_and_does_not_call_session_lookup
    snapshot = sender.sign_resource_request(method: "GET", target: "/authorize", interaction: true)
    identity = @verifier.verify_resource_request(**input(snapshot), purpose: :identity,
                                                 session_lookup: ->(**) { flunk "unexpected session lookup" })
    assert identity.success?, identity.error.to_s
    assert identity.interaction?
    refute identity.session?
    assert_equal AGENT_ID, identity.principal.agent_id
    assert_equal RESOURCE, identity.principal.origin
    assert_match(/\A[A-Za-z0-9_-]{43}\z/, identity.principal.key_thumbprint)
    assert_equal :session_required, @verifier.verify_resource_request(**input(snapshot)).error
  end

  def test_protected_read_passes_only_digest_and_verified_principal_to_host
    snapshot = sender.sign_resource_request(method: "GET", target: "/orders?x=%E8%8C%B6", session_token: SESSION)
    assert_equal "AAuth #{SESSION}", snapshot.headers.fetch("authorization")
    assert_includes snapshot.headers.fetch("signature-input"), '"authorization"'
    lookup = lambda do |principal:, token_digest:, method:, target:|
      assert_equal OpenSSL::Digest::SHA256.hexdigest(SESSION), token_digest
      assert_equal AGENT_ID, principal.agent_id
      assert_equal "/orders?x=%E8%8C%B6", target
      assert_equal "GET", method
      Grant.new(expires_at: @now + 3)
    end
    verified = @verifier.verify_resource_request(**input(snapshot), session_lookup: lookup)
    assert verified.session?, verified.error.to_s
    assert_nil verified.verified_body
    refute_includes snapshot.inspect, SESSION
    assert_raises(TypeError) { YAML.dump(verified) }
    assert_equal :invalid_session, @verifier.verify_resource_request(**input(snapshot), purpose: :identity).error
  end

  def test_denial_and_unavailable_are_separate_from_signature_errors
    snapshot = sender.sign_resource_request(method: "GET", target: "/orders", session_token: SESSION)
    {session_denied: ->(**) { nil }, session_unavailable: ->(**) { raise "internal" }}.each do |code, lookup|
      result = @verifier.verify_resource_request(**input(snapshot), session_lookup: lookup)
      assert_equal code, result.error
      assert_empty result.response_headers
      assert_nil result.principal
    end
  end

  def test_session_post_retains_body_and_existing_replay_gate
    store = TestStore.new
    with_post = verifier(post: AAuth::PostProfile.new(replay_store: store, replay_namespace: "resource-test"))
    snapshot = sender.sign_resource_request(method: "POST", target: "/orders", session_token: SESSION, body: BODY)
    lookup = ->(**) { Grant.new(expires_at: @now + 3) }
    verified = with_post.verify_resource_request(**input(snapshot), session_lookup: lookup)
    assert verified.session?, verified.error.to_s
    assert_equal BODY.b, verified.verified_body
    assert_equal 1, store.seen.size
    denied = with_post.verify_resource_request(**input(snapshot), session_lookup: ->(**) { nil })
    assert_equal :session_denied, denied.error
    assert_nil denied.verified_body
  end

  def test_get_with_lapsed_grant_never_admits_a_verified_request
    snapshot = sender.sign_resource_request(method: "GET", target: "/orders", session_token: SESSION)
    result = @verifier.verify_resource_request(**input(snapshot), session_lookup: ->(**) { Grant.new(expires_at: @now) })
    assert_equal :session_denied, result.error
    refute result.session?
  end

  def test_session_expiry_after_replay_store_io_does_not_admit_body
    store = TestStore.new
    clock_tick = -> { @now += 3 }
    store.define_singleton_method(:claim) do |key:, expires_at:|
      clock_tick.call
      super(key:, expires_at:)
    end
    receiver = verifier(post: AAuth::PostProfile.new(replay_store: store, replay_namespace: "resource-expiry"))
    snapshot = sender.sign_resource_request(method: "POST", target: "/orders", session_token: SESSION, body: BODY)
    result = receiver.verify_resource_request(**input(snapshot),
                                               session_lookup: ->(**) { Grant.new(expires_at: @now + 2) })
    assert_equal :session_denied, result.error
    assert_empty result.response_headers
    assert_nil result.verified_body
    assert_equal 1, store.seen.size
  end

  def test_revocation_store_fault_is_operational_and_does_not_expose_exceptions
    receiver = verifier(revoked: ->(*) { raise "internal store detail" })
    snapshot = sender.sign_resource_request(method: "GET", target: "/authorize")
    result = receiver.verify_resource_request(**input(snapshot), purpose: :identity)
    assert_equal :key_unavailable, result.error
    assert_empty result.response_headers
    assert_nil result.principal
    refute_includes result.inspect, "internal store detail"
  end
end
