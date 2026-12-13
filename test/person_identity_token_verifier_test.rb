# frozen_string_literal: true

require "minitest/autorun"
require "yaml"
require_relative "../lib/aauth/person_identity/token_verifier"

class PersonIdentityTokenVerifierTest < Minitest::Test
  TokenVerifier = AAuth::PersonIdentity.const_get(:TokenVerifier, false)

  def setup
    @fixture = JSON.parse(File.read(File.expand_path("../research/person_identity_wire/person_identity.json", __dir__)))
    @calls, @revocation_calls = [], []
    @subject = @fixture.fetch("expected_identity")
    response = @fixture.fetch("person_response").fetch("body")
    @token = (response.is_a?(String) ? JSON.parse(response) : response).fetch("person_token")
    @clock = @fixture.fetch("now")
    @transport = lambda do |url|
      @calls << url
      JSON.generate(@fixture.fetch("discovery").fetch(url))
    end
    @revocation = lambda do |issuer, id|
      @revocation_calls << [issuer, id]
      :active
    end
  end

  def verifier(**options)
    TokenVerifier.new(**{
      resource_id: @subject.fetch("audience"),
      trusted_person_servers: [@subject.fetch("issuer")],
      transport: @transport, revocation: @revocation, clock: -> { @clock }
    }.merge(options))
  end

  def assert_rejected(reason)
    assert_equal reason, assert_raises(TokenVerifier::Rejection) { yield }.code
  end

  def test_independent_person_credential_and_confirmation_key
    receiver = verifier
    proof = receiver.verify(@token)
    assert_equal @subject.fetch("issuer"), proof.issuer
    assert_equal @subject.fetch("subject"), proof.subject
    assert_equal 2, @calls.size
    assert_empty @revocation_calls
    # Independently generated Go inputs; exact WIP fixture checks both signed
    # GET and POST proofs with the confirmation key extracted from the JWT.
    @fixture.fetch("requests").select { |row| row.fetch("name").start_with?("person_to_resource_") }.each do |row|
      sig = row.fetch("headers").find { |name, _| name.casecmp?("signature") }.last
      raw = Base64.strict_decode64(sig.split(":").fetch(1))
      assert proof.http_key.verify(nil, raw, row.fetch("signature_base"))
    end
    receiver.recheck_freshness(proof)
    assert_equal [[proof.issuer, "pt-fixture-01"]], @revocation_calls
  end

  def test_audience_and_issuer_configuration_are_checked_before_discovery
    assert_rejected(:invalid_jwt) { verifier(resource_id: "https://other-resource.example").verify(@token) }
    assert_rejected(:invalid_jwt) { verifier(trusted_person_servers: ["https://other-issuer.example"]).verify(@token) }
    assert_empty @calls
  end

  def test_agent_credential_is_not_a_person_credential
    row = @fixture.fetch("requests").find { |request| request.fetch("name") == "agent_to_ps" }
    header = row.fetch("headers").find { |name, _| name.casecmp?("signature-key") }.last
    token = header.match(/jwt="([^"]+)"/)[1]
    assert_rejected(:invalid_jwt) { verifier.verify(token) }
    assert_empty @calls
  end

  def test_expiry_has_no_grace_window_and_is_rechecked_after_discovery
    payload = JSON.parse(Base64.urlsafe_decode64(@token.split(".")[1]))
    expires = payload.fetch("exp")
    normal = @transport
    receiver = verifier(transport: ->(url) { normal.call(url).tap { @clock = expires } })
    assert_rejected(:expired_jwt) { receiver.verify(@token) }
    assert_rejected(:expired_jwt) { verifier.verify(@token) }
    assert_empty @revocation_calls
  end

  def test_revocation_is_explicit_and_fail_closed
    {
      revoked_jwt: ->(*) { :revoked },
      revocation_unavailable: ->(*) { nil }
    }.each do |error, lookup|
      receiver = verifier(revocation: lookup)
      proof = receiver.verify(@token)
      assert_rejected(error) { receiver.recheck_freshness(proof) }
    end
    receiver = verifier(revocation: ->(*) { raise "internal detail" })
    proof = receiver.verify(@token)
    error = assert_raises(TokenVerifier::Rejection) { receiver.recheck_freshness(proof) }
    assert_equal :revocation_unavailable, error.code
    assert_nil error.cause
  end


  def test_expiry_while_revocation_backend_is_running_remains_denied
    payload = JSON.parse(Base64.urlsafe_decode64(@token.split(".")[1]))
    receiver = verifier(revocation: ->(*) { @clock = payload.fetch("exp"); :active })
    proof = receiver.verify(@token)
    assert_rejected(:expired_jwt) { receiver.recheck_freshness(proof) }
  end

  def test_discovery_failure_is_not_a_valid_identity
    receiver = verifier(transport: ->(*) { raise IOError, "private backend detail" })
    error = assert_raises(TokenVerifier::Rejection) { receiver.verify(@token) }
    assert_equal :key_unavailable, error.code
    assert_nil error.cause
    assert_empty @revocation_calls
  end

  def test_credential_proof_cannot_cross_verifier_instances
    first = verifier
    second = verifier(revocation: ->(*) { flunk("must reject proof before host lookup") })
    proof = first.verify(@token)
    assert_rejected(:invalid_jwt) { second.recheck_freshness(proof) }
  end

  def test_proof_cannot_be_accidentally_serialized
    proof = verifier.verify(@token)
    refute_includes proof.inspect, proof.subject
    assert_raises(TypeError) { JSON.generate(proof) }
    assert_raises(TypeError) { YAML.dump(proof) }
    assert_raises(TypeError) { Marshal.dump(proof) }
  end
end
