# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth/ps_authorization/token"

class PSAuthorizationTokenTest < Minitest::Test
  Token = AAuth::PSAuthorization.const_get(:Token, false)

  def setup
    fixture = JSON.parse(File.read(File.expand_path("../research/ps_authorization_wire/ps_authorization.json", __dir__)))
    @at = fixture.fetch("now")
    @ps, @resource, @subject = fixture.fetch("expected").values_at("issuer", "audience", "subject")
    @discovery = fixture.fetch("discovery")
    post = fixture.fetch("requests").find { |request| request.fetch("name") == "redeem_at_ps" }
    body = JSON.parse(Base64.strict_decode64(post.fetch("body_base64")))
    @person, @challenge = body.values_at("presented_token", "resource_token")
    @auth = fixture.fetch("auth_response").fetch("body").fetch("auth_token")
  end

  def test_verifies_independent_go_tokens_with_explicit_expected_roles
    person = verify(@person, :person)
    challenge = verify(@challenge, :resource, issuer: @resource, audience: @ps)
    grant = verify(@auth, :auth)
    assert_equal [:person, :resource, :auth], [person.kind, challenge.kind, grant.kind]
    assert_equal [@ps, @ps, @ps], [person.ps, challenge.ps, grant.ps]
    assert_equal [@subject] * 3, [person.subject, challenge.subject, grant.subject]
    assert_equal person.jti, challenge.presented_jti
    assert_equal person.thumbprint, challenge.thumbprint
    assert_equal challenge.thumbprint, grant.thumbprint
    assert_equal ["orders:read"], challenge.scopes
    assert_equal challenge.scopes, grant.scopes
    assert Token.bind_presentation(challenge, person)
    assert Token.bind_grant(grant, challenge:, presented: person, agent_expires_at: @at + 1700)
    assert_nil challenge.key
    assert_operator grant.expires_at, :<=, person.expires_at
    assert_equal @resource, grant.audience
    assert grant.frozen?
    assert grant.scopes.frozen?
    assert grant.scopes.first.frozen?
    refute_includes grant.inspect, @subject
    assert_raises(TypeError) { JSON.generate(grant) }
  end

  def test_distinct_person_and_auth_credentials
    assert_equal :invalid_jwt, assert_raises(Token::Rejected) { verify(@person, :auth) }.code
    assert_equal :invalid_jwt, assert_raises(Token::Rejected) { verify(@auth, :person) }.code
  end

  def test_expiry_and_resolver_service_status
    proof = verify(@auth, :auth)
    @at = proof.expires_at
    assert_equal :expired_jwt, assert_raises(Token::Rejected) { Token.recheck(proof, clock: -> { @at }) }.code

    @at -= 1
    assert_equal :unknown_key, assert_raises(Token::Rejected) { verify(@auth, :auth, resolver: ->(*) { nil }) }.code
    outage = ->(*) { raise IOError, "credential details never leave adapter" }
    error = assert_raises(Token::Rejected) { verify(@auth, :auth, resolver: outage) }
    assert_equal :key_unavailable, error.code
    assert_nil error.cause
  end

  def test_scope_representation_is_explicit_and_case_sensitive
    assert_equal %w[orders:read orders:list], Token.scope_list("orders:read orders:list")
    refute_includes Token.scope_list("Orders:Read"), "orders:read"
    ["", "orders:read  orders:list", "orders:read orders:read", "orders:read\n"].each do |value|
      assert_equal :invalid_scope, assert_raises(Token::Rejected) { Token.scope_list(value) }.code
    end
  end

  private

  def verify(compact, kind, issuer: @ps, audience: @resource, resolver: method(:resolve))
    Token.verify(compact, kind:, issuer:, audience:, resolver:, clock: -> { @at })
  end

  def resolve(issuer, kid)
    @discovery.fetch(issuer + "/keys").fetch("keys").find { |jwk| jwk["kid"] == kid }
  end
end
