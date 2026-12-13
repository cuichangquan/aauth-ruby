# frozen_string_literal: true

require "minitest/autorun"
require "json"
require_relative "../lib/aauth/person_identity/discovery"

class PersonIdentityDiscoveryTest < Minitest::Test
  Discovery = AAuth::PersonIdentity::Discovery
  PS = "https://ps.example"
  META = PS + "/.well-known/aauth-person.json"
  JWKS = PS + "/keys"
  KEY = {"kid" => "ps-test", "kty" => "OKP", "crv" => "Ed25519", "x" => "fixture"}.freeze

  def setup
    @clock = 0
    @calls = []
    @metadata = {
      "issuer" => PS, "jwks_uri" => JWKS, "person_token_endpoint" => PS + "/person",
      "auth_token_endpoint" => PS + "/token"
    }
    @keys = [KEY, {"kid" => "future", "kty" => "Future"}]
    @headers = {}
    @resolver = resolver
  end

  def test_exact_role_discovery_and_immutable_selected_key
    key = @resolver.resolve(PS, "ps-test")
    assert_equal KEY, key
    assert_predicate key, :frozen?
    assert_predicate key["x"], :frozen?
    assert_same key, @resolver.resolve(PS, "ps-test")
    assert_nil @resolver.resolve(PS, "missing")
    assert_equal [META, JWKS], @calls
  end

  def test_forced_refresh_reuses_only_fresh_matching_key_during_rate_limit
    @headers[JWKS] = "max-age=5"
    cached = @resolver.resolve(PS, "ps-test")
    @clock = 4
    assert_same cached, @resolver.resolve(PS, "ps-test", refresh: true)
    @clock = 5
    assert_raises(Discovery::Unavailable) { @resolver.resolve(PS, "ps-test", refresh: true) }
    assert_equal [META, JWKS], @calls
  end

  def test_unknown_issuer_does_not_call_transport
    assert_raises(Discovery::InvalidIssuer) { @resolver.resolve("https://ap.example", "ps-test") }
    assert_empty @calls
  end

  def test_issuer_errors_are_distinct_and_do_not_fetch_keys
    @metadata.delete("issuer")
    assert_raises(Discovery::IssuerMissing) { @resolver.resolve(PS, "ps-test") }
    @metadata["issuer"] = "https://other.example"
    assert_raises(Discovery::IssuerMismatch) { resolver.resolve(PS, "ps-test") }
    assert_equal [META, META], @calls
  end

  def test_required_metadata_endpoints_and_same_origin_policy
    @metadata.delete("auth_token_endpoint")
    assert_raises(Discovery::InvalidIssuer) { @resolver.resolve(PS, "ps-test") }
    @metadata["auth_token_endpoint"] = PS + "/token"
    @metadata["person_token_endpoint"] = "https://other.example/person"
    assert_raises(Discovery::InvalidIssuer) { resolver.resolve(PS, "ps-test") }
    assert_equal [META, META], @calls
  end

  def test_budget_covers_expired_entries_and_no_store_on_both_documents
    [META, JWKS].each do |url|
      @headers = {url => "no-store"}
      @clock = 0
      verifier = resolver
      assert_equal KEY, verifier.resolve(PS, "ps-test")
      @clock = 59
      assert_raises(Discovery::Unavailable) { verifier.resolve(PS, "ps-test") }
      @clock = 60
      assert_equal KEY, verifier.resolve(PS, "ps-test")
    end
    assert_equal [META, JWKS] * 4, @calls
  end

  def test_expired_key_is_never_returned_when_refresh_is_unavailable
    @headers[JWKS] = "max-age=5"
    assert_equal KEY, @resolver.resolve(PS, "ps-test")
    @clock = 6
    assert_raises(Discovery::Unavailable) { @resolver.resolve(PS, "ps-test") }
    assert_equal [META, JWKS], @calls
  end

  def test_shared_budget_coordinates_jwks_without_sharing_keys
    budget = Discovery::FetchBudget.new(-> { @clock })
    left = resolver(fetch_budget: budget)
    right = resolver(fetch_budget: budget)
    assert_equal KEY, left.resolve(PS, "ps-test")
    assert_raises(Discovery::Unavailable) { right.resolve(PS, "ps-test") }
    assert_equal [META, JWKS, META], @calls
    @clock = 60
    assert_equal KEY, right.resolve(PS, "ps-test")
  end

  def test_metadata_expiring_during_key_lookup_is_not_used
    @headers[META] = "max-age=1"
    receiver = resolver(transport: lambda do |url|
      @calls << url
      if url == META
        AAuth::IssuerKeys::Response.new(body: JSON.generate(@metadata), cache_control: @headers.fetch(META))
      else
        @clock = 2
        AAuth::IssuerKeys::Response.new(body: JSON.generate("keys" => @keys))
      end
    end)
    assert_raises(Discovery::Unavailable) { receiver.resolve(PS, "ps-test") }
    assert_equal [META, JWKS], @calls
  end

  def test_reported_stale_metadata_is_not_used_as_one_shot
    receiver = resolver(transport: lambda do |url|
      @calls << url
      AAuth::IssuerKeys::Response.new(body: JSON.generate(@metadata), cache_control: "max-age=1", age: "2")
    end)
    assert_raises(Discovery::Unavailable) { receiver.resolve(PS, "ps-test") }
    assert_equal [META], @calls
  end

  def test_unknown_kid_refresh_after_minute_selects_rotated_key
    assert_equal KEY, @resolver.resolve(PS, "ps-test")
    new_key = KEY.merge("kid" => "new")
    @keys = [new_key]
    @clock = 60
    assert_equal new_key, @resolver.resolve(PS, "new")
    assert_equal [META, JWKS] * 2, @calls
  end

  def test_duplicate_selected_key_is_rejected
    @keys << KEY.dup
    assert_raises(Discovery::InvalidIssuer) { @resolver.resolve(PS, "ps-test") }
  end

  def test_fetch_budget_error_is_bounded_and_cause_redacted
    budget = Object.new
    def budget.claim(_issuer) = raise(IOError, "secret")
    e = assert_raises(Discovery::Unavailable) { resolver(fetch_budget: budget).resolve(PS, "ps-test") }
    refute_includes e.message, "secret"
    assert_nil e.cause
    assert_equal [META], @calls
  end

  def test_transport_error_is_bounded_and_cause_redacted
    failing = Discovery.new(trusted_person_servers: [PS], transport: ->(_) { raise IOError, "secret" })
    e = assert_raises(Discovery::Unavailable) { failing.resolve(PS, "ps-test") }
    refute_includes e.message, "secret"
    assert_nil e.cause
  end

  private

  def resolver(**options)
    Discovery.new(
      trusted_person_servers: [PS], monotonic_clock: -> { @clock },
      transport: lambda do |url|
        @calls << url
        body = case url
               when META then @metadata
               when JWKS then {"keys" => @keys}
               else flunk("Unexpected endpoint")
               end
        AAuth::IssuerKeys::Response.new(body: JSON.generate(body), cache_control: @headers[url])
      end,
      **options
    )
  end
end
