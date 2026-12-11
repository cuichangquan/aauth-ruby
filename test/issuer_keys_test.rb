# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth/issuer_keys"

class IssuerKeysTest < Minitest::Test
  IssuerKeys = AAuth::IssuerKeys
  ISS = "https://issuer.example"
  DISCOVERY = "#{ISS}/.well-known/aauth-agent.json"
  JWKS = "https://keys.example/provider.json"

  def setup
    @now = 0
    @seen = []
    @jwks = { "keys" => [{ "kid" => "old", "alg" => "Ed25519" }, { "kid" => "rsa", "kty" => "RSA" }] }
    @metadata = { "issuer" => ISS, "jwks_uri" => JWKS }
    @keys = IssuerKeys.new(transport: method(:fetch), monotonic_clock: -> { @now })
  end

  def test_caches_matching_key_without_requiring_unrelated_key_to_be_usable
    assert_equal "Ed25519", @keys.resolve(ISS, "old")["alg"]
    assert_equal "Ed25519", @keys.resolve(ISS, "old")["alg"]
    assert_nil @keys.resolve(ISS, "unknown")
    assert_equal [DISCOVERY, JWKS], @seen
  end

  def test_unknown_key_refresh_waits_one_minute_and_rotation_replaces_cache
    @keys.resolve(ISS, "old")
    @jwks = { "keys" => [{ "kid" => "new" }] }
    @now = 59
    assert_nil @keys.resolve(ISS, "new")
    @now = 60
    assert_equal "new", @keys.resolve(ISS, "new")["kid"]
    assert_nil @keys.resolve(ISS, "old")
    assert_equal [DISCOVERY, JWKS] * 2, @seen
  end

  def test_concurrent_refresh_does_not_duplicate_requests
    @keys.resolve(ISS, "old")
    @now = 60
    threads = 8.times.map { Thread.new { @keys.resolve(ISS, "old", refresh: true) } }
    assert threads.all? { |thread| thread.value["kid"] == "old" }
    assert_equal [DISCOVERY, JWKS] * 2, @seen
  ensure
    threads&.each(&:join)
  end

  def test_failed_refresh_uses_only_fresh_cache_and_backs_off
    @keys.resolve(ISS, "old")
    @error = true
    @now = 60
    assert_equal "old", @keys.resolve(ISS, "old", refresh: true)["kid"]
    @now = 119
    assert_equal "old", @keys.resolve(ISS, "old", refresh: true)["kid"]
    assert_equal [DISCOVERY, JWKS] * 2, @seen
    @now = 120
    assert_equal "old", @keys.resolve(ISS, "old", refresh: true)["kid"]
    @now = 200
    assert_equal "old", @keys.resolve(ISS, "old", refresh: true)["kid"]
    assert_equal [DISCOVERY, JWKS] * 3, @seen
    @now = 300
    assert_raises(IssuerKeys::Unavailable) { @keys.resolve(ISS, "old") }
    assert_equal [DISCOVERY, JWKS] * 4, @seen
  end

  def test_short_cache_lifetime_does_not_bypass_fetch_floor
    @cache_control = "max-age=95"
    @age = "60"
    @keys.resolve(ISS, "old")
    @now = 35
    assert_raises(IssuerKeys::Unavailable) { @keys.resolve(ISS, "old") }
    assert_equal [DISCOVERY, JWKS], @seen
    @now = 60
    assert_equal "old", @keys.resolve(ISS, "old")["kid"]
  end

  def test_cache_expires_after_at_most_24_hours
    @cache_control = "max-age=999999"
    @keys.resolve(ISS, "old")
    @now = 86_399
    assert_equal "old", @keys.resolve(ISS, "old")["kid"]
    assert_equal [DISCOVERY, JWKS], @seen
    @now = 86_400
    @error = true
    assert_raises(IssuerKeys::Unavailable) { @keys.resolve(ISS, "old") }
    assert_equal [DISCOVERY, JWKS] * 2, @seen
  end

  def test_discovery_issuer_must_match_exactly
    @metadata["issuer"] = "https://other.example"
    error = assert_raises(IssuerKeys::IssuerMismatch) { @keys.resolve(ISS, "old") }
    assert_equal :issuer_mismatch, error.code
    assert_equal [DISCOVERY], @seen
  end

  def test_discovery_without_issuer_has_a_different_error
    @metadata.delete("issuer")
    error = assert_raises(IssuerKeys::IssuerMissing) { @keys.resolve(ISS, "old") }
    assert_equal :issuer_missing, error.code
    @now = 59
    assert_raises(IssuerKeys::IssuerMissing) { @keys.resolve(ISS, "old") }
    assert_equal [DISCOVERY], @seen
  end

  def test_admission_mismatch_on_refresh_invalidates_fresh_cached_keys
    assert_equal "old", @keys.resolve(ISS, "old")["kid"]
    @now = 60
    @metadata["issuer"] = "https://other.example"
    assert_raises(IssuerKeys::IssuerMismatch) { @keys.resolve(ISS, "old", refresh: true) }
    assert_raises(IssuerKeys::IssuerMismatch) { @keys.resolve(ISS, "old") }
    assert_equal [DISCOVERY, JWKS, DISCOVERY], @seen
  end

  def test_jwks_endpoint_rejects_non_https_and_userinfo_before_transport
    @metadata["jwks_uri"] = "http://keys.example/provider.json"
    assert_raises(IssuerKeys::InvalidIssuer) { @keys.resolve(ISS, "old") }
    @now = 60
    @metadata["jwks_uri"] = "https://user@keys.example/provider.json"
    assert_raises(IssuerKeys::InvalidIssuer) { @keys.resolve(ISS, "old") }
    assert_equal [DISCOVERY, DISCOVERY], @seen
  end

  def test_noncanonical_issuer_rejected_before_transport
    %w[https://Issuer.example https://issuer.example/ https://issuer.example:443
       https://issuer.example?x http://issuer.example https://127.0.0.1].each do |issuer|
      assert_raises(IssuerKeys::InvalidIssuer) { @keys.resolve(issuer, "old") }
    end
    assert_empty @seen
  end

  def test_ambiguous_selected_key_is_rejected
    @jwks["keys"] << { "kid" => "old" }
    assert_raises(IssuerKeys::InvalidIssuer) { @keys.resolve(ISS, "old") }
  end

  def test_duplicate_json_issuer_is_rejected
    @metadata = %({"issuer":"#{ISS}","issuer":"#{ISS}","jwks_uri":"#{JWKS}"})
    assert_raises(IssuerKeys::Unavailable) { @keys.resolve(ISS, "old") }
    assert_equal [DISCOVERY], @seen
  end

  def test_an_oversized_body_is_rejected
    @metadata = " " * (IssuerKeys::MAX_BYTES + 1)
    assert_raises(IssuerKeys::Unavailable) { @keys.resolve(ISS, "old") }
    assert_equal [DISCOVERY], @seen
  end

  def test_address_policy_disallows_nonpublic_ranges_without_network
    transport = IssuerKeys::HTTPS.new
    %w[127.0.0.1 10.0.0.1 169.254.1.1 100.64.0.1 224.0.0.1 ::1 fc00::1 fe80::1
       ::ffff:127.0.0.1 64:ff9b::1 2001:db8::1].each do |host|
      refute transport.send(:public_address?, IPAddr.new(host))
    end
    %w[8.8.8.8 2606:4700::1111].each do |host|
      assert transport.send(:public_address?, IPAddr.new(host))
    end
  end


  def test_default_transport_pins_dns_to_the_tls_hostname_without_retries
    transport = isolated_https("8.8.8.8", "2606:4700::1111")
    assert_equal "{}", transport.call(JWKS).body
    assert_equal [["keys.example", 443]], transport.resolutions
    assert_equal [["keys.example", 443]], transport.connections
    assert_equal "8.8.8.8", transport.http.ipaddr
    assert transport.http.verify_hostname
    assert_equal OpenSSL::SSL::VERIFY_PEER, transport.http.verify_mode
    assert_equal OpenSSL::SSL::TLS1_2_VERSION, transport.http.min_version
    assert_equal 0, transport.http.max_retries
    assert_equal "/provider.json", transport.http.request_path
  end

  def test_default_transport_rejects_mixed_dns_answers_before_connecting
    transport = isolated_https("8.8.8.8", "127.0.0.1")
    assert_raises(IssuerKeys::Unavailable) { transport.call(JWKS) }
    assert_empty transport.connections
  end

  def test_default_transport_does_not_follow_redirects
    transport = isolated_https("8.8.8.8")
    transport.http.code = "302"
    assert_raises(IssuerKeys::Unavailable) { transport.call(JWKS) }
    assert_equal [["keys.example", 443]], transport.connections
  end

  def test_default_transport_bounds_streamed_size
    transport = isolated_https("8.8.8.8")
    transport.http.chunks = ["a" * IssuerKeys::MAX_BYTES, "b"]
    assert_raises(IssuerKeys::Unavailable) { transport.call(JWKS) }
  end

  def test_no_store_does_not_reuse_keys
    @cache_control = "no-store"
    assert_equal "old", @keys.resolve(ISS, "old")["kid"]
    assert_raises(IssuerKeys::Unavailable) { @keys.resolve(ISS, "old") }
    assert_equal [DISCOVERY, JWKS], @seen
  end

  class FakeHTTPS < IssuerKeys::HTTPS
    class FakeHTTP
      attr_accessor :ipaddr, :use_ssl, :min_version, :verify_mode, :verify_hostname,
                    :open_timeout, :read_timeout, :write_timeout, :max_retries, :code, :chunks
      attr_reader :request_path

      def initialize
        @code = "200"
        @chunks = ["{}"]
      end

      def start
        yield self
      end

      def request(request)
        @request_path = request.path
        yield self
      end

      def [](field)
        "https://other.example/keys" if field == "location"
      end

      def read_body(&block)
        chunks.each(&block)
      end
    end

    attr_reader :http, :resolutions, :connections

    def initialize(addresses)
      @addresses = addresses.map { |address| IPAddr.new(address) }
      @http = FakeHTTP.new
      @resolutions = []
      @connections = []
    end

    private

    def resolve_addresses(host, port)
      @resolutions << [host, port]
      @addresses
    end

    def new_connection(host, port)
      @connections << [host, port]
      @http
    end
  end

  private

  def isolated_https(*addresses)
    FakeHTTPS.new(addresses)
  end

  def fetch(url)
    @seen << url
    if url == DISCOVERY
      return @metadata if @metadata.is_a?(String)

      JSON.generate(@metadata)
    elsif url == JWKS
      raise IssuerKeys::Unavailable if @error

      IssuerKeys::Response.new(body: JSON.generate(@jwks), cache_control: @cache_control, age: @age)
    else
      flunk "unexpected transport URL"
    end
  end
end
