# frozen_string_literal: true

require "ipaddr"
require "json"
require "net/http"
require "openssl"
require "socket"
require "time"
require "timeout"
require "uri"

module AAuth
  # Internal discovery cache. The caller admits an exact trusted issuer first.
  class IssuerKeys
    class Unavailable < StandardError; end
    class InvalidIssuer < StandardError
      def code = :invalid_issuer
    end

    class IssuerMissing < InvalidIssuer
      def code = :issuer_missing
    end

    class IssuerMismatch < InvalidIssuer
      def code = :issuer_mismatch
    end

    Response = Struct.new(:body, :cache_control, :expires, :age, keyword_init: true)
    Entry = Struct.new(:lock, :keys, :valid_until, :retry_at, :failures, :error, keyword_init: true)

    DISCOVERY = "/.well-known/aauth-agent.json"
    MIN_INTERVAL = 60
    DEFAULT_TTL = 300
    MAX_TTL = 86_400
    MAX_BACKOFF = 900
    MAX_BYTES = 256 * 1024
    MAX_KEYS = 100
    MAX_ISSUERS = 128
    MAX_URL = 2_048

    LABEL = /[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/
    DOMAIN = /\A#{LABEL}(?:\.#{LABEL})*\z/
    private_constant :LABEL, :DOMAIN

    class JsonObject < Hash
      def []=(name, value)
        raise JSON::ParserError, "duplicate JSON member" if key?(name)

        super
      end
    end
    private_constant :JsonObject

    # Direct, pinned TLS transport. A custom transport is trusted host code and
    # must preserve these egress and response bounds if used outside testing.
    class HTTPS
      TIMEOUT = 5
      BLOCK_V4 = %w[
        0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
        172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24
        192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24
        224.0.0.0/4 240.0.0.0/4
      ].map { |cidr| IPAddr.new(cidr) }.freeze
      GLOBAL_V6 = IPAddr.new("2000::/3")
      BLOCK_V6 = %w[2001::/23 2001:db8::/32 2002::/16 3fff::/20].map { |cidr| IPAddr.new(cidr) }.freeze

      def call(url)
        uri = IssuerKeys.https_uri(url)
        Timeout.timeout(TIMEOUT) do
          addresses = resolve_addresses(uri.hostname, uri.port)
          raise Unavailable, "issuer endpoint is not public" unless
            !addresses.empty? && addresses.all? { |address| public_address?(address) }

          # A nil proxy argument disables environment proxies. The URI hostname
          # remains the SNI/certificate name; the socket connects to the pinned IP.
          http = new_connection(uri.hostname, uri.port)
          http.ipaddr = addresses.first.to_s
          http.use_ssl = true
          http.min_version = OpenSSL::SSL::TLS1_2_VERSION
          http.verify_mode = OpenSSL::SSL::VERIFY_PEER
          http.verify_hostname = true
          http.open_timeout = http.read_timeout = http.write_timeout = TIMEOUT
          http.max_retries = 0
          request = Net::HTTP::Get.new(uri.request_uri, "Accept" => "application/json",
                                                       "Accept-Encoding" => "identity")
          http.start do |session|
            session.request(request) do |res|
              raise Unavailable, "issuer endpoint did not return 200" unless res.code == "200"
              raise Unavailable, "issuer endpoint returned compressed content" if
                res["content-encoding"] && !res["content-encoding"].casecmp?("identity")

              body = String.new(encoding: Encoding::BINARY)
              res.read_body do |chunk|
                raise Unavailable, "issuer response exceeds size limit" if body.bytesize + chunk.bytesize > MAX_BYTES

                body << chunk
              end
              return Response.new(body: body, cache_control: res["cache-control"],
                                  expires: res["expires"], age: res["age"])
            end
          end
        end
      rescue Timeout::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError,
             Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError, Net::ProtocolError, IPAddr::InvalidAddressError
        raise Unavailable, "issuer connection failed", cause: nil
      end

      private

      def resolve_addresses(host, port)
        Addrinfo.getaddrinfo(host, port, nil, Socket::SOCK_STREAM)
                .map { |record| IPAddr.new(record.ip_address) }.uniq
      end

      def new_connection(host, port)
        Net::HTTP.new(host, port, nil)
      end

      def public_address?(address)
        if address.ipv4?
          BLOCK_V4.none? { |range| range.include?(address) }
        else
          GLOBAL_V6.include?(address) && BLOCK_V6.none? { |range| range.include?(address) }
        end
      end
    end

    def self.valid_issuer?(issuer)
      return false unless issuer.is_a?(String) && issuer.ascii_only? && issuer.bytesize <= 261

      host = issuer.delete_prefix("https://")
      issuer.start_with?("https://") && DOMAIN.match?(host) && host.match?(/[a-z]/) &&
        host.include?(".")
    end

    def self.https_uri(url)
      raise InvalidIssuer, "invalid HTTPS endpoint" unless
        url.is_a?(String) && url.ascii_only? && url.bytesize <= MAX_URL

      uri = URI.parse(url)
      raise InvalidIssuer, "invalid HTTPS endpoint" unless
        uri.is_a?(URI::HTTPS) && !uri.userinfo && !uri.fragment && uri.hostname &&
        uri.port.between?(1, 65_535) && !uri.hostname.empty?

      uri
    rescue URI::InvalidURIError, URI::InvalidComponentError
      raise InvalidIssuer, "invalid HTTPS endpoint", cause: nil
    end

    def initialize(transport: nil, monotonic_clock: nil, wall_clock: nil, fetch_budget: nil)
      @transport = transport || HTTPS.new
      @clock = monotonic_clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      @wall_clock = wall_clock || -> { Time.now }
      unless fetch_budget.nil? || fetch_budget.respond_to?(:claim)
        raise ArgumentError, "fetch_budget must respond to claim"
      end
      @fetch_budget = fetch_budget
      @entries = {}
      @mutex = Mutex.new
    end

    def resolve(issuer, kid, refresh: false)
      raise InvalidIssuer, "invalid issuer identifier" unless self.class.valid_issuer?(issuer)

      entry = @mutex.synchronize do
        @entries.fetch(issuer) do
          raise Unavailable, "issuer cache is full" if @entries.size >= MAX_ISSUERS

          @entries[issuer] = Entry.new(lock: Mutex.new, failures: 0)
        end
      end

      entry.lock.synchronize do
        now = @clock.call
        entry.keys = entry.valid_until = nil if entry.valid_until && now >= entry.valid_until
        keys = entry.keys
        key = select_key(keys, kid)
        return key if key && !refresh

        if entry.retry_at && now < entry.retry_at
          return key if key
          raise entry.error, "issuer key retrieval is temporarily unavailable" if entry.error
          return nil if keys

          raise Unavailable, "issuer key retrieval is rate limited"
        end

        begin
          # Gate the entire discovery attempt, including metadata failures. The
          # floor is anchored again immediately before the actual JWKS request.
          entry.retry_at = now + MIN_INTERVAL
          keys, ttl = discover(issuer) do
            reserve_fetch_budget(issuer)
            entry.retry_at = @clock.call + MIN_INTERVAL
          end
          entry.keys = ttl.positive? ? keys : nil
          entry.valid_until = @clock.call + ttl
          entry.error = nil
          entry.failures = 0
        rescue Unavailable, InvalidIssuer => error
          entry.failures = [entry.failures + 1, 5].min
          entry.retry_at = @clock.call + [MIN_INTERVAL * (2**(entry.failures - 1)), MAX_BACKOFF].min
          entry.error = error.class
          entry.keys = entry.valid_until = nil if error.is_a?(InvalidIssuer)
          # Don't revive expired keys or ignore explicit metadata mismatch.
          return key if key && error.is_a?(Unavailable) && @clock.call < entry.valid_until

          raise
        end
        select_key(keys, kid)
      end
    end

    private

    def reserve_fetch_budget(issuer)
      return unless @fetch_budget
      return if @fetch_budget.claim(issuer).equal?(true)

      raise Unavailable, "issuer key retrieval is rate limited"
    rescue StandardError
      raise Unavailable, "issuer key retrieval budget is unavailable", cause: nil
    end

    def discover(issuer)
      document, = fetch_json(issuer + DISCOVERY)
      raise IssuerMissing, "discovered issuer identifier is missing" unless document.key?("issuer")
      raise IssuerMismatch, "discovered issuer identifier does not match" unless document["issuer"] == issuer

      jwks_url = document["jwks_uri"]
      self.class.https_uri(jwks_url)
      yield
      set, response = fetch_json(jwks_url)
      keys = set["keys"]
      raise Unavailable, "invalid issuer key set" unless keys.is_a?(Array) && keys.length <= MAX_KEYS

      [deep_freeze(keys), cache_ttl(response)]
    end

    def fetch_json(url)
      self.class.https_uri(url)
      response = @transport.call(url)
      response = Response.new(body: response) if response.is_a?(String)
      raise Unavailable, "invalid issuer response" unless
        response.is_a?(Response) && response.body.is_a?(String) && response.body.bytesize <= MAX_BYTES

      source = response.body.dup.force_encoding(Encoding::UTF_8)
      raise Unavailable, "invalid issuer response encoding" unless source.valid_encoding?

      value = JSON.parse(source, object_class: JsonObject, allow_duplicate_key: false, max_nesting: 20)
      raise Unavailable, "invalid issuer response" unless value.is_a?(Hash)

      [value, response]
    rescue JSON::ParserError, EncodingError, Timeout::Error, SocketError, SystemCallError, IOError,
           OpenSSL::SSL::SSLError
      raise Unavailable, "invalid or unavailable issuer response", cause: nil
    end

    def select_key(keys, kid)
      return nil unless keys

      matches = keys.select { |jwk| jwk.is_a?(Hash) && jwk["kid"] == kid }
      raise InvalidIssuer, "ambiguous issuer key identifier" if matches.length > 1

      matches.first
    end

    def cache_ttl(response)
      directives = response.cache_control.to_s.split(",").map { |value| value.strip.downcase }
      return 0 if directives.any? { |value| /\A(?:no-store|no-cache)(?:\z|=)/.match?(value) }

      max_age = directives.filter_map { |value| value[/\Amax-age="?(\d{1,10})"?\z/, 1]&.to_i }
      age = Integer(response.age.to_s, exception: false) || 0
      ttl = if max_age.any?
              max_age.min - [age, 0].max
            elsif response.expires
              (Time.httpdate(response.expires) - @wall_clock.call).floor
            else
              DEFAULT_TTL
            end
      ttl.clamp(0, MAX_TTL)
    rescue ArgumentError
      DEFAULT_TTL
    end

    def deep_freeze(value)
      case value
      when Hash then value.each_value { |item| deep_freeze(item) }
      when Array then value.each { |item| deep_freeze(item) }
      end
      value.freeze
    end
  end
end
