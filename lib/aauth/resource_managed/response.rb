# frozen_string_literal: true

require "fast/sfv"
require "json"
require "uri"
require_relative "../request_policy"
require_relative "credentials"
require_relative "interaction_code"

module AAuth
  module ResourceManaged
    # Transport-neutral interpretation of one trusted HTTPS response. Supply its
    # effective request URI (origin + origin-form target) after TLS and without
    # redirects. Do not apply a response from an older session exchange.
    class Response
      class Error < StandardError
        attr_reader :code

        def initialize(code)
          @code = code
          super(code.to_s)
        end
      end

      FIELDS = %w[aauth-access aauth-requirement location retry-after cache-control].freeze
      MAX_FIELD = 16_384
      MAX_BODY = 16_384
      MAX_INTERVAL = (2**31) - 1
      CACHE_DIRECTIVE = /\G[ \t]*(?<name>[!#$%&'\*+.^_`|~0-9A-Za-z-]+)(?<arg>=(?:[!#$%&'\*+.^_`|~0-9A-Za-z-]+|"(?:[\t !#-\[\]-~]|\\[\t -~])*"))?[ \t]*(?:,|\z)/
      SF_STRING = /"(?:[^"\\]|\\["\\])*"/
      private_constant :FIELDS, :MAX_FIELD, :MAX_BODY, :MAX_INTERVAL, :SF_STRING, :CACHE_DIRECTIVE

      # Ruby 3.4's bundled JSON does not enforce allow_duplicate_key by
      # itself; keep duplicate detection consistent across supported Rubies.
      class UniqueObject < Hash
        def []=(key, value)
          raise JSON::ParserError, "duplicate member" if key?(key)
          super
        end
      end
      private_constant :UniqueObject

      attr_reader :state, :session_token, :poll_target, :retry_after,
                  :interaction_url, :interaction_code, :required_agent_claims, :error, :status

      def initialize(state:, status:, session_token: nil, poll_target: nil,
                     retry_after: nil, interaction_url: nil, interaction_code: nil, required_agent_claims: nil, error: nil)
        @state = state
        @status = status
        @session_token = session_token
        @poll_target = poll_target
        @retry_after = retry_after
        @interaction_url = interaction_url
        @interaction_code = interaction_code
        @required_agent_claims = required_agent_claims
        @error = error
        freeze
      end
      private_class_method :new

      def pending? = %i[pending interaction approval interacting backoff].include?(@state)

      def inspect = "#<#{self.class} state=#{state} status=#{status} [redacted]>"
      alias_method :to_s, :inspect
      def pretty_print(printer) = printer.text(inspect)
      def as_json(*) = raise(TypeError, "response is not serializable")
      def to_json(*) = raise(TypeError, "response is not serializable")
      def encode_with(*) = raise(TypeError, "response is not serializable")
      def marshal_dump = raise(TypeError, "response is not serializable")

      class << self
        # prior_interval is nil on the initial request, or the last poll interval
        # when request_target is the validated, explicitly signed poll target.
        def parse(origin:, request_target:, status:, headers:, body: nil,
                  prior_interval: nil, interaction_origins: nil)
          source = normalize_origin(origin)
          fail_with(:invalid_origin) unless source
          fail_with(:invalid_target) unless request_target.instance_of?(String) && request_target.bytesize <= RequestPolicy::MAX_TARGET
          request_target = request_target.b.freeze
          fail_with(:invalid_target) unless valid_target?(request_target)
          fail_with(:invalid_status) unless status.instance_of?(Integer) && status.between?(200, 599)
          unless prior_interval.nil? || (prior_interval.instance_of?(Integer) && prior_interval.between?(0, MAX_INTERVAL))
            fail_with(:invalid_interval)
          end

          fields = extract_fields(headers)
          session = Credentials.token(fields["aauth-access"]) if fields.key?("aauth-access")
          fail_with(:invalid_session_token) if fields.key?("aauth-access") && !session
          requirement, params = read_requirement(fields["aauth-requirement"])
          options = {status: status, session_token: session}

          # Don't let a superficially successful status override an unsupported
          # requirement. A valid token replacement is independent of whether
          # the particular requirement can be satisfied.
          if requirement && !%w[agent-token interaction approval].include?(requirement)
            return new(**options, state: :error, error: :unsupported_requirement)
          end
          if requirement == "agent-token"
            fail_with(:invalid_requirement) unless status == 401
            return new(**options, state: :challenge, error: :agent_token_required,
                       required_agent_claims: read_agent_claims(params))
          end
          if requirement && (status != 202 || !fields.key?("location") || !fields.key?("retry-after"))
            fail_with(:invalid_requirement)
          end

          if status == 202 && fields.key?("location")
            target = resolve_poll(source, request_target, fields.fetch("location"))
            fail_with(:invalid_cache_control) unless no_store?(fields["cache-control"])
            interval = seconds(fields["retry-after"], fallback: 5)
            phase = deferred_status(body)
            if requirement == "interaction"
              destination, code = read_interaction(params, source, interaction_origins)
              return new(**options, state: :interaction, poll_target: target, retry_after: interval,
                         interaction_url: destination, interaction_code: code) unless phase == "interacting"
            end
            state = phase == "interacting" ? :interacting : (requirement == "approval" ? :approval : :pending)
            return new(**options, state: state, poll_target: target, retry_after: interval)
          end

          # 429 and retryable 503 do not indicate pending authorization. They
          # only govern pacing when the caller explicitly identifies a poll.
          if status == 429 && prior_interval
            interval = [prior_interval + 5, seconds(fields["retry-after"], fallback: 0)].max
            fail_with(:invalid_interval) if interval > MAX_INTERVAL
            return new(**options, state: :backoff, poll_target: request_target, retry_after: interval)
          end
          if status == 503 && prior_interval && fields.key?("retry-after")
            interval = seconds(fields["retry-after"], fallback: 5)
            return new(**options, state: :backoff, poll_target: request_target, retry_after: interval)
          end

          state, error = case status
                         when 200..299 then [:complete, nil]
                         when 401 then [:error, :authentication_failed]
                         when 403 then [:denied, :denied]
                         when 408 then [:expired, :expired]
                         when 410 then [:gone, :gone]
                         when 429 then [:error, :rate_limited]
                         when 503 then [:unavailable, :temporarily_unavailable]
                         else [:error, :request_failed]
                         end
          new(**options, state: state, error: error)
        rescue URI::Error, EncodingError
          fail_with(:invalid_url)
        end

        private

        def fail_with(code) = raise(Error.new(code), cause: nil)

        def valid_target?(target)
          RequestPolicy.valid_target?(target) && !target.start_with?("//")
        end

        def extract_fields(headers)
          fail_with(:invalid_headers) unless headers.instance_of?(Hash) && headers.size <= 128
          headers.each_with_object({}) do |(name, value), fields|
            next unless name.instance_of?(String) && name.bytesize <= 32 && name.ascii_only?

            key = name.downcase
            next unless FIELDS.include?(key)

            fail_with(:invalid_headers) if fields.key?(key)
            if value.instance_of?(Array)
              fail_with(:invalid_headers) unless value.size == 1
              value = value.first
            end
            unless value.instance_of?(String) && value.bytesize <= MAX_FIELD && value.ascii_only? &&
                   value.match?(/\A[\x09\x20-\x7e]*\z/)
              fail_with(:invalid_headers)
            end

            fields[key] = value.strip.freeze
          end
        end

        def read_requirement(value)
          return [nil, nil] unless value

          dictionary = Fast::SFV.parse_dict(value)
          item = dictionary["requirement"]
          unless item.is_a?(Fast::SFV::Item) && item.value.is_a?(Fast::SFV::Token)
            fail_with(:invalid_requirement)
          end

          # The generic decoder coalesces repeated keys. Reject duplicated
          # recognized members/parameters, while ignoring unknown parameters.
          members = value.gsub(SF_STRING, "").split(",").select { |part| part.lstrip.match?(/\Arequirement(?:[=; ]|\z)/) }
          fail_with(:invalid_requirement) unless members.size == 1
          %w[url code agent-claims].each do |name|
            fail_with(:invalid_requirement) if members.first.scan(/; *#{name}(?=[=; ]|\z)/).size > 1
          end

          [item.value.to_s, item.params]
        rescue Fast::SFV::ParseError
          fail_with(:invalid_requirement)
        end

        def read_agent_claims(params)
          return nil unless params.key?("agent-claims")
          claims = params.fetch("agent-claims")
          fail_with(:invalid_requirement) unless sf_string?(claims) && claims.bytesize <= 4096
          names = claims.split(" ")
          fail_with(:invalid_requirement) unless names.size.between?(1, 128)

          names.map!(&:freeze).freeze
        end

        def normalize_origin(origin)
          return unless origin.instance_of?(String)
          return unless origin.ascii_only? && origin.bytesize <= 270 && origin.match?(%r{\Ahttps://[^/?#]+/?\z})

          authority = RequestPolicy.canonical_authority(origin.delete_prefix("https://").delete_suffix("/"))
          "https://#{authority}".freeze if authority
        end

        def resolve_poll(origin, request_target, value)
          fail_with(:invalid_location) unless safe_url?(value) && !value.start_with?("//")

          resolved = URI.join("#{origin}#{request_target}", value)
          fail_with(:invalid_location) unless origin_of(resolved) == origin && resolved.fragment.nil?

          target = resolved.request_uri
          fail_with(:invalid_location) unless valid_target?(target)
          target.freeze
        end

        def origin_of(uri)
          return unless uri.is_a?(URI::HTTPS) && uri.userinfo.nil? && uri.host

          authority = RequestPolicy.canonical_authority("#{uri.host}:#{uri.port}")
          "https://#{authority}" if authority
        end

        def safe_url?(value)
          value.instance_of?(String) && value.ascii_only? && value.bytesize.between?(1, RequestPolicy::MAX_TARGET) &&
            value.match?(/\A[\x21-\x7e]+\z/) && !value.include?("\\")
        end

        def read_interaction(params, source, interaction_origins)
          url = params["url"]
          wire_code = params["code"]
          fail_with(:invalid_interaction) unless sf_string?(url) && sf_string?(wire_code)
          code = InteractionCode.wire_value(wire_code)
          fail_with(:invalid_interaction) unless safe_url?(url) && code && url.start_with?("https://")
          uri = URI.parse(url)
          origin = origin_of(uri)
          allowlist = interaction_origins || [source]
          unless allowlist.instance_of?(Array) && allowlist.size <= 32
            fail_with(:invalid_interaction_origin)
          end
          trusted = allowlist.map { |item| normalize_origin(item) }
          fail_with(:invalid_interaction_origin) unless origin && !trusted.include?(nil) && trusted.include?(origin)
          fail_with(:invalid_interaction) unless uri.query.nil? && uri.fragment.nil? && valid_target?(uri.request_uri)

          ["#{url}?code=#{code}".freeze, code]
        end

        def sf_string?(value)
          value.instance_of?(String) && value.encoding != Encoding::BINARY
        end

        def no_store?(value)
          return false unless value

          offset = 0
          found = false
          while offset < value.length
            match = CACHE_DIRECTIVE.match(value, offset)
            return false unless match

            found = true if match[:name].casecmp?("no-store") && match[:arg].nil?
            offset = match.end(0)
          end
          found
        end

        def seconds(value, fallback:)
          return fallback unless value
          fail_with(:invalid_interval) unless value.match?(/\A[0-9]{1,10}\z/) && value.to_i <= MAX_INTERVAL
          value.to_i
        end

        def deferred_status(body)
          fail_with(:invalid_pending_body) unless body.instance_of?(String) && body.bytesize <= MAX_BODY
          value = JSON.parse(body, object_class: UniqueObject, max_nesting: 12, allow_duplicate_key: false)
          phase = value["status"] if value.instance_of?(UniqueObject)
          fail_with(:invalid_pending_body) unless phase.instance_of?(String)

          phase
        rescue JSON::ParserError
          fail_with(:invalid_pending_body)
        end
      end
    end
  end
end
