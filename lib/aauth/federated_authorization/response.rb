# frozen_string_literal: true

require "fast/sfv"
require "json"
require "uri"
require_relative "../request_policy"
require_relative "../resource_managed/interaction_code"

module AAuth
  module FederatedAuthorization
    # Interprets a response received by the PS from its configured AS over
    # authenticated TLS without redirects. Match it to the actual request before
    # parsing. A :grant here is still unverified wire data, not authorization.
    class Response
      class Error < StandardError
        attr_reader :code

        def initialize(code)
          @code = code
          super(code.to_s)
        end
      end

      module Redacted
        def inspect = "#<#{self.class} [redacted]>"
        alias_method :to_s, :inspect
        def pretty_print(printer) = printer.text(inspect)
        def as_json(*) = raise(TypeError, "response is not serializable")
        def to_json(*) = raise(TypeError, "response is not serializable")
        def encode_with(*) = raise(TypeError, "response is not serializable")
        def marshal_dump = raise(TypeError, "response is not serializable")
      end

      # Hand off opaque data to the Host, never authenticate or pay with it.
      class Payment
        include Redacted

        attr_reader :headers, :body

        def initialize(headers:, body:)
          @headers, @body = headers.freeze, body
          freeze
        end
        private_class_method :new
      end

      FIELDS = %w[aauth-access aauth-requirement cache-control content-type location payment-required retry-after
                  signature-error www-authenticate].freeze
      MAX_FIELD = 16_384
      MAX_BODY = 16_384
      MAX_TOKEN = 8192
      MAX_INTERVAL = (2**31) - 1
      MAX_TEXT = 4096
      MAX_NAMES = 32
      SF_STRING = /"(?:[^"\\]|\\["\\])*"/
      ERROR_NAME = /\A[a-z][a-z0-9_-]{0,63}\z/
      CLAIM_NAME = /\A[A-Za-z0-9_][A-Za-z0-9_.:\/-]{0,127}\z/
      CACHE_DIRECTIVE = /\G[ \t]*(?<name>[!\#$%&'*+.^_`|~0-9A-Za-z-]+)(?<arg>=(?:[!\#$%&'*+.^_`|~0-9A-Za-z-]+|"(?:[\t !#-\[\]-~]|\\[\t -~])*"))?[ \t]*(?:,|\z)/
      private_constant :FIELDS, :MAX_FIELD, :MAX_BODY, :MAX_TOKEN, :MAX_INTERVAL, :MAX_TEXT, :MAX_NAMES,
                       :SF_STRING, :ERROR_NAME, :CLAIM_NAME, :CACHE_DIRECTIVE, :Redacted

      class UniqueObject < Hash
        def []=(key, value)
          raise JSON::ParserError, "duplicate member" if key?(key)

          super
        end
      end
      private_constant :UniqueObject

      include Redacted

      attr_reader :state, :status, :poll_target, :retry_after, :auth_token, :expires_in, :required_claims,
                  :interaction_url, :interaction_code, :question, :options, :timeout, :payment, :error, :wire_error

      def initialize(state:, status:, poll_target: nil, retry_after: nil, auth_token: nil, expires_in: nil,
                     required_claims: nil, interaction_url: nil, interaction_code: nil, question: nil,
                     options: nil, timeout: nil, payment: nil, error: nil, wire_error: nil)
        @state, @status, @poll_target, @retry_after = state, status, poll_target, retry_after
        @auth_token, @expires_in, @required_claims = auth_token, expires_in, required_claims
        @interaction_url, @interaction_code = interaction_url, interaction_code
        @question, @options, @timeout = question, options, timeout
        @payment, @error, @wire_error = payment, error, wire_error
        freeze
      end
      private_class_method :new

      def pending? = %i[pending approval interaction interacting claims clarification payment_required backoff].include?(@state)
      # Draft 00 identifies clarification by the pending URL, not a separate ID.
      def clarification_id = nil

      class << self
        # prior_interval is only supplied for a request to the already bound
        # pending target, not for an initial POST or a new exchange.
        def parse(origin:, request_target:, status:, headers:, body: nil, prior_interval: nil)
          origin = normalize_origin(origin)
          reject(:invalid_origin) unless origin
          reject(:invalid_target) unless request_target.instance_of?(String) &&
            request_target.bytesize <= RequestPolicy::MAX_TARGET
          request_target = request_target.b.freeze
          reject(:invalid_target) unless valid_target?(request_target)
          reject(:invalid_status) unless status.instance_of?(Integer) && status.between?(200, 599)
          reject(:invalid_interval) unless prior_interval.nil? || seconds_value?(prior_interval)
          unless body.nil?
            reject(:invalid_body) unless body.instance_of?(String) && body.bytesize <= MAX_BODY
            body = body.b.freeze
            reject(:invalid_body) if body.bytesize > MAX_BODY
          end

          fields = extract_fields(headers)
          reject(:invalid_response) if fields.key?("aauth-access")
          requirement, params = read_requirement(fields["aauth-requirement"])
          if status != 202 && (requirement || (status != 402 && fields.key?("location")))
            reject(:invalid_response)
          end

          if fields.key?("signature-error")
            reject(:invalid_response) unless [400, 401].include?(status)
            return authentication_failed(status, fields)
          end

          case status
          when 200 then grant(status, fields, body)
          when 202 then pending(status, fields, body, origin, request_target, prior_interval, requirement, params)
          when 402 then payment_required(status, fields, body, origin, request_target, prior_interval)
          when 401 then authentication_failed(status, fields)
          when 429, 503 then rate_response(status, fields, request_target, prior_interval)
          else terminal(status, fields, body)
          end
        rescue URI::Error, EncodingError
          reject(:invalid_url)
        end

        private

        def grant(status, fields, body)
          document = json_object(fields, body, "application/json", :invalid_grant)
          compact = document["auth_token"]
          expires = document["expires_in"]
          unless compact.instance_of?(String) && compact.bytesize.between?(1, MAX_TOKEN) &&
                 compact.ascii_only? && /\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/.match?(compact) &&
                 (!document.key?("expires_in") || (expires.instance_of?(Integer) && expires.between?(1, 3600)))
            reject(:invalid_grant)
          end

          new(status:, state: :grant, auth_token: compact.freeze, expires_in: expires)
        end

        def pending(status, fields, body, origin, request_target, prior_interval, requirement, params)
          unless fields.key?("location")
            reject(:invalid_requirement) if requirement
            return new(status:, state: :complete, error: :no_auth_token)
          end

          target = pending_target(origin, request_target, fields.fetch("location"), prior_interval)
          reject(:invalid_cache_control) unless no_store?(fields["cache-control"])
          if %w[approval interaction].include?(requirement) && !fields.key?("retry-after")
            reject(:invalid_interval)
          end
          interval = seconds(fields["retry-after"], fallback: 5)
          document = json_object(fields, body, "application/json", :invalid_pending_body)
          phase = bounded_text(document["status"], max: 64, code: :invalid_pending_body)
          context = {status:, poll_target: target, retry_after: interval}

          case requirement
          when nil then new(**context, state: phase == "interacting" ? :interacting : :pending)
          when "approval" then new(**context, state: :approval)
          when "interaction"
            url, code = interaction(params, origin)
            return new(**context, state: :interacting) if phase == "interacting"

            new(**context, state: :interaction, interaction_url: url, interaction_code: code)
          when "claims"
            new(**context, state: :claims, required_claims: claim_names(document["required_claims"]))
          when "clarification"
            question = bounded_text(document["clarification"], max: MAX_TEXT, code: :invalid_clarification)
            timeout = document["timeout"]
            if document.key?("timeout") && (!seconds_value?(timeout) || timeout.zero?)
              reject(:invalid_clarification)
            end
            choices = document["options"]
            if document.key?("options")
              reject(:invalid_clarification) unless choices.instance_of?(Array) && choices.size.between?(1, MAX_NAMES)
              choices = choices.map { |choice| bounded_text(choice, max: 256, code: :invalid_clarification) }.freeze
            end
            new(**context, state: :clarification, question:, options: choices, timeout:)
          else reject(:unsupported_requirement)
          end
        end

        def payment_required(status, fields, body, origin, request_target, prior_interval)
          target = pending_target(origin, request_target, fields["location"], prior_interval)
          payment = Payment.send(:new, headers: fields.slice("www-authenticate", "payment-required", "content-type"), body:)
          new(status:, state: :payment_required, poll_target: target,
              retry_after: seconds(fields["retry-after"], fallback: 5), payment:)
        end

        def authentication_failed(status, fields)
          raw = fields["signature-error"] || reject(:invalid_signature_error)
          item = dictionary_item(raw, "error", :invalid_signature_error)
          error = item.value.to_s
          reject(:invalid_signature_error) unless ERROR_NAME.match?(error)
          new(status:, state: :error, error: :authentication_failed, wire_error: error.freeze)
        end

        def rate_response(status, fields, request_target, prior_interval)
          if status == 429 && prior_interval
            interval = [prior_interval + 5, seconds(fields["retry-after"], fallback: 0)].max
            reject(:invalid_interval) unless seconds_value?(interval)
            return new(status:, state: :backoff, poll_target: request_target, retry_after: interval, error: :rate_limited)
          end

          if status == 503 && prior_interval
            interval = seconds(fields["retry-after"], fallback: 5)
            return new(status:, state: :backoff, poll_target: request_target, retry_after: interval,
                       error: :temporarily_unavailable)
          end

          error = status == 429 ? :rate_limited : :temporarily_unavailable
          new(status:, state: :unavailable, error:)
        end

        def terminal(status, fields, body)
          if [400, 403, 408, 410, 500].include?(status) || media_type?(fields, "application/problem+json")
            document = json_object(fields, body, "application/problem+json", :invalid_problem)
            value = document["error"]
            reject(:invalid_problem) unless value.instance_of?(String) && value.ascii_only? && ERROR_NAME.match?(value)
            reject(:invalid_problem) if document.key?("status") && !document["status"].eql?(status)
            wire_error = value.freeze
          end

          state, error = case status
                         when 403 then [:denied, :denied]
                         when 408 then [:expired, :expired]
                         when 410 then [:gone, :gone]
                         when 500..599 then [:unavailable, :as_unreachable]
                         else [:error, :request_failed]
                         end
          new(status:, state:, error:, wire_error:)
        end

        def reject(code) = raise(Error.new(code), cause: nil)

        def extract_fields(headers)
          reject(:invalid_headers) unless headers.instance_of?(Hash) && headers.size <= 128
          headers.each_with_object({}) do |(name, value), fields|
            next unless name.instance_of?(String) && name.ascii_only? && name.bytesize <= 32

            key = name.downcase
            next unless FIELDS.include?(key)

            reject(:invalid_headers) if fields.key?(key)
            if value.instance_of?(Array)
              reject(:invalid_headers) unless value.size == 1
              value = value.first
            end
            unless value.instance_of?(String) && value.ascii_only? && value.bytesize <= MAX_FIELD &&
                   /\A[\x09\x20-\x7e]*\z/.match?(value)
              reject(:invalid_headers)
            end

            snapshot = value.b.strip.freeze
            reject(:invalid_headers) if snapshot.bytesize > MAX_FIELD || !/\A[\x09\x20-\x7e]*\z/.match?(snapshot)
            fields[key] = snapshot
          end
        end

        def read_requirement(value)
          return [nil, nil] unless value

          item = dictionary_item(value, "requirement", :invalid_requirement, singleton_params: %w[url code])
          [item.value.to_s, item.params]
        end

        def dictionary_item(value, name, code, singleton_params: [])
          item = Fast::SFV.parse_dict(value)[name]
          reject(code) unless item.is_a?(Fast::SFV::Item) && item.value.is_a?(Fast::SFV::Token)
          # The generic decoder can coalesce duplicate dictionary members and
          # parameters. Do not choose between conflicting values.
          members = value.gsub(SF_STRING, '""').split(",").select { |part| part.lstrip.match?(/\A#{name}(?:[=; ]|\z)/) }
          reject(code) unless members.length == 1
          singleton_params.each do |param|
            reject(code) if members.first.scan(/; *#{param}(?=[=; ]|\z)/).length > 1
          end
          item
        rescue Fast::SFV::ParseError
          reject(code)
        end

        def media_type?(fields, expected)
          value = fields["content-type"]
          return false unless value && !value.include?(",")

          value.split(";", 2).first&.strip&.casecmp?(expected)
        end

        def json_object(fields, body, type, code)
          reject(code) unless media_type?(fields, type) && body
          bytes = body.dup.force_encoding(Encoding::UTF_8)
          reject(code) unless bytes.valid_encoding?
          value = JSON.parse(bytes, object_class: UniqueObject, max_nesting: 12, allow_duplicate_key: false)
          reject(code) unless value.instance_of?(UniqueObject)
          value
        rescue JSON::ParserError
          reject(code)
        end

        def bounded_text(value, max:, code:)
          unless value.instance_of?(String) && value.bytesize.between?(1, max) && value.valid_encoding? &&
                 !value.strip.empty? && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.match?(value)
            reject(code)
          end
          value.freeze
        end

        def claim_names(value)
          unless value.instance_of?(Array) && value.length.between?(1, MAX_NAMES) &&
                 value.all? { |name| name.instance_of?(String) && name.ascii_only? && CLAIM_NAME.match?(name) && name != "sub" } &&
                 value.uniq.length == value.length
            reject(:invalid_required_claims)
          end
          value.map(&:freeze).freeze
        end

        def valid_target?(target)
          RequestPolicy.valid_target?(target) && !target.start_with?("//")
        end

        def normalize_origin(origin)
          return unless origin.instance_of?(String) && origin.ascii_only? && origin.bytesize <= 270 &&
                        %r{\Ahttps://[^/?#]+/?\z}.match?(origin)
          authority = RequestPolicy.canonical_authority(origin.delete_prefix("https://").delete_suffix("/"))
          "https://#{authority}".freeze if authority
        end

        def safe_url?(value)
          value.instance_of?(String) && value.ascii_only? && value.bytesize.between?(1, RequestPolicy::MAX_TARGET) &&
            /\A[\x21-\x7e]+\z/.match?(value) && !value.include?("\\")
        end

        def origin_of(uri)
          return unless uri.is_a?(URI::HTTPS) && uri.userinfo.nil? && uri.host

          authority = RequestPolicy.canonical_authority("#{uri.host}:#{uri.port}")
          "https://#{authority}" if authority
        end

        def pending_target(origin, request_target, location, prior_interval)
          reject(:invalid_location) unless safe_url?(location) && !location.start_with?("//")
          uri = URI.join("#{origin}#{request_target}", location)
          reject(:invalid_location) unless origin_of(uri) == origin && uri.fragment.nil?
          target = uri.request_uri
          reject(:invalid_location) unless valid_target?(target) && (prior_interval.nil? || target == request_target)
          target.freeze
        rescue URI::Error
          reject(:invalid_location)
        end

        def interaction(params, origin)
          url = params["url"]
          raw_code = params["code"]
          code = ResourceManaged::InteractionCode.wire_value(raw_code) if
            raw_code.instance_of?(String) && raw_code.encoding != Encoding::BINARY
          reject(:invalid_interaction) unless url.instance_of?(String) && url.encoding != Encoding::BINARY &&
            safe_url?(url) && url.start_with?("https://") && code
          uri = URI.parse(url)
          unless origin_of(uri) == origin && uri.query.nil? && uri.fragment.nil? && valid_target?(uri.request_uri)
            reject(:invalid_interaction)
          end
          [url.freeze, code]
        rescue URI::Error
          reject(:invalid_interaction)
        end

        def seconds_value?(value)
          value.instance_of?(Integer) && value.between?(0, MAX_INTERVAL)
        end

        def seconds(value, fallback:)
          return fallback unless value
          reject(:invalid_interval) unless /\A[0-9]{1,10}\z/.match?(value) && seconds_value?(value.to_i)
          value.to_i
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
      end
    end
  end
end
