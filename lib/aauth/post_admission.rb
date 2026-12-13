# frozen_string_literal: true

require_relative "request_policy"
require_relative "post_body_integrity"

module AAuth
  # Internal preparation only. An admitted request has not been authenticated.
  # The opt-in POST verifier wraps this intake with proof and replay checks.
  # Upstream framing, original field occurrences and raw target must be
  # checked by trusted ingress; a normal Hash cannot attest to them.
  # The caller must not mutate the inputs during admission.
  module PostAdmission
    DEFAULT_MAX_BODY_BYTES = 64 * 1024
    HARD_MAX_BODY_BYTES = 1024 * 1024
    MAX_HEADERS = 256
    MAX_PROOF_FIELD = 16_384
    MAX_BODY_FIELD = 256
    PROOF_FIELDS = %w[signature-key signature-input signature].freeze
    FIELD_LIMITS = PROOF_FIELDS.to_h { |name| [name, MAX_PROOF_FIELD] }
                              .merge(RequestPolicy::POST_FIELDS.to_h { |name| [name, MAX_BODY_FIELD] })
                              .merge("content-encoding" => MAX_BODY_FIELD, "trailer" => MAX_BODY_FIELD).freeze
    RESOURCE_FIELDS = FIELD_LIMITS.merge("authorization" => 4128, "aauth-capabilities" => 1024).freeze
    HTTP_FIELD_BYTES = /\A[\x09\x20-\x7e]*\z/n
    CONTENT_TYPE = /\A[ \t]*application\/json[ \t]*\z/in

    class Rejection < StandardError
      attr_reader :code

      def initialize(code)
        @code = code
        super(code.to_s)
      end
    end

    class Snapshot
      attr_reader :authority, :target, :headers, :body, :required_components, :allowed_components

      def initialize(authority:, target:, headers:, body:)
        @authority = authority.freeze
        @target = target
        @headers = headers
        @body = body
        @required_components, @allowed_components =
          RequestPolicy.post_components(query_present: target.include?("?"))
        freeze
      end

      # A matching body digest is not an authenticated request.
      def check_body_integrity = PostBodyIntegrity.check(self)

      def inspect = "#<#{self.class} unauthenticated>"
      alias_method :to_s, :inspect
    end
    private_constant :Snapshot

    module_function

    def validate_max_body_bytes!(max_body_bytes)
      unless max_body_bytes.is_a?(Integer) && max_body_bytes.between?(1, HARD_MAX_BODY_BYTES)
        raise ArgumentError, "max_body_bytes must be an integer between 1 and #{HARD_MAX_BODY_BYTES}"
      end
    end

    def prepare(method:, authority:, target:, headers:, body:, max_body_bytes: DEFAULT_MAX_BODY_BYTES, resource: false)
      validate_max_body_bytes!(max_body_bytes)
      reject(:unsupported_request) unless method.instance_of?(String) && method == "POST" &&
                                           authority.instance_of?(String) && target.instance_of?(String) &&
                                           RequestPolicy.valid_target?(target)
      canonical_authority = RequestPolicy.canonical_authority(authority)
      reject(:unsupported_request) unless canonical_authority
      reject(:unsupported_request) unless body.instance_of?(String) && !body.empty?
      reject(:payload_too_large) if body.bytesize > max_body_bytes

      copied_fields = snapshot_fields(headers, limits: resource ? RESOURCE_FIELDS : FIELD_LIMITS)
      reject(:unsupported_media_type) if copied_fields.key?("content-encoding")
      reject(:invalid_input) if copied_fields.key?("trailer")

      # An absent Content-Type is classified later, after credential presence
      # and coverage have been determined. Present but unsupported is admission.
      media_type = copied_fields["content-type"]
      reject(:unsupported_media_type) if media_type && !CONTENT_TYPE.match?(media_type)

      copied_target = target.b.freeze
      copied_body = body.b.freeze
      reject(:unsupported_request) unless RequestPolicy.valid_target?(copied_target) && !copied_body.empty?
      reject(:payload_too_large) if copied_body.bytesize > max_body_bytes
      Snapshot.new(authority: canonical_authority, target: copied_target, headers: copied_fields, body: copied_body)
    end

    def snapshot_fields(headers, limits: FIELD_LIMITS)
      reject(:invalid_input) unless headers.is_a?(Hash) && headers.size <= MAX_HEADERS

      headers.each_with_object({}) do |(name, value), fields|
        next unless name.instance_of?(String) && name.bytesize <= 32 && name.ascii_only?

        field = name.downcase
        limit = limits[field]
        next unless limit

        reject(:invalid_input) if fields.key?(field) || !value.instance_of?(String) || value.bytesize > limit
        copy = value.b.freeze
        reject(:invalid_input) if copy.bytesize > limit || !HTTP_FIELD_BYTES.match?(copy)
        fields[field.freeze] = copy
      end.freeze
    end

    def reject(code) = raise(Rejection.new(code))
    private_class_method :snapshot_fields, :reject
  end
  private_constant :PostAdmission
end
