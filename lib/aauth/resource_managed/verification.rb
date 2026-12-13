# frozen_string_literal: true

require_relative "credentials"
require_relative "result"

module AAuth
  module ResourceManaged
    # Included by Verifier. Public methods are explicitly scoped away from the
    # original identity endpoints. HTTPS and raw header cardinality are ingress
    # assertions, not inferred from forwarded headers.
    module Verification
      MAX_OBSERVED_HEADERS = 256
      CAPABILITIES = "aauth-capabilities"
      AUTHORIZATION = "authorization"
      FIELDS = {AUTHORIZATION => 4128, CAPABILITIES => 1024}.freeze

      # Use purpose: :identity solely for enrollment/poll routing, never for
      # protected application calls. session_lookup is trusted application code
      # returning a SessionGrant with finite epoch expiry or nil for denial.
      def verify_resource_request(method:, authority:, target:, headers:, origin:, purpose: :session,
                                  body: nil, session_lookup: nil)
        unless %i[identity session].include?(purpose)
          raise ArgumentError, "purpose must be :identity or :session"
        end
        unless origin.instance_of?(String) && origin.bytesize <= 268 && origin.start_with?("https://") &&
               RequestPolicy.canonical_authority(origin.delete_prefix("https://")) == origin.delete_prefix("https://")
          raise ArgumentError, "origin must be a canonical configured HTTPS origin"
        end
        origin = origin.b.freeze
        method = method.b.freeze if method.instance_of?(String) && method.bytesize <= 4
        target = target.b.freeze if target.instance_of?(String) && target.bytesize <= RequestPolicy::MAX_TARGET
        return rma_error(:unsupported_request) unless RequestPolicy.valid_target?(target) &&
          !target.start_with?("//") && "https://#{normalize_authority(authority)}" == origin
        return rma_error(:unsupported_request) unless (method == "GET" && (body.nil? || body == "")) ||
          (method == "POST" && purpose == :session)
        return rma_error(:post_disabled) if method == "POST" && !@post

        # Copy one complete header projection. No separate caller-owned read of
        # Authorization after its signed bytes have been bound to this result.
        headers = resource_fields(headers, method:)
        if (fields = headers.slice(*Verifier::CREDENTIAL_FIELDS)).empty?
          return rma_error(:challenge, "AAuth-Requirement" => "requirement=agent-token") unless headers.key?(AUTHORIZATION)
          return rma_signature_error(:invalid_signature)
        end
        return rma_error(:session_required) if purpose == :session && !headers.key?(AUTHORIZATION)
        return rma_error(:invalid_session) if purpose == :identity && headers.key?(AUTHORIZATION)
        token = Credentials.authorization(resource_field(headers[AUTHORIZATION])) if headers.key?(AUTHORIZATION)
        return rma_error(:invalid_session) if purpose == :session && !token

        capabilities = headers[CAPABILITIES]
        interaction = resource_interaction_capability(capabilities) if capabilities
        if method == "POST"
          proof = verify_post_proof(method:, authority: origin.delete_prefix("https://"), target:, headers:, body:, resource: true,
                                    max_body_bytes: @post.max_body_bytes)
          return rma_error(proof.error, proof.response_headers) unless resource_post_proof?(proof)

          principal = Principal.new(issuer: proof.issuer, agent_id: proof.agent_id,
                                    key_thumbprint: Base64.urlsafe_encode64(proof.confirmation_thumbprint, padding: false).freeze,
                                    origin:)
          expires_at = resource_session_expiry(session_lookup, principal, token, method, target)
          return expires_at if expires_at.instance_of?(ResourceManaged::Result)

          case @post_replay_gate.claim(proof, window: Verifier::WINDOW) { check_replay_freshness(proof) }
          when :accepted
            resource_check_freshness(principal, proof.signature_params, proof.token_expires,
                                     proof.token_not_before, proof.token_id, expires_at)
            return rma_result(principal:, verified_body: proof.snapshot.body, session: true, interaction: !!interaction)
          when :duplicate
            return rma_error(:replay_detected, "Signature-Error" => "error=invalid_signature")
          else
            return rma_error(:replay_unavailable)
          end
        end

        path, separator, query = target.partition("?")
        required, allowed = RequestPolicy.resource_components(method:, query_present: !separator.empty?,
                                                              session: !!token, capabilities: !!capabilities)
        issuer, agent_id, key, params, exp, nbf, jti =
          verify_signed_request(fields, required, allowed, include_replay_inputs: true, resource: true) do
            signature_values(method, origin.delete_prefix("https://"), path, query, fields)
              .merge(resource_signature_values(headers))
          end
        principal = Principal.new(issuer:, agent_id:, key_thumbprint: Base64.urlsafe_encode64(confirmation_thumbprint(key), padding: false).freeze, origin:)
        expires_at = resource_session_expiry(session_lookup, principal, token, method, target) if token
        return expires_at if expires_at.instance_of?(ResourceManaged::Result)

        resource_check_freshness(principal, params, exp, nbf, jti, expires_at)
        rma_result(principal:, session: !!token, interaction: !!interaction)
      rescue Verifier.const_get(:Rejection, false) => error
        return rma_error(error.code) if %i[session_denied key_unavailable].include?(error.code)

        wire = post_error_result(error)
        rma_error(wire.error, wire.response_headers)
      rescue IssuerKeys::Unavailable
        rma_error(:key_unavailable)
      rescue IssuerKeys::InvalidIssuer => error
        rma_signature_error(error.code == :invalid_issuer ? :invalid_jwt : error.code)
      rescue Fast::SFV::ParseError
        rma_signature_error(:invalid_input)
      rescue OpenSSL::PKey::PKeyError
        rma_signature_error(:invalid_signature)
      end

      private

      def rma_result(**values) = ResourceManaged::Result.send(:new, **values)
      def rma_error(error, response_headers = {}) = rma_result(error:, response_headers: response_headers.transform_values(&:freeze))
      def rma_signature_error(code) = rma_error(code, "Signature-Error" => "error=#{code}")

      def resource_fields(headers, method:)
        reject(:invalid_input) unless headers.is_a?(Hash) && headers.size <= MAX_OBSERVED_HEADERS

        relevant = Verifier::CREDENTIAL_FIELDS + FIELDS.keys
        relevant += RequestPolicy::POST_FIELDS + %w[content-encoding trailer] if method == "POST"
        headers.each_with_object({}) do |(name, value), result|
          next unless name.instance_of?(String) && name.bytesize <= 32 && name.ascii_only?

          field = name.downcase
          next unless relevant.include?(field)

          limit = FIELDS.fetch(field, Verifier::MAX_FIELD)
          reject(:invalid_input) if result.key?(field) || !value.instance_of?(String) || value.bytesize > limit
          snapshot = value.b.freeze
          reject(:invalid_input) unless snapshot.bytesize <= limit && /\A[\x09\x20-\x7e]*\z/n.match?(snapshot)
          result[field] = snapshot
        end.freeze
      end

      def resource_field(value) = value.gsub(/\A[ \t]+|[ \t]+\z/n, "")

      def resource_signature_values(headers)
        FIELDS.each_key.each_with_object({}) do |field, values|
          values[field] = resource_field(headers.fetch(field)) if headers.key?(field)
        end
      end

      def resource_interaction_capability(value)
        parsed = Fast::SFV.parse_list(value)
        return false unless parsed.all? { |item| item.is_a?(Fast::SFV::Item) && item.value.is_a?(Fast::SFV::Token) }

        parsed.any? { |item| item.value == "interaction" }
      end

      def resource_session_expiry(lookup, principal, token, method, target)
        return rma_error(:session_unavailable) unless lookup.respond_to?(:call)

        digest = OpenSSL::Digest::SHA256.hexdigest(token).freeze
        grant = lookup.call(principal:, token_digest: digest, method:, target:)
        return rma_error(:session_denied) if grant.nil?
        return rma_error(:session_unavailable) unless grant.instance_of?(SessionGrant) &&
          (grant.expires_at.instance_of?(Integer) || grant.expires_at.instance_of?(Float)) && grant.expires_at.finite?

        grant.expires_at > now ? grant.expires_at : rma_error(:session_denied)
      rescue StandardError
        rma_error(:session_unavailable)
      end

      def resource_check_revocation(issuer, jti)
        return unless @revoked

        begin
          outcome = @revoked.call(issuer, jti)
        rescue StandardError
          reject(:key_unavailable)
        end
        reject(:revoked_jwt) if outcome
      end

      def resource_check_freshness(principal, params, exp, nbf, jti, session_expiry)
        resource_check_revocation(principal.issuer, jti)
        at = now
        check_token_time(exp, nbf, at)
        check_time(params, at)
        reject(:session_denied) if session_expiry && session_expiry <= at
      end
    end
    private_constant :Verification
  end
end
