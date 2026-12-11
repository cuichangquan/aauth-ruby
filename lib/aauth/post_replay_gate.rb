# frozen_string_literal: true

require "openssl"

module AAuth
  # Internal adapter contract. A store must commit each claim atomically and
  # retain it through expires_at; the SDK supplies neither a DB nor a fallback.
  class PostReplayGate
    DOMAIN = "aauth-post-replay-v1"
    CLOCK_MARGIN = 5
    # One additional second retains the claim across the inclusive boundary.
    INCLUSIVE_MARGIN = 1
    NAMESPACE = /\A[!-~]{1,128}\z/n

    def self.validate_configuration!(store, namespace)
      unless store.respond_to?(:claim) && namespace.instance_of?(String) &&
             namespace.bytesize.between?(1, 128) && NAMESPACE.match?(namespace.b)
        raise ArgumentError, "a claim store and a 1–128 byte printable ASCII replay namespace are required"
      end
    end

    def initialize(store:, namespace:)
      self.class.validate_configuration!(store, namespace)
      @store = store
      @namespace = namespace.b.freeze
      freeze
    end

    def claim(proof, window:)
      created = proof.signature_params.fetch("created")
      expires_at = created + window + CLOCK_MARGIN + INCLUSIVE_MARGIN
      key = replay_key(proof, created)
      yield # recheck proof freshness after key derivation, just before store I/O
      claim_store(key, expires_at)
    end

    private

    def replay_key(proof, created)
      request = proof.snapshot
      path, delimiter, query = request.target.partition("?")
      canonical_query = delimiter.empty? ? "" : "?#{query}"
      fields = [DOMAIN, @namespace, proof.confirmation_thumbprint, created.to_s,
                proof.signature_params.fetch("nonce", ""), "POST", request.authority,
                path, canonical_query, proof.body_digest]
      framed = fields.map { |value| [value.bytesize].pack("N") + value.b }.join
      OpenSSL::Digest::SHA256.hexdigest(framed).freeze
    end

    def claim_store(key, expires_at)
      verdict = @store.claim(key: key, expires_at: expires_at)
      return :accepted if :accepted.equal?(verdict)
      return :duplicate if :duplicate.equal?(verdict)

      :unavailable
    rescue StandardError
      # Includes timed-out or indeterminate commits: do not retry or undo.
      :unavailable
    end
  end
  private_constant :PostReplayGate
end
