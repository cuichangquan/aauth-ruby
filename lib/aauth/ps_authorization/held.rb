# frozen_string_literal: true

require "securerandom"
require_relative "token"
require_relative "../post_admission"
require_relative "../request_policy"

module AAuth
  module PSAuthorization
    # Exact verified request snapshot for a trusted persistence adapter. The
    # explicit codec is for private storage, not for protocol or application
    # input. The store must prevent untrusted writes/reads, and keep the row and
    # result binding atomic. No JWT, raw headers or signing key is included.
    class PendingInvocation
      include Token::Redacted
      FIELDS = %w[id issuer subject thumbprint scopes method target body64 expires_at].freeze
      private_constant :FIELDS
      attr_reader :id, :issuer, :subject, :thumbprint, :scopes, :method, :target, :body, :expires_at

      def self.from_storage(row)
        unless row.instance_of?(Hash) && (row.keys - FIELDS).empty? && row.size == FIELDS.size
          raise ArgumentError, "invalid stored invocation"
        end
        encoded = row.fetch("body64")
        if encoded && !(encoded.instance_of?(String) && encoded.bytesize <= 4 * ((PostAdmission::HARD_MAX_BODY_BYTES + 2) / 3))
          raise ArgumentError, "invalid stored invocation body"
        end
        new(id: row.fetch("id"), issuer: row.fetch("issuer"), subject: row.fetch("subject"),
            thumbprint: row.fetch("thumbprint"), scopes: row.fetch("scopes"), method: row.fetch("method"),
            target: row.fetch("target"), body: encoded && Base64.strict_decode64(encoded),
            expires_at: row.fetch("expires_at"))
      end

      def initialize(id:, issuer:, subject:, thumbprint:, scopes:, method:, target:, body:, expires_at:)
        valid_body = if method == "GET"
                       body.nil?
                     else
                       method == "POST" && body.instance_of?(String) &&
                         body.bytesize.between?(1, PostAdmission::HARD_MAX_BODY_BYTES)
                     end
        unless id.instance_of?(String) && /\A[a-f0-9]{48}\z/.match?(id) &&
               IssuerKeys.valid_issuer?(issuer) && subject.instance_of?(String) && subject.valid_encoding? &&
               subject.bytesize.between?(1, 255) && !/[[:cntrl:]]/.match?(subject) &&
               thumbprint.instance_of?(String) && /\A[A-Za-z0-9_-]{43}\z/.match?(thumbprint) &&
               scopes.instance_of?(Array) && scopes.size.between?(1, 32) &&
               scopes.all? { |scope| scope.instance_of?(String) && scope.bytesize.between?(1, 96) } &&
               method.instance_of?(String) && valid_body && RequestPolicy.valid_target?(target) &&
               !target.start_with?("//") && expires_at.instance_of?(Integer) && expires_at.between?(1, (2**53) - 1)
          raise ArgumentError, "invalid stored invocation"
        end
        parsed = Token.scope_list(scopes.join(" "))
        raise ArgumentError, "invalid stored scopes" unless parsed == scopes

        @id, @issuer, @subject, @thumbprint, @method, @target = [id, issuer, subject, thumbprint, method, target].map do |part|
          part.dup.freeze
        end
        @scopes, @body, @expires_at = parsed, body&.b&.freeze, expires_at
        freeze
      rescue Token::Rejected
        raise ArgumentError, "invalid stored scopes", cause: nil
      end
      private_class_method :new

      def to_storage
        {"id" => id, "issuer" => issuer, "subject" => subject, "thumbprint" => thumbprint,
         "scopes" => scopes, "method" => method, "target" => target,
         "body64" => body && Base64.strict_encode64(body), "expires_at" => expires_at}
      end
    end

    # The persisted four-party record is deliberately not interchangeable with
    # the old three-party codec. Issuer in the base snapshot denotes the PS.
    class FederatedPendingInvocation < PendingInvocation
      PROFILE = "aauth-federated-hold-v1"
      private_constant :PROFILE
      attr_reader :access_server, :resource_id, :authority

      def self.from_storage(row)
        unless row.instance_of?(Hash) && row["profile"] == PROFILE
          raise ArgumentError, "invalid stored federation profile"
        end

        base = PendingInvocation.from_storage(row.reject { |key, _| %w[profile access_server resource_id authority].include?(key) })
        new(access_server: row["access_server"], resource_id: row["resource_id"], authority: row["authority"],
            id: base.id, issuer: base.issuer, subject: base.subject, thumbprint: base.thumbprint,
            scopes: base.scopes, method: base.method, target: base.target, body: base.body, expires_at: base.expires_at)
      end

      def initialize(access_server:, resource_id:, authority:, **fields)
        unless IssuerKeys.valid_issuer?(access_server) && IssuerKeys.valid_issuer?(resource_id) &&
               ![fields[:issuer], resource_id].include?(access_server) && authority.instance_of?(String) &&
               authority == RequestPolicy.canonical_authority(authority)
          raise ArgumentError, "invalid stored federation identities"
        end

        @access_server, @resource_id, @authority = access_server.b.freeze, resource_id.b.freeze, authority.b.freeze
        super(**fields)
      end

      def to_storage
        super.merge("profile" => PROFILE, "access_server" => access_server, "resource_id" => resource_id, "authority" => authority)
      end
    end

    # In-process reference adapter for controlled environments. Do not use it
    # for multiple web workers, production state, or durable business effects.
    # The host may replace it with a transactional implementation of these
    # atomic operations. A claim that has an uncertain outcome stays consumed.
    class MemoryPendingStore
      MAX_ENTRIES = 128

      class Record
        attr_accessor :completion_key, :receipt, :retain_until
        attr_reader :invocation

        def initialize(invocation)
          @invocation = invocation
        end
      end
      private_constant :MAX_ENTRIES, :Record

      def initialize
        @entries = {}
        @lock = Mutex.new
      end

      def create(handle:, invocation:, now:)
        @lock.synchronize do
          prune(now)
          return :unavailable if @entries.size >= MAX_ENTRIES || @entries.key?(handle)

          @entries[handle] = Record.new(invocation)
          :created
        end
      end

      def read(handle:, now:)
        @lock.synchronize do
          prune(now)
          @entries[handle]&.invocation
        end
      end

      def claim(handle:, invocation_id:, completion_key:, retain_until:, now:)
        @lock.synchronize do
          prune(now)
          row = @entries[handle]
          return :gone unless row && row.invocation.id == invocation_id
          if row.completion_key
            return :gone unless row.completion_key == completion_key

            return row.receipt || :pending
          end
          return :gone unless now < row.invocation.expires_at && now < retain_until

          row.completion_key, row.retain_until = completion_key, retain_until
          :claimed
        end
      end

      def complete(handle:, invocation_id:, completion_key:, receipt:, now:)
        @lock.synchronize do
          prune(now)
          row = @entries[handle]
          return :unavailable unless row && row.invocation.id == invocation_id &&
            row.completion_key == completion_key && row.receipt.nil?

          row.receipt = receipt
          :stored
        end
      end

      private

      def prune(now)
        @entries.delete_if { |_, row| now >= (row.retain_until || row.invocation.expires_at) }
      end
    end

    # Private orchestration. Authenticated, current PS proof is enforced by
    # the Resource entrypoint; input here is never built from unsigned claims.
    class Held
      # HTTP result snapshot stored separately from the polling protocol. A
      # successful 202 without a Location is a terminal application result.
      class Receipt
        include Token::Redacted
        MAX_BYTES = 16_384
        SAFE_HEADERS = %w[content-type].freeze
        private_constant :MAX_BYTES, :SAFE_HEADERS
        attr_reader :status, :headers, :body

        def self.from_storage(row)
          unless row.instance_of?(Hash) && row.keys.sort == %w[body64 headers status] &&
                 row["body64"].instance_of?(String) && row["body64"].bytesize <= 4 * ((MAX_BYTES + 2) / 3)
            raise ArgumentError, "invalid stored receipt"
          end
          new(status: row.fetch("status"), headers: row.fetch("headers"), body: Base64.strict_decode64(row.fetch("body64")))
        end

        def to_storage
          {"status" => status, "headers" => headers.reject { |name, _| name == "cache-control" },
           "body64" => Base64.strict_encode64(body)}
        end

        def initialize(status:, headers:, body:)
          unless status.instance_of?(Integer) && (200..599).cover?(status) &&
                 !(300..399).cover?(status) && ![410, 429].include?(status) &&
                 headers.instance_of?(Hash) && (headers.keys - SAFE_HEADERS).empty? &&
                 headers.values.all? { |value| value.instance_of?(String) && value.ascii_only? &&
                   value.bytesize.between?(1, 255) && /\A[ -~]+\z/.match?(value) } &&
                 body.instance_of?(String) && body.bytesize <= MAX_BYTES
            raise ArgumentError, "invalid bounded held invocation result"
          end

          @status, @headers, @body = status, headers.to_h { |k, v| [k.dup.freeze, v.dup.freeze] }.freeze, body.b.freeze
          @headers = @headers.merge("cache-control" => "no-store").freeze
          freeze
        end
      end

      def initialize(store:, prefix:, clock:, access_server: nil, resource_id: nil, authority: nil)
        unless %i[create read claim complete].all? { |method| store.respond_to?(method) } &&
               prefix.instance_of?(String) && %r{\A/[a-zA-Z0-9_-]{1,40}/\z}.match?(prefix)
          raise ArgumentError, "configure a pending store and a dedicated local polling path prefix"
        end

        @store, @prefix, @clock = store, prefix.dup.freeze, clock
        @access_server, @resource_id, @authority = access_server, resource_id, authority
        @snapshot = access_server ? FederatedPendingInvocation : PendingInvocation
        freeze
      end

      def create(proof:, evidence:, scopes:, expires_at:)
        handle = SecureRandom.hex(24).freeze
        federation = @access_server ? {access_server: @access_server, resource_id: @resource_id, authority: @authority} : {}
        invocation = @snapshot.send(:new, id: handle, issuer: proof.ps, subject: proof.subject,
                                    thumbprint: proof.thumbprint, scopes:, method: evidence.method,
                                    target: evidence.target, body: evidence.verified_body, expires_at:, **federation)
        return unless @store.create(handle:, invocation:, now: @clock.call) == :created

        "#{@prefix}#{handle}".freeze
      rescue StandardError
        nil
      end

      # The caller runs this in an authenticated GET branch only. The store's
      # claim must commit before the business callback, and a failed completion
      # must never release the claim or trigger another dispatch. A real host
      # needs durable recovery/idempotency for the uncertain-outcome case.
      def poll(proof:, target:, host:)
        handle = handle_for(target)
        return :gone unless handle
        invocation = @store.read(handle:, now: @clock.call)
        return :gone unless invocation.instance_of?(@snapshot) && invocation.id == handle
        return :denied unless proof.kind == :auth && valid_issuer_binding?(proof, invocation) &&
          proof.subject == invocation.subject && proof.thumbprint == invocation.thumbprint &&
          (invocation.scopes - proof.scopes).empty?

        completion_key = [proof.issuer, proof.jti].freeze
        yield(:check, invocation)
        outcome = @store.claim(handle:, invocation_id: invocation.id, completion_key:,
                               retain_until: proof.expires_at, now: @clock.call)
        case outcome
        when Receipt
          yield(:check, invocation)
          outcome
        when :claimed
          yield(:check, invocation)
          receipt = complete_claim(handle:, invocation:, completion_key:, host:)
          return :outcome_unknown unless receipt.instance_of?(Receipt)

          yield(:check, invocation)
          receipt
        when :pending, :gone, :outcome_unknown
          yield(:check, invocation) unless outcome == :gone
          outcome
        else :unavailable
        end
      end

      private

      def valid_issuer_binding?(proof, invocation)
        return proof.issuer == invocation.issuer unless @access_server

        proof.issuer == @access_server && invocation.access_server == @access_server &&
          invocation.resource_id == @resource_id && invocation.authority == @authority && proof.ps == invocation.issuer
      end

      # Once the host callback begins, never report that nothing happened.
      # Retain a tombstone when storage is available. Even if storage is
      # unavailable, the original claim is never undone or retried.
      def complete_claim(handle:, invocation:, completion_key:, host:)
        receipt = host.call(invocation)
        receipt = :outcome_unknown unless receipt.instance_of?(Receipt)
        stored = @store.complete(handle:, invocation_id: invocation.id, completion_key:, receipt:, now: @clock.call)
        return receipt if stored == :stored

        :outcome_unknown
      rescue StandardError
        begin
          @store.complete(handle:, invocation_id: invocation.id, completion_key:, receipt: :outcome_unknown,
                          now: @clock.call)
        rescue StandardError
          # A durable adapter may itself be unavailable. The committed claim
          # remains reserved, and later polls must not execute the invocation.
        end
        :outcome_unknown
      end

      def handle_for(target)
        return unless target.instance_of?(String) && target.start_with?(@prefix)

        handle = target.delete_prefix(@prefix)
        handle if /\A[a-f0-9]{48}\z/.match?(handle)
      end
    end
    private_constant :Held
  end
end
