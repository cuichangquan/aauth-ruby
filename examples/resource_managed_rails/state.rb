# frozen_string_literal: true

require "openssl"
require "securerandom"

module ResourceManagedDemo
  # Deliberately in-process and synthetic. Replace with transactional persistent
  # state, coordinated limits, and app authentication in multiworker deployment.
  class State
    LIFETIME = 120
    SESSION_LIFETIME = 90
    PENDING_LIMIT = 64
    SESSION_LIMIT = 128
    ATTEMPT_LIMIT = 5
    ALLOWED = "/orders/tea".freeze

    def initialize(clock: -> { Time.now.to_i })
      @clock, @lock = clock, Mutex.new
      @pending, @sessions, @intake = {}, {}, {}
    end

    # Host replay gate for new enrollment GET; browser approval and terminal
    # polling are separately atomic. Protect both resends and local capacity.
    def start(principal, user:, proof:, direct:)
      @lock.synchronize do
        now = @clock.call
        sweep(now)
        return [:unavailable] if @pending.length >= PENDING_LIMIT
        return [claimed] if (claimed = intake(proof, now))
        return issue(principal, now) if direct

        id = SecureRandom.hex(24)
        code = AAuth::ResourceManaged::InteractionCode.generate
        @pending[id] = { principal:, user:, code_digest: digest_code(code), expires: now + LIFETIME,
                         attempts: 0, state: :pending }
        [:pending, id, code]
      end
    end

    def claim_code(id, user:, code:)
      @lock.synchronize do
        now = @clock.call
        row = @pending[id]
        return [:invalid_code] unless row && row[:user] == user
        return [:expired] if row[:expires] <= now
        return [:invalid_code] unless row[:state] == :pending

        supplied = digest_code(code)
        unless supplied && OpenSSL.fixed_length_secure_compare(supplied, row[:code_digest])
          row[:attempts] += 1
          row[:state] = :invalid_code if row[:attempts] >= ATTEMPT_LIMIT
          return [:invalid_code]
        end

        csrf = SecureRandom.hex(32)
        row.delete(:code_digest)
        row.update(state: :interacting, csrf_digest: digest(csrf))
        [:interacting, csrf]
      end
    end

    def decide(id, user:, csrf:, decision:)
      @lock.synchronize do
        now = @clock.call
        row = @pending[id]
        return :invalid unless row && row[:user] == user
        return :expired if row[:expires] <= now
        return :invalid unless row[:state] == :interacting && [:approved, :denied].include?(decision)
        return :invalid unless /\A[0-9a-f]{64}\z/.match?(csrf) &&
          OpenSSL.fixed_length_secure_compare(digest(csrf), row[:csrf_digest])

        row.delete(:csrf_digest)
        row[:state] = decision
        decision
      end
    end

    def poll(id, principal, proof:)
      @lock.synchronize do
        now = @clock.call
        row = @pending[id]
        return [:gone] unless row && row[:principal] == principal && row[:state] != :consumed
        return [claimed] if (claimed = intake(proof, now))

        outcome = if row[:expires] <= now
          [:expired]
        else
          case row[:state]
          when :pending, :interacting then return [row[:state]]
          when :approved then issue(principal, now)
          when :denied then [:denied]
          when :invalid_code then [:invalid_code]
          end
        end
        return outcome if outcome.first == :unavailable

        # Consume and optional grant issuance share this lock. No raw token or
        # terminal payload is retained for redelivery.
        row.replace(principal: principal, state: :consumed, expires: row[:expires])
        outcome
      end
    end

    def lookup(principal:, token_digest:, method:, target:)
      @lock.synchronize do
        return unless method == "GET" && target == ALLOWED

        row = @sessions[token_digest]
        return unless row && row[:principal] == principal && row[:expires] > @clock.call

        AAuth::ResourceManaged::SessionGrant.new(expires_at: row[:expires])
      end
    end

    # Host may rotate after an authorized read. Old token is invalidated
    # atomically. Demo does it once on demand and does not recover lost delivery.
    def rotate(principal, token_digest)
      @lock.synchronize do
        now = @clock.call
        current = @sessions[token_digest]
        return [:denied] unless current && current[:principal] == principal && current[:expires] > now

        return [:unchanged] if current[:rotated]

        @sessions.delete(token_digest)
        issue(principal, now, rotated: true)
      end
    end

    private

    def issue(principal, now, rotated: false)
      @sessions.delete_if { |_, row| row[:expires] <= now }
      return [:unavailable] if @sessions.length >= SESSION_LIMIT

      token = SecureRandom.urlsafe_base64(32, false)
      @sessions[digest(token)] = { principal:, expires: now + SESSION_LIFETIME, rotated: }
      [:authorized, token]
    end

    def sweep(now)
      @pending.delete_if { |_, row| row[:expires] + LIFETIME <= now }
    end

    def intake(proof, now)
      @intake.delete_if { |_, expires| expires <= now }
      return :duplicate if @intake.key?(proof)
      return :unavailable if @intake.length >= PENDING_LIMIT

      @intake[proof] = now + LIFETIME + 1
      nil
    end

    def digest(value) = OpenSSL::Digest::SHA256.hexdigest(value)

    def digest_code(value)
      canonical = AAuth::ResourceManaged::InteractionCode.normalize(value)
      digest(canonical) if canonical
    end
  end
end
