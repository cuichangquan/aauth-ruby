# frozen_string_literal: true

require "aauth"
require_relative "state"

module ResourceManagedDemo
  # Deterministic policy-store tests. HTTPS transport below this fixture is
  # deliberately serial; these assertions exercise state independently.
  module StateCheck
    def self.run
      now = 10_000
      store = State.new(clock: -> { now })
      owner = AAuth::ResourceManaged::Principal.new(
        issuer: "https://provider.example", agent_id: "aauth:buyer@provider.example",
        key_thumbprint: "synthetic-1", origin: "https://shop.example"
      )
      alternate_key = owner.with(key_thumbprint: "synthetic-2")
      user = "fixture-reviewer"
      _, id, code = store.start(owner, user:, proof: "unique-proof-1", direct: false)
      raise "wrong pending owner" unless store.poll(id, alternate_key, proof: 'poll-other') == [:gone]
      status, csrf = store.claim_code(id, user:, code:)
      raise "browser did not consume code" unless status == :interacting
      raise "wrong indicator" unless store.poll(id, owner, proof: 'poll-interacting') == [:interacting]
      raise "approval not recorded" unless store.decide(id, user:, csrf:, decision: :approved) == :approved
      responses = Array.new(8) { |i| Thread.new { store.poll(id, owner, proof: "poll-close-#{i}") } }.map(&:value)
      raise "expected one delivery" unless responses.count { |row| row.first == :authorized } == 1
      raise "expected remaining polls gone" unless responses.count { |row| row == [:gone] } == 7
      _, token = responses.find { |row| row.first == :authorized }
      digest = OpenSSL::Digest::SHA256.hexdigest(token)
      found = store.lookup(principal: owner, token_digest: digest, method: "GET", target: State::ALLOWED)
      raise "session not published" unless found&.expires_at == now + State::SESSION_LIFETIME
      raise "wrong session owner" if store.lookup(principal: alternate_key, token_digest: digest, method: "GET", target: State::ALLOWED)
      now += State::SESSION_LIFETIME
      raise "expired session" if store.lookup(principal: owner, token_digest: digest, method: "GET", target: State::ALLOWED)

      _, id, code = store.start(owner, user:, proof: "unique-proof-2", direct: false)
      _, csrf = store.claim_code(id, user:, code:)
      now += State::LIFETIME
      raise "expired approval" unless store.decide(id, user:, csrf:, decision: :approved) == :expired
      raise "expected one expiry" unless store.poll(id, owner, proof: 'poll-expired') == [:expired] && store.poll(id, owner, proof: 'poll-gone') == [:gone]
      puts "PASS atomic owner-bound terminal delivery and authoritative expiry"
    end
  end
end

ResourceManagedDemo::StateCheck.run if $PROGRAM_NAME == __FILE__
