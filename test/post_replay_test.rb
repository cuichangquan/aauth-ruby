# frozen_string_literal: true

require "minitest/autorun"
require_relative "../lib/aauth"
require_relative "support/post_fixture"

class PostReplayTest < Minitest::Test
  include PostFixture
  Gate = AAuth.const_get(:PostReplayGate)

  class AtomicStore
    attr_reader :claims

    def initialize
      @claims = {}
      @mutex = Mutex.new
    end

    def claim(key:, expires_at:)
      @mutex.synchronize do
        return :duplicate if @claims.key?(key)

        @claims[key] = expires_at
        :accepted
      end
    end
  end

  def gate(store, namespace: "shop-v1") = Gate.new(store: store, namespace: namespace)

  def admit(request, gate:, verifier: @verifier)
    verifier.send(:verify_post_admission, replay_gate: gate, **request)
  end

  def callback_store(&block)
    Object.new.tap { |store| store.define_singleton_method(:claim, &block) }
  end

  def assert_rejected(result, code)
    assert_instance_of AAuth::Result, result
    assert_equal code, result.error
    refute result.success?
    assert_nil result.agent_id
    assert_nil result.issuer
    refute_respond_to result, :proof
  end

  def test_one_concurrent_admission_across_independent_verifier_instances
    request = signed
    store = AtomicStore.new
    ready = Queue.new
    release = Queue.new
    contenders = 4.times.map { verifier }
    workers = contenders.map do |entry|
      Thread.new do
        ready << true
        release.pop
        admit(request, gate: gate(store), verifier: entry)
      end
    end
    workers.size.times { ready.pop }
    workers.size.times { release << true }
    decisions = workers.map(&:value)
    denied, accepted = decisions.partition { |decision| decision.is_a?(AAuth::Result) }
    assert_equal 1, accepted.size
    assert_equal AGENT_ID, accepted.first.proof.agent_id
    assert_equal BODY.b, accepted.first.proof.snapshot.body
    assert accepted.first.frozen?
    refute_includes accepted.first.inspect, AGENT_ID
    assert_equal 3, denied.size
    denied.each do |decision|
      assert_rejected decision, :replay_detected
      assert_equal({"Signature-Error" => "error=invalid_signature"}, decision.response_headers)
    end
    assert_equal [NOW + 66], store.claims.values
    assert_match(/\A[0-9a-f]{64}\z/, store.claims.keys.fetch(0))
  ensure
    workers&.each(&:join)
  end

  def test_distinct_bodies_nonces_and_query_shapes_use_distinct_keys
    store = AtomicStore.new
    requests = [
      signed(target: "/orders"),
      signed(target: "/orders", body: '{"tea":"black"}'),
      signed(target: "/orders", nonce: "second-operation"),
      signed(target: "/orders?"),
      signed(target: "/orders?kind=tea")
    ]
    requests.each { |request| assert_equal AGENT_ID, admit(request, gate: gate(store)).proof.agent_id }
    requests.each { |request| assert_rejected admit(request, gate: gate(store)), :replay_detected }
    assert_equal requests.length, store.claims.size
  end

  def test_expiry_is_derived_from_created_not_receipt_or_token_expiry
    store = AtomicStore.new
    request = signed(created: NOW + 60, token_expires: NOW + 10)
    assert_equal AGENT_ID, admit(request, gate: gate(store)).proof.agent_id
    assert_equal [NOW + 126], store.claims.values
  end

  def test_accepted_slow_claim_is_not_released_after_signature_expiry
    backing = AtomicStore.new
    expire = -> { @now = NOW + 61 }
    store = callback_store do |**claim|
      result = backing.claim(**claim)
      expire.call
      result
    end
    request = signed
    assert_rejected admit(request, gate: gate(store)), :invalid_signature
    assert_equal 1, backing.claims.size
    @now = NOW
    assert_rejected admit(request, gate: gate(backing)), :replay_detected
  end

  def test_freshness_is_checked_after_local_revocation_callback_by_store_boundary
    touched = false
    store = callback_store { |**| touched = true; :accepted }
    entry = verifier(revoked: ->(*) { @now = NOW + 61; false })
    assert_rejected admit(signed, gate: gate(store), verifier: entry), :invalid_signature
    refute touched
  end

  def test_underlying_store_failure_or_unknown_verdict_denies_without_retry
    behaviors = [:unavailable, nil, "accepted", true, -> { raise IOError, "private detail" }]
    behaviors.each do |behavior|
      calls = 0
      store = callback_store do |**|
        calls += 1
        behavior.respond_to?(:call) ? behavior.call : behavior
      end
      result = admit(signed, gate: gate(store))
      assert_rejected result, :replay_unavailable
      assert_empty result.response_headers
      assert_equal 1, calls
    end
  end

  def test_indeterminate_commit_never_retries_or_undoes_reservation
    backing = AtomicStore.new
    calls = 0
    store = callback_store do |**claim|
      calls += 1
      backing.claim(**claim)
      raise IOError, "test uncertainty after commit"
    end
    request = signed
    assert_rejected admit(request, gate: gate(store)), :replay_unavailable
    assert_equal 1, calls
    assert_equal 1, backing.claims.size
    assert_rejected admit(request, gate: gate(backing)), :replay_detected
  end

  def test_token_can_expire_during_a_successful_reservation
    backing = AtomicStore.new
    expire = -> { @now = NOW + 2 }
    store = callback_store do |**claim|
      result = backing.claim(**claim)
      expire.call
      result
    end
    assert_rejected admit(signed(token_expires: NOW + 2), gate: gate(store)), :expired_jwt
    assert_equal 1, backing.claims.size
  end

  def test_post_with_no_proof_never_touches_store_and_public_post_remains_closed
    store = AtomicStore.new
    request = signed
    unsigned = request.merge(headers: {"Content-Type" => "application/json"})
    assert_rejected admit(unsigned, gate: gate(store)), :challenge
    assert_rejected admit(request.merge(body: BODY.chomp), gate: gate(store)), :invalid_signature
    assert_empty store.claims
    refute_respond_to @verifier, :verify_post_admission
    refute_respond_to @verifier, :verify_post_request
    assert_rejected @verifier.verify_request(**request), :unsupported_request
  end

  def test_invalid_store_and_namespaces_are_rejected_at_configuration
    assert_raises(ArgumentError) { gate(nil) }
    ["", "a" * 129, "space not allowed", "茶"].each do |invalid|
      assert_raises(ArgumentError) { gate(AtomicStore.new, namespace: invalid) }
    end
  end
end
