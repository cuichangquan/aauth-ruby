# frozen_string_literal: true

require_relative "post_admission"
require_relative "post_replay_gate"

module AAuth
  # Immutable opt-in policy. The host owns the store's correctness, lifecycle,
  # retention, clock alignment and concurrency guarantees.
  class PostProfile
    attr_reader :max_body_bytes, :replay_store, :replay_namespace

    def initialize(replay_store:, replay_namespace:, max_body_bytes: PostAdmission::DEFAULT_MAX_BODY_BYTES)
      PostAdmission.validate_max_body_bytes!(max_body_bytes)
      @max_body_bytes = max_body_bytes
      PostReplayGate.validate_configuration!(replay_store, replay_namespace)
      @replay_store = replay_store
      @replay_namespace = replay_namespace.b.freeze
      freeze
    end

    def inspect = "#<#{self.class} max_body_bytes=#{max_body_bytes}>"
    alias_method :to_s, :inspect
  end
end
