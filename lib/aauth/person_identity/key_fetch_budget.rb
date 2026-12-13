# frozen_string_literal: true

require_relative "discovery"

module AAuth
  module PersonIdentity
    # Share one of these per deployment process across co-located Person Identity
    # and Agent Provider verifiers. Applications with multiple processes can
    # supply their own atomic, monotonic claim adapter.
    class KeyFetchBudget < Discovery::FetchBudget
      def initialize(monotonic_clock: nil)
        unless monotonic_clock.nil? || monotonic_clock.respond_to?(:call)
          raise ArgumentError, "monotonic_clock must respond to call"
        end

        super(monotonic_clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      end
    end
  end
end
