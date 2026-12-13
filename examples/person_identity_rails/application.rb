# frozen_string_literal: true

require "aauth"
require "base64"
require "json"
require "logger"
require "openssl"
require "securerandom"
gem "rack", "3.2.7"
require "rack/mock"
require "action_controller/railtie"

module PersonIdentityDemo
  RESOURCE = "https://members.example"
  PS = "https://ps.example"
  AP = "https://ap.example"
  HOST = "members.example"
  BENEFITS = "/members/benefits"
  MEMBER = "fixture-member"
  NON_MEMBER = "fixture-nonmember"
  AGENTS = { "aauth:member@ap.example" => MEMBER, "aauth:visitor@ap.example" => NON_MEMBER }.freeze

  # Bounded single-process test state, not a distributed replay store.
  class DemoReplay
    MAX_CLAIMS = 256

    def initialize
      @lock = Mutex.new
      @claims = {}
    end

    def claim(key:, expires_at:)
      @lock.synchronize do
        @claims.delete_if { |_, expiry| expiry <= Time.now.to_i }
        return :duplicate if @claims.key?(key)
        return :unavailable if @claims.size >= MAX_CLAIMS

        @claims[key] = expires_at
        :accepted
      end
    end
  end

  class Application < Rails::Application
    config.root = __dir__
    config.load_defaults 8.1
    config.api_only = true
    config.eager_load = false
    config.enable_reloading = false
    config.hosts = [HOST]
    config.public_file_server.enabled = false
    config.cache_store = :memory_store
    config.secret_key_base = SecureRandom.hex(64)
    config.logger = Logger.new(nil)
    config.action_dispatch.show_exceptions = :none
  end

  class BenefitsController < ActionController::API
    def show
      input = request.env.fetch("person.wire")
      receiver = request.env.fetch("person.receiver")
      outcome = receiver.verify_request(method: input.fetch("method"), authority: HOST,
                                        target: input.fetch("target"), headers: input.fetch("headers"),
                                        body: request.post? ? request.raw_post : nil)
      unless outcome.success?
        outcome.response_headers.each { |name, value| response.set_header(name, value) }
        status = if outcome.respond_to?(:http_status) && outcome.http_status
          outcome.http_status
        else
          case outcome.error
          when :key_unavailable, :revocation_unavailable, :replay_unavailable, :clock_unavailable then 503
          else 401
          end
        end
        return render json: { error: status == 503 ? "temporarily_unavailable" : "credential_required" }, status:
      end

      # Authentication does not grant membership. Use the issuer/subject pair
      # as a local account lookup, not subject alone and not a token claim for a grant.
      return render json: { error: "membership_required" }, status: 403 unless
        [outcome.identity.issuer, outcome.identity.subject] == [PS, MEMBER]

      body = { benefit: "Member tea tasting", read_only: true }
      if request.post?
        # Process only the exact authenticated bytes returned by the verifier.
        parsed = JSON.parse(outcome.verified_body)
        return render json: { error: "unsupported_format" }, status: 400 unless parsed == { "label" => "茶" }

        body[:body_sha256] = OpenSSL::Digest::SHA256.hexdigest(outcome.verified_body)
      end
      render json: body
    rescue JSON::ParserError
      render json: { error: "invalid_json" }, status: 400
    end
  end

  Rails.application.initialize!
  Rails.application.routes.draw do
    get BENEFITS, to: "person_identity_demo/benefits#show", format: false
    post BENEFITS, to: "person_identity_demo/benefits#show", format: false
  end

  def self.dispatch(input, receiver)
    env = Rack::MockRequest.env_for("#{RESOURCE}#{input.fetch("target")}", method: input.fetch("method"),
                                    input: Base64.strict_decode64(input.fetch("body")))
    env["HTTP_HOST"] = HOST
    if input.fetch("method") == "POST"
      env["CONTENT_TYPE"] = "application/json"
      env["CONTENT_LENGTH"] = env.fetch("rack.input").size.to_s
    end
    env.merge!("person.wire" => input, "person.receiver" => receiver)
    status, headers, segments = Rails.application.call(env)
    body = +""
    segments.each { |segment| body << segment }
    names = %w[aauth-requirement signature-error accept-signature-scheme accept-signature-alg content-type]
    { status:, headers: headers.transform_keys(&:downcase).slice(*names), body: }
  ensure
    segments&.close if segments.respond_to?(:close)
  end
end
