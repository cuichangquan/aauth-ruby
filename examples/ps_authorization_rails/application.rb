# frozen_string_literal: true

require "aauth"
require "aauth/ps_authorization/resource"
require "aauth/ps_authorization/agent"
require "base64"
require "json"
require "logger"
require "openssl"
require "securerandom"
gem "rack", "3.2.7"
require "rack/mock"
require "action_controller/railtie"

module PsAuthorizationDemo
  RESOURCE = "https://members.example"
  PS = "https://ps.example"
  AP = "https://ap.example"
  HOST = "members.example"
  ORDERS = "/orders"
  SCOPE = "orders:read"
  SCOPES = { SCOPE => "Read your own synthetic orders" }.freeze
  AGENTS = { "aauth:member@ap.example" => "member", "aauth:visitor@ap.example" => "visitor" }.freeze
  OWNERS = { [PS, "member"].freeze => "A-10", [PS, "visitor"].freeze => "B-20" }.freeze
  R = AAuth::PSAuthorization::Resource
  A = AAuth::PSAuthorization::Agent

  # In-process-only, non-production state.
  class DemoReplay
    def initialize
      @lock = Mutex.new
      @claims = {}
    end

    def claim(key:, expires_at:)
      @lock.synchronize do
        @claims.delete_if { |_, expiry| expiry <= Time.now.to_i }
        return :duplicate if @claims.key?(key)
        return :unavailable if @claims.size >= 256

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

  # A demo controller, not an account- or business-authorization library.
  class OrdersController < ActionController::API
    def show
      wire = request.env.fetch("demo.wire")
      receiver = request.env.fetch("demo.receiver")
      count = request.env.fetch("demo.count")
      policy = ->(evidence) do
        id = OWNERS[[evidence.issuer, evidence.subject]]
        input = evidence.verified_body ? JSON.parse(evidence.verified_body) : {}
        if !id || input.fetch("order", id) != id || input.fetch("action", "read") != "read"
          R::Decision.deny
        elsif evidence.credential_kind == :person
          evidence.method == "POST" ? R::Decision.hold(required_scopes: [SCOPE]) :
            R::Decision.challenge(required_scopes: [SCOPE])
        else
          R::Decision.allow(required_scopes: [SCOPE])
        end
      rescue JSON::ParserError, TypeError, NoMethodError
        R::Decision.deny
      end
      perform_read = ->(evidence) do
        count[:performed] += 1
        result = { "order" => OWNERS.fetch([evidence.issuer, evidence.subject]), "read_only" => true }
        result["body_sha256"] = OpenSSL::Digest::SHA256.hexdigest(evidence.verified_body) if evidence.verified_body
        result
      end
      opts = { authority: HOST, target: wire.fetch("target"), headers: wire.fetch("headers"), policy: }
      outcome = if wire.fetch("target").start_with?("/pending/")
        receiver.poll_pending(**opts, invoke: ->(evidence) {
          R::PendingReceipt.new(status: 200, headers: { "content-type" => "application/json" },
                                body: JSON.generate(perform_read.call(evidence)))
        })
      else
        receiver.admit_request(**opts, method: wire.fetch("method"), body: request.post? ? request.raw_post : nil)
      end
      outcome.response_headers.each { |k, v| response.set_header(k, v) }
      return render(json: perform_read.call(outcome.evidence), status: 200) if outcome.authorized?
      return render(body: outcome.body, content_type: "application/json", status: outcome.status) if outcome.body

      render json: { "error" => outcome.error&.to_s }, status: outcome.status
    end
  end

  Rails.application.initialize!
  Rails.application.routes.draw do
    get ORDERS, to: "ps_authorization_demo/orders#show", format: false
    post ORDERS, to: "ps_authorization_demo/orders#show", format: false
    get "/pending/:handle", to: "ps_authorization_demo/orders#show", format: false
  end

  def self.dispatch(input, receiver, count)
    env = Rack::MockRequest.env_for("#{RESOURCE}#{input.fetch("target")}", method: input.fetch("method"),
                                    input: Base64.strict_decode64(input.fetch("body")))
    env["HTTP_HOST"] = HOST
    if input.fetch("method") == "POST"
      env["CONTENT_TYPE"] = "application/json"
      env["CONTENT_LENGTH"] = env.fetch("rack.input").size.to_s
    end
    env.merge!("demo.wire" => input, "demo.receiver" => receiver, "demo.count" => count)
    status, headers, segments = Rails.application.call(env)
    body = +""
    segments.each { |segment| body << segment }
    names = %w[aauth-requirement signature-error accept-signature-scheme accept-signature-alg content-type location retry-after]
    { status:, headers: headers.transform_keys(&:downcase).slice(*names), body: }
  ensure
    segments&.close if segments.respond_to?(:close)
  end
end
