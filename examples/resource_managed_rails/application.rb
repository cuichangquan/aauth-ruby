# frozen_string_literal: true

require "aauth"
require "base64"
require "json"
require "logger"
gem "rack", "3.2.7"
require "rack/mock"
require "securerandom"
require "uri"
require "cgi"
require "action_controller/railtie"
require_relative "state"
require_relative "../signed_requests/run"

module ResourceManagedDemo
  HTTP = SignedRequestsDemo
  AUTHORITY = HTTP::AUTHORITY
  ORIGIN = "https://#{AUTHORITY}".freeze
  PUBLIC_ACCOUNT = "demo-reviewer".freeze
  ORDER = { order_id: "tea-001", items: [{ name: "茶", quantity: 3 }], total_jpy: 1500 }.freeze

  class Application < Rails::Application
    config.root = __dir__
    config.load_defaults 8.1
    config.api_only = true
    config.eager_load = false
    config.enable_reloading = false
    config.hosts = [AUTHORITY]
    config.public_file_server.enabled = false
    config.cache_store = :memory_store
    config.secret_key_base = SecureRandom.hex(64)
    config.logger = Logger.new(nil)
    config.action_dispatch.show_exceptions = :none
  end

  class OrdersController < ActionController::API
    before_action :admit

    def enrollment
      return problem(:denied, 403) unless valid_buyer?

      direct = target == "/access/direct"
      return problem(:interaction_unsupported, 403) unless direct || verification.interaction?

      proof = proof_digest
      state, id, code = store.start(verification.principal, user: PUBLIC_ACCOUNT, proof:, direct:)
      case state
      when :pending
        pending(id, "pending", code)
      when :authorized
        grant(id)
      when :duplicate
        problem(:conflict, 409)
      else
        problem(:temporarily_unavailable, 503)
      end
    end

    def poll
      state, value = store.poll(request.path_parameters.fetch(:id), verification.principal, proof: proof_digest)
      case state
      when :pending, :interacting
        pending(request.path_parameters.fetch(:id), state.to_s)
      when :authorized
        grant(value)
      when :gone
        problem(:gone, 410)
      when :expired
        problem(:expired, 408)
      when :denied
        problem(:denied, 403)
      when :invalid_code
        problem(:invalid_code, 410)
      when :duplicate
        problem(:conflict, 409)
      else
        problem(:temporarily_unavailable, 503)
      end
    end

    def order
      return problem(:denied, 403) unless verification.session? && valid_buyer?

      state, token = store.rotate(verification.principal, @lookup_digest)
      return problem(:denied, 403) if state == :denied
      return problem(:temporarily_unavailable, 503) if state == :unavailable

      response.set_header("AAuth-Access", token) if state == :authorized
      render json: ORDER
    end

    private

    def admit
      purpose = action_name == "order" ? :session : :identity
      outcome = request.env.fetch("rma.verifier").verify_resource_request(
        method: request.request_method, authority: AUTHORITY, target:, headers: wire_headers,
        origin: ORIGIN, purpose:, session_lookup: method(:lookup)
      )
      @verification = outcome
      return if outcome.success?

      outcome.response_headers.each { |name, value| response.set_header(name, value) }
      status = case outcome.error
      when :session_required, :invalid_session, :session_denied then 403
      when :key_unavailable, :session_unavailable then 503
      when :unsupported_request then 400
      else 401
      end
      problem(status == 403 ? :denied : outcome.error, status)
    end

    def target = request.env.fetch("rma.target")
    def wire_headers = request.env.fetch("rma.headers")
    def store = request.env.fetch("rma.store")
    attr_reader :verification

    def lookup(**request)
      grant = store.lookup(**request)
      @lookup_digest = request.fetch(:token_digest) if grant
      grant
    end

    def proof_digest
      sig = Fast::SFV.parse_dict(wire_headers.fetch("signature"))
      label = Fast::SFV.parse_dict(wire_headers.fetch("signature-key")).keys.fetch(0)
      OpenSSL::Digest::SHA256.hexdigest(sig.fetch(label).value)
    end

    def valid_buyer?
      [verification.principal.issuer, verification.principal.agent_id] == [HTTP::ISSUER, HTTP::AGENT]
    end

    def pending(id, status, code = nil)
      response.set_header("Location", "/pending/#{id}")
      response.set_header("Retry-After", "0")
      if code
        response.set_header("AAuth-Requirement", %(requirement=interaction;url="#{ORIGIN}/interaction/#{id}";code="#{code}"))
      end
      render json: { status: }, status: :accepted
    end

    def grant(token)
      response.set_header("AAuth-Access", token)
      render json: { status: "authorized" }
    end

    def problem(error, status)
      render json: { error: }, status:, content_type: "application/problem+json"
    end
  end

  class InteractionsController < ActionController::API
    before_action :authenticate_reviewer

    def show
      code = URI.decode_www_form(request.query_string).to_h["code"]
      state, csrf = store.claim_code(request.path_parameters.fetch(:id), user: PUBLIC_ACCOUNT, code:)
      return problem(state) unless state == :interacting

      render html: view(csrf, AAuth::ResourceManaged::InteractionCode.normalize(code)).html_safe
    end

    def update
      fields = URI.decode_www_form(request.raw_post)
      return head :bad_request unless fields.map(&:first).sort == %w[csrf decision]

      csrf, decision = fields.to_h.values_at("csrf", "decision")
      action = { "approve" => :approved, "deny" => :denied }[decision]
      result = store.decide(request.path_parameters.fetch(:id), user: PUBLIC_ACCOUNT, csrf:, decision: action)
      return problem(result) unless [:approved, :denied].include?(result)

      render plain: result.to_s
    end

    private

    def authenticate_reviewer
      presented = request.env.fetch("rma.headers")["authorization"].to_s
      expected = request.env.fetch("rma.browser_auth")
      return if presented.bytesize == expected.bytesize && OpenSSL.fixed_length_secure_compare(presented, expected)

      response.set_header("WWW-Authenticate", 'Basic realm="Synthetic review fixture", charset="UTF-8"')
      head :unauthorized
    end

    def store = request.env.fetch("rma.store")

    def problem(error)
      render json: { error: }, status: error == :expired ? 408 : 410, content_type: "application/problem+json"
    end

    def view(csrf, code)
      path = CGI.escapeHTML(request.path)
      <<~HTML
        <!doctype html><html lang="en"><meta charset="utf-8">
        <title>Review synthetic access</title>
        <h1>Allow the demo Agent to read order tea-001?</h1>
        <p>Agent: aauth:buyer@provider.example. Confirm that the displayed correlation code matches: <strong>#{CGI.escapeHTML(code)}</strong>.</p>
        <p>No real order, payment, or write operation is involved.</p>
        <form method="post" action="#{path}">
          <input type="hidden" name="csrf" value="#{CGI.escapeHTML(csrf)}">
          <button name="decision" value="approve">Approve read</button>
          <button name="decision" value="deny">Deny</button>
        </form></html>
      HTML
    end
  end

  Rails.application.initialize!
  Rails.application.routes.draw do
    get "/access", to: "resource_managed_demo/orders#enrollment", format: false
    get "/access/direct", to: "resource_managed_demo/orders#enrollment", format: false
    get "/pending/:id", to: "resource_managed_demo/orders#poll", format: false
    get "/orders/:id", to: "resource_managed_demo/orders#order", format: false
    get "/interaction/:id", to: "resource_managed_demo/interactions#show", format: false
    post "/interaction/:id", to: "resource_managed_demo/interactions#update", format: false
  end

  def self.dispatch(input, verifier, store, browser_auth)
    method, target, headers, body = input.values_at("method", "target", "headers", "body")
    env = Rack::MockRequest.env_for("#{ORIGIN}#{target}", method:, input: body)
    env["HTTP_HOST"] = AUTHORITY
    if method == "POST"
      env["CONTENT_TYPE"] = headers.fetch("content-type")
      env["CONTENT_LENGTH"] = body.bytesize.to_s
    end
    # Do not feed AAuth credentials into the normal browser header namespace,
    # Rails parameter parser, or Rails logging. The trusted ingress path owns them.
    env.merge!("rma.target" => target, "rma.headers" => headers.freeze, "rma.verifier" => verifier,
               "rma.store" => store, "rma.browser_auth" => browser_auth)
    status, fields, segments = Rails.application.call(env)
    output = +""
    segments.each { |segment| output << segment }
    response_names = %w[aauth-access aauth-requirement signature-error accept-signature-scheme
                        accept-signature-alg content-type location retry-after www-authenticate]
    { status:, headers: fields.transform_keys(&:downcase).slice(*response_names), body: output }
  ensure
    segments&.close if segments.respond_to?(:close)
  end
end
