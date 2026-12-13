# frozen_string_literal: true
require "json"
require "base64"
require "openssl"
require "securerandom"
require "uri"
require "aauth"
require "aauth/resource_managed/response"

class InteropBridge
  AP = "https://agents.example"
  ORIGIN = "https://resource.example"
  AUTHORITY = "resource.example"
  POST = '{"query":"お茶"}'.b.freeze
  class Replay
    def initialize = @seen = {}
    def claim(key:, expires_at:)
      return :duplicate if @seen.key?(key)
      @seen[key] = expires_at
      :accepted
    end
  end

  def dispatch(message)
    case message.fetch("action")
    when "init" then setup(message)
    when "approve" then approve(message)
    when "handle" then handle(message)
    when "sign" then sign(message)
    when "parse" then parse(message)
    else { error: "unknown command" }
    end
  end

  private

  def setup(message)
    @now = message.fetch("now")
    private_key = OpenSSL::PKey.read(Base64.strict_decode64(message.fetch("private_key")))
    @signer = AAuth::Signer.new(authority: AUTHORITY, private_key: private_key,
                                agent_token: message.fetch("agent_token"), clock: -> { @now })
    issuer_documents = {
      "#{AP}/.well-known/aauth-agent.json" => JSON.generate(issuer: AP, jwks_uri: "#{AP}/jwks"),
      "#{AP}/jwks" => JSON.generate(keys: [message.fetch("issuer_key")])
    }
    @verifier = AAuth::Verifier.new(trusted_issuers: [AP], transport: ->(url) { issuer_documents.fetch(url) },
      clock: -> { @now }, post: AAuth::PostProfile.new(replay_store: Replay.new, replay_namespace: "local-interop"))
    @pending = {}
    @sessions = {}
    {}
  end

  def wire_headers(fields)
    fields.to_h do |name, values|
      raise ArgumentError, "invalid singleton fixture" unless values.length == 1
      [name.downcase, values.first]
    end
  end

  def outgoing(status, headers = {}, body = "")
    {status: status, headers: headers.transform_values { |value| [value] },
     body: Base64.strict_encode64(body)}
  end

  def approve(message)
    uri = URI.parse(message.fetch("target"))
    raise ArgumentError, "unexpected local approval origin" unless uri.scheme == "https" && uri.host == AUTHORITY && uri.port == 443
    ref = uri.path.delete_prefix("/interaction/")
    record = @pending.fetch(ref)
    raise ArgumentError, "fixture approval did not correlate" unless record.delete(:code) == message.fetch("session")
    record[:approved] = true
    {}
  end

  def handle(message)
    method, target, incoming = message.values_at("method", "target", "headers")
    headers = wire_headers(incoming)
    body = Base64.strict_decode64(message.fetch("body", ""))
    purpose = headers.key?("authorization") ? :session : :identity
    outcome = @verifier.verify_resource_request(method: method, authority: AUTHORITY, target: target,
      headers: headers, origin: ORIGIN, purpose: purpose, body: body.empty? ? nil : body,
      session_lookup: lambda { |principal:, token_digest:, method:, target:|
        record = @sessions[token_digest]
        if record && record == [principal.issuer, principal.agent_id, principal.key_thumbprint] && target == "/records"
          AAuth::ResourceManaged::SessionGrant.new(expires_at: @now + 60)
        end
      })
    return { error: "Ruby verifier rejected positive fixture: #{outcome.error}" } unless outcome.success?
    principal = outcome.principal
    identity = [principal.issuer, principal.agent_id, principal.key_thumbprint]
    if purpose == :session
      raise ArgumentError, "exact POST body mismatch" if method == "POST" && outcome.verified_body != POST
      if method == "GET"
        @sessions.delete(OpenSSL::Digest::SHA256.hexdigest(headers.fetch("authorization").delete_prefix("AAuth ")))
        replacement = SecureRandom.urlsafe_base64(32)
        @sessions[OpenSSL::Digest::SHA256.hexdigest(replacement)] = identity
        return outgoing(200, {"Aauth-Access" => replacement, "Cache-Control" => "no-store"}, identity[1])
      end
      return outgoing(200, {}, identity[1])
    end
    if target == "/records"
      ref = SecureRandom.urlsafe_base64(24)
      code = AAuth::ResourceManaged::InteractionCode.generate
      @pending[ref] = {identity: identity, code: code, approved: false}
      return outgoing(202, {"Cache-Control" => "no-store", "Retry-After" => "0", "Location" => "/pending/#{ref}",
        "Content-Type" => "application/json",
        "Aauth-Requirement" => %(requirement=interaction;url="#{ORIGIN}/interaction/#{ref}";code="#{code}")},
        JSON.generate(status: "pending"))
    end
    record = @pending.delete(target.delete_prefix("/pending/"))
    raise ArgumentError, "fixture approval state mismatch" unless record && record[:approved] && record[:identity] == identity
    token = SecureRandom.urlsafe_base64(32)
    @sessions[OpenSSL::Digest::SHA256.hexdigest(token)] = identity
    outgoing(200, {"Aauth-Access" => token, "Content-Type" => "application/json", "Cache-Control" => "no-store"},
      JSON.generate(status: "authorized"))
  end

  def sign(message)
    method, target = message.values_at("method", "target")
    body = Base64.strict_decode64(message.fetch("body", ""))
    request = @signer.sign_resource_request(method: method, target: target, session_token: message["session"],
      body: body.empty? ? nil : body, interaction: message.fetch("interaction", false))
    {method: request.method, target: request.target, headers: request.headers.transform_values { |value| [value] },
     body: Base64.strict_encode64(request.body || "")}
  end

  def parse(message)
    outcome = AAuth::ResourceManaged::Response.parse(origin: ORIGIN, request_target: message.fetch("target"),
      status: message.fetch("status"), headers: message.fetch("headers"),
      body: Base64.strict_decode64(message.fetch("body", "")))
    case outcome.state
    when :interaction
      {target: outcome.interaction_url, method: outcome.poll_target, session: outcome.interaction_code}
    when :complete
      {session: outcome.session_token}
    else
      {error: "Ruby parser unexpected outcome: #{outcome.state}"}
    end
  end
end

bridge = InteropBridge.new
STDOUT.sync = true
STDIN.each_line do |line|
  response = begin
    bridge.dispatch(JSON.parse(line))
  rescue AAuth::Signer::Error => error
    {error: "Ruby signer rejected positive fixture: #{error.code}"}
  rescue StandardError => error
    {error: "Ruby fixture failed: #{error.class}"}
  end
  puts JSON.generate(response)
end
