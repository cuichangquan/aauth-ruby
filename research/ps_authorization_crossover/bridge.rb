# frozen_string_literal: true

# Public synthetic keys only. This harness doesn't open sockets.
src = ENV["AAUTH_SOURCE"]
if src
  require File.join(src, "lib/aauth/ps_authorization/resource")
  require File.join(src, "lib/aauth/ps_authorization/agent")
else
  gem "aauth", ENV.fetch("AAUTH_EXPECTED_VERSION")
  require "aauth"
end
require "json"
require "base64"

NS = AAuth::PSAuthorization
FIX = JSON.parse(File.binread(ENV.fetch("AAUTH_FIXTURE")))
ORIGIN = FIX.fetch("expected").fetch("audience")
AUTHORITY = ORIGIN.delete_prefix("https://")
PS = FIX.fetch("expected").fetch("issuer")
SUBJECT = FIX.fetch("expected").fetch("subject")
AP = "https://ap.example"
SCOPE = "orders:read"
BODY = "{\"query\":\"紅茶\"}\n".b.freeze
WIRE = FIX.fetch("requests")

def key(role)
  seed = OpenSSL::Digest::SHA256.digest("aauth-draft-00-ps-authorization-public-test-fixture:#{role}")
  type = OpenSSL::ASN1
  OpenSSL::PKey.read(type::Sequence.new([
    type::Integer.new(0), type::Sequence.new([type::ObjectId.new("1.3.101.112")]),
    type::OctetString.new(type::OctetString.new(seed).to_der)
  ]).to_der)
end

def b64url(bytes) = Base64.urlsafe_encode64(bytes, padding: false)
def origin_doc(url) = JSON.generate(FIX.fetch("discovery").fetch(url))
def token_in(request) = request.fetch("headers").fetch("signature-key").split('"').fetch(1)

def reschedule(compact, role, now, expires_in)
  header, payload, = compact.split(".")
  claims = JSON.parse(Base64.urlsafe_decode64(payload))
  base = "#{header}.#{b64url(JSON.generate(claims.merge('iat' => now - 1, 'exp' => now + expires_in)))}"
  "#{base}.#{b64url(key(role).sign(nil, base))}"
end

def test!(value, label)
  abort(label) unless value
end

if ARGV.fetch(0) == "generate"
  now = Time.now.to_i
  agent_wire = reschedule(token_in(WIRE.find { |r| r.fetch("name") == "redeem_at_ps" }), "ap", now, 900)
  person_wire = reschedule(token_in(WIRE.find { |r| r.fetch("name") == "initial_resource" }), "ps", now, 600)
  resource_wire = reschedule(FIX.fetch("challenge").fetch("headers").fetch("aauth-requirement").split('"').fetch(1), "resource", now, 240)
  auth_wire = reschedule(FIX.fetch("auth_response").fetch("body").fetch("auth_token"), "ps", now, 360)
  planner = NS::Agent.new(person_server: PS, resource_id: ORIGIN, request_origin: ORIGIN, private_key: key("agent"),
                          trusted_agent_providers: [AP], agent_token: agent_wire, transport: method(:origin_doc),
                          clock: -> { now })
  person = planner.person_credential(person_wire)
  prototype = planner.prepare(credential: person, method: "GET", target: "/orders?limit=2")
  exchange = planner.begin_authorization(attempt: prototype, allowed_scopes: [SCOPE],
    response: NS::Agent::Response.new(request: prototype.request, origin: ORIGIN, status: 401,
      headers: {"AAuth-Requirement" => %(requirement=auth-token; resource-token="#{resource_wire}")}, body: nil))
  step = exchange.receive(response: NS::Agent::Response.new(request: exchange.request,
    origin: PS, status: 200, headers: {"Content-Type" => "application/json"},
    body: JSON.generate("auth_token" => auth_wire, "expires_in" => 360)))
  test!(step.state == :authorized, "Ruby could not acquire fixture grant: #{step.error}")
  requests = [["GET", "/orders?limit=2", nil], ["POST", "/orders/search", BODY]].map do |method, target, body|
    r = planner.prepare(credential: step.credential, method:, target:, body:).request
    {method: r.method, target: r.target, headers: r.headers, body_base64: Base64.strict_encode64(r.body || "")}
  end
  puts JSON.generate(subject: SUBJECT, auth_token: auth_wire, requests:)
else
  replay = Class.new do
    def initialize = @seen = {}

    def claim(key:, expires_at:)
      return :duplicate if @seen.key?(key)

      @seen[key] = expires_at
      :accepted
    end
  end
  receiver = NS::Resource.new(resource_id: ORIGIN, request_origin: ORIGIN, person_server: PS,
    scope_descriptions: {SCOPE => "Read your own orders"}, signing_key: key("resource"), key_id: "resource-test",
    revocation: ->(**) { now = Time.now.to_i; NS::Resource::Observation.new(:active, now, now + 10) },
    post: AAuth::PostProfile.new(replay_store: replay.new, replay_namespace: "go-crossover"), transport: method(:origin_doc))
  received = JSON.parse(STDIN.read(262144))
  test!(received.map { |r| r.fetch("method") } == %w[GET POST], "missing Go test rows")
  received.each do |r|
    method, target, headers = r.values_at("method", "target", "headers")
    body = Base64.strict_decode64(r.fetch("body_base64")) if method == "POST"
    policy = lambda do |e|
      test!(e.credential_kind == :auth && e.issuer == PS && e.subject == SUBJECT && e.scopes == [SCOPE],
            "Ruby extracted an unexpected identity or scope")
      test!(e.verified_body == BODY, "Ruby lost POST body bytes") if method == "POST"
      NS::Resource::Decision.allow(required_scopes: [SCOPE])
    end
    result = receiver.admit_request(method:, authority: AUTHORITY, target:, headers:, body:, policy:)
    test!(result.authorized?, "Ruby rejected Go #{method} (#{result.error})")
    warn "PASS Go -> Ruby #{method}"
  end
end
