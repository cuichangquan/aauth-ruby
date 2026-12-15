# frozen_string_literal: true

# Inspect only synthetic fixtures and do not print signed wire values.
require "open3"
require "net/http"
require "base64"
require "json"
require "openssl"

if (version = ENV["AAUTH_EXPECTED_VERSION"])
  gem "aauth", version
  require "aauth"
else
  root = ENV.fetch("AAUTH_SOURCE")
  require File.join(root, "lib/aauth")
  require File.join(root, "lib/aauth/federated_authorization/server_wire")
  require File.join(root, "lib/aauth/federated_authorization/resource")
  require File.join(root, "lib/aauth/federated_authorization/access_server")
end

NS = AAuth::FederatedAuthorization
AS = "https://as.example"
PS = "https://ps.example"
AP = "https://ap.example"
RESOURCE = "https://resource.example"
AGENT = "aauth:reader@ap.example"
SUBJECT = "synthetic-person"
SCOPE = "orders:read"
AUTHORITY = "as.example"
TARGET = "/token"
NOW = Time.now.to_i
CLOCK = -> { NOW }

class FixtureOnlyReplay
  def initialize = @seen = {}

  def claim(key:, expires_at:)
    return :duplicate if @seen.key?(key)

    @seen[key] = expires_at
    :accepted
  end
end

def check(value, label)
  abort(label) unless value
end

def key(role)
  seed = OpenSSL::Digest::SHA256.digest("aauth-v080-sidecat-local-fixture:#{role}")
  asn = OpenSSL::ASN1
  OpenSSL::PKey.read(asn::Sequence.new([
    asn::Integer.new(0), asn::Sequence.new([asn::ObjectId.new("1.3.101.112")]),
    asn::OctetString.new(asn::OctetString.new(seed).to_der)
  ]).to_der)
end

def url64(bytes) = Base64.urlsafe_encode64(bytes, padding: false)

def jwk(role)
  x = OpenSSL::ASN1.decode(key(role).public_to_der).value.fetch(1).value
  {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "kid" => "#{role}-test", "x" => url64(x)}
end

def thumbprint(role)
  OpenSSL::Digest::SHA256.digest(JSON.generate(jwk(role).slice("crv", "kty", "x").sort.to_h)).then { |raw| url64(raw) }
end

def fixture_token(role, type, claims)
  header = {"typ" => type, "alg" => "Ed25519", "kid" => "#{role}-test"}
  payload = {"iat" => NOW, "jti" => "#{role}–fixture"}.merge(claims)
  data = [header, payload].map { |object| url64(JSON.generate(object)) }.join(".")
  "#{data}.#{url64(key(role).sign(nil, data))}"
end

def fixture_tokens
  person = {
    "iss" => PS, "aud" => RESOURCE, "dwk" => "aauth-person.json", "sub" => SUBJECT,
    "cnf" => {"jwk" => jwk("agent")}, "exp" => NOW + 120
  }
  resource = {
    "iss" => RESOURCE, "aud" => AS, "dwk" => "aauth-resource.json", "sub" => SUBJECT,
    "ps" => PS, "presented_jti" => "ps–fixture", "agent_jkt" => thumbprint("agent"),
    "scope" => SCOPE, "exp" => NOW + 60
  }
  agent = {
    "iss" => AP, "dwk" => "aauth-agent.json", "sub" => AGENT,
    "ps" => PS, "cnf" => {"jwk" => jwk("agent")}, "exp" => NOW + 180
  }
  {
    "resource_token" => fixture_token("resource", "aa-resource+jwt", resource),
    "agent_token" => fixture_token("ap", "aa-agent+jwt", agent),
    "presented_token" => fixture_token("ps", "aa-person+jwt", person)
  }
end

def transport(url)
  issuer, separator, route = url.delete_prefix("https://").partition("/")
  raise "unexpected fixture discovery" if separator.empty?

  origin = "https://#{issuer}"
  role, document = {
    AS => ["as", "aauth-access.json"],
    RESOURCE => ["resource", "aauth-resource.json"],
    PS => ["ps", "aauth-person.json"],
    AP => ["ap", "aauth-agent.json"]
  }.fetch(origin)
  case route
  when ".well-known/#{document}"
    JSON.generate("issuer" => origin, "jwks_uri" => "#{origin}/keys",
                  "auth_token_endpoint" => "#{origin}/token", "person_token_endpoint" => "#{origin}/person")
  when "keys"
    JSON.generate("keys" => [jwk(role)])
  else
    raise "unexpected fixture discovery"
  end
end

def verify_resource_calls(calls)
  post = AAuth::PostProfile.new(replay_store: FixtureOnlyReplay.new, replay_namespace: "v080-sidecat-resource")
  resource = NS::Resource.new(resource_id: RESOURCE, request_origin: RESOURCE,
    person_server: PS, access_server: AS, scope_descriptions: {SCOPE => "Read fictional orders"},
    signing_key: key("resource"), key_id: "resource-test", post:, transport: method(:transport),
    revocation: ->(**) { NS::Resource::Observation.new(:active, NOW, NOW + 10) }, clock: CLOCK)
  check(calls.map { |f| f.fetch("method") } == %w[GET POST], "Go Resource calls missing")
  calls.each do |f|
    method, target, headers = f.values_at("method", "target", "headers")
    if method == "POST"
      received_body = Base64.strict_decode64(f.fetch("body_base64"))
      check(target == "/orders/search" && received_body == "{\"query\":\"紅茶\"}\n".b,
            "Go POST fixture does not contain the expected UTF-8 wire bytes")
    else
      received_body = nil
      check(target == "/orders?limit=2", "unexpected Go GET target")
    end
    policy = ->(proof) {
      check(proof.credential_kind == :auth && proof.issuer == PS && proof.subject == SUBJECT &&
            proof.scopes == [SCOPE] && proof.verified_body == received_body &&
            proof.expires_at <= NOW + 120, "Ruby got unexpected Resource evidence")
      NS::Resource::Decision.allow(required_scopes: [SCOPE])
    }
    result = resource.admit_request(method:, authority: "resource.example", target:, headers:, body: received_body, policy:)
    check(result.authorized?, "Ruby Resource rejected Go #{method}: #{result.error}")
  end
end

def go(binary, op, body)
  output, status = Open3.capture2(binary, op, stdin_data: JSON.generate(body))
  check(status.success?, "Go peer failed")
  JSON.parse(output) if op == "resource-frames"
end

def call_go_as(binary, wire)
  Open3.popen2(binary, "serve") do |input, output, process|
    input.puts(JSON.generate(now: NOW))
    input.close
    line = output.gets(16_384)
    check(line, "Go AS did not open loopback TLS")
    info = JSON.parse(line)
    host, port = info.fetch("address").split(":", 2)
    check(host == "127.0.0.1" && port.match?(/\A[0-9]+\z/), "unexpected test peer address")
    store = OpenSSL::X509::Store.new
    store.add_cert(OpenSSL::X509::Certificate.new(info.fetch("certificate")))
    http = Net::HTTP.new(AUTHORITY, Integer(port), nil)
    http.ipaddr = host
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http.verify_hostname = true
    http.min_version = OpenSSL::SSL::TLS1_2_VERSION
    http.cert_store = store
    http.open_timeout = http.read_timeout = http.write_timeout = 5
    req = Net::HTTP::Post.new(wire.target, wire.headers)
    req["Host"] = wire.authority
    req.body = wire.body
    reply = http.start { _1.request(req) }
    check(reply.code == "200" && process.value.success?, "Go AS refused Ruby PS request (#{reply.code})")
    body = JSON.parse(reply.body)
    check(body.fetch("expires_in") == 120, "Go AS did not cap grant lifetime")
    body.fetch("auth_token")
  end
end

binary = ARGV.fetch(0)
body = JSON.pretty_generate(fixture_tokens).b + "\n"
signer = NS::ServerWire::Signer.new(issuer: PS, authority: AUTHORITY,
  private_key: key("ps"), key_id: "ps-test", clock: CLOCK)
wire = signer.sign_request(method: "POST", target: TARGET, body:)
auth_token = call_go_as(binary, wire)
response = go(binary, "resource-frames", {now: NOW, auth_token:})
verify_resource_calls(response.fetch("calls"))
puts "PASS Ruby PS over verified loopback TLS → Go AS issuance → Go signed GET and JSON POST admitted by Ruby Resource"

go_wire = response.fetch("wire")
go_body = Base64.strict_decode64(go_wire.fetch("body_base64"))
post = AAuth::PostProfile.new(replay_store: FixtureOnlyReplay.new, replay_namespace: "v080-sidecat-crossover")
resolver = ->(issuer, kid) { jwk("ps") if issuer == PS && kid == "ps-test" }
verifier = NS::ServerWire::Verifier.new(authority: AUTHORITY, trusted_person_servers: [PS],
                                      key_resolver: resolver, post:, clock: CLOCK)
verified = verifier.verify_request(method: "POST", authority: AUTHORITY, target: TARGET,
                                   headers: go_wire.fetch("headers"), body: go_body)
check(verified.issuer == PS && verified.key_id == "ps-test" && verified.target == TARGET &&
      verified.verified_body == go_body, "Ruby got unexpected Go wire evidence")
puts "PASS Go PS signed JSON POST → Ruby exact wire verification"

claims = {}
claim_issuance = ->(id:, evidence:, scopes:) {
  check(evidence.person_server == PS && evidence.subject == SUBJECT && evidence.resource == RESOURCE &&
        evidence.agent_id == AGENT && evidence.agent_issuer == AP &&
        evidence.requested_scopes == [SCOPE] && scopes == [SCOPE], "Ruby AS got unexpected policy evidence")
  next false if claims.key?(id)

  claims[id] = true
}
access = NS::AccessServer.new(issuer: AS, token_target: TARGET, trusted_person_servers: [PS],
  trusted_resources: [RESOURCE], trusted_agent_providers: [AP], signing_key: key("as"), key_id: "as-test",
  post: AAuth::PostProfile.new(replay_store: FixtureOnlyReplay.new, replay_namespace: "v080-sidecat-as"),
  revocation: ->(**) { NS::Resource::Observation.new(:active, NOW, NOW + 10) },
  claim_issuance:, clock: CLOCK, transport: method(:transport))
exchange = access.admit_request(authority: AUTHORITY, target: TARGET, headers: go_wire.fetch("headers"), body: go_body)
grant = access.issue(exchange:, scopes: [SCOPE], lifetime: 600)
check(grant.expires_in == 120 && claims.size == 1, "Ruby AS did not cap expiry or claim issuance")
go(binary, "verify-ruby", {now: NOW, auth_token: grant.auth_token})
puts "PASS Go PS and JWT fixtures → Ruby AS policy and issuance → Go role-scoped JWT verification"
