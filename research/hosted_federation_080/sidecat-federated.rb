# frozen_string_literal: true
# Opt-in, fixed positive synthetic Sidecat Go four-party hosted profile.
# Bootstrap is test-only; Person/Federated Authorization uses public aauth Gem APIs.
require "aauth"
require "base64"
require "json"
require "net/http"
require "openssl"
require "securerandom"
require "uri"

AP = "https://ap.aauth.sidecat.dev"
PS = "https://go-fps.aauth.sidecat.dev"
AS = "https://go-as.aauth.sidecat.dev"
RS = "https://go-records.aauth.sidecat.dev"
META = {AP => "aauth-agent.json", PS => "aauth-person.json",
        AS => "aauth-access.json", RS => "aauth-resource.json"}.freeze
LIMIT = 16_384
raise "explicit synthetic sandbox opt-in required" unless ARGV == ["--public-sandbox"]
raise "untrusted TLS debug setting" if ENV["SSLKEYLOGFILE"]

def url_allowed?(origin, target, method)
  (method == "GET" && META.key?(origin) && ["/.well-known/#{META[origin]}", "/.well-known/jwks.json"].include?(target)) ||
    (method == "GET" && origin == RS && target == "/records") ||
    (method == "POST" && origin == AP && ["/bootstrap/enroll", "/bootstrap/refresh"].include?(target)) ||
    (method == "POST" && origin == PS && ["/person", "/token"].include?(target))
end

def call(origin, target, method, headers: {}, body: nil)
  raise "fixed sandbox endpoint required" unless url_allowed?(origin, target, method)
  uri = URI(origin)
  http = Net::HTTP.new(uri.host, 443, nil)
  http.use_ssl = true
  http.verify_mode = OpenSSL::SSL::VERIFY_PEER
  http.verify_hostname = true
  http.min_version = OpenSSL::SSL::TLS1_2_VERSION
  http.open_timeout = 8
  http.read_timeout = 10
  http.write_timeout = 8
  http.max_retries = 0
  req = Net::HTTPGenericRequest.new(method, !body.nil?, true, target,
    {"host" => uri.host, "accept" => "application/json", "accept-encoding" => "identity"}.merge(headers))
  req.body = body if body
  result = nil
  http.start do |conn|
    conn.request(req) do |res|
      raise "unexpected response encoding" unless [nil, "identity"].include?(res["content-encoding"])
      bytes = +""
      res.read_body do |chunk|
        raise "response is too large" if bytes.bytesize + chunk.bytesize > LIMIT
        bytes << chunk
      end
      result = [res.code.to_i, res.to_hash, bytes]
    end
  end
  result
end

def b64(data) = Base64.urlsafe_encode64(data, padding: false)
def jwk(key)
  {kty:"OKP", crv:"Ed25519", alg:"Ed25519", x:b64(OpenSSL::ASN1.decode(key.public_to_der).value.fetch(1).value)}
end

def bootstrap(route, key, signature_key, body, expected)
  headers = {"signature-key" => "sig=" + signature_key,
             "content-type" => "application/json",
             "content-digest" => "sha-256=:#{Base64.strict_encode64(OpenSSL::Digest::SHA256.digest(body))}:"}
  host = URI(AP).host
  components = {"@method" => "POST","@authority" => host,"@path" => route}.merge(headers)
  params = "(" + components.keys.map(&:to_json).join(" ") + ");created=#{Time.now.to_i}"
  signed = components.map { |name, value| "#{name.to_json}: #{value}" }
  signed << %("@signature-params": #{params})
  headers["signature-input"] = "sig=" + params
  headers["signature"] = "sig=:#{Base64.strict_encode64(key.sign(nil, signed.join("\n")))}:"
  status, _, bytes = call(AP, route, "POST", headers:, body:)
  puts "#{route}: HTTP #{status}"
  raise "unexpected bootstrap status" unless status == expected
  JSON.parse(bytes)
end

def send_signed(request, expected)
  origin = "https://" + request.authority
  status, headers, body = call(origin, request.target, request.method, headers: request.headers, body: request.body)
  puts "#{request.method} #{URI(origin).host}#{request.target}: HTTP #{status}"
  raise "unexpected signed response status" unless status == expected
  AAuth::PersonIdentity::Agent::Response.new(request: request, origin: origin, status: status, headers: headers, body: body)
end

stage = "metadata"
begin
  META.each do |origin, file|
    targets = ["/.well-known/#{file}", "/.well-known/jwks.json"]
    targets.each do |target|
      status, headers, body = call(origin, target, "GET")
      raise "metadata/JWKS not available" unless status == 200
      dto = JSON.parse(body)
      if target.end_with?("/jwks.json")
        raise "Ed25519 key unavailable" unless dto.fetch("keys").any? { |key| key["kty"] == "OKP" && key["crv"] == "Ed25519" }
      else
        raise "issuer or JWKS mismatch" unless dto["issuer"] == origin && dto["jwks_uri"] == origin + targets.last
        if origin == PS
          raise "unexpected Person Server routes" unless dto.values_at("person_token_endpoint", "auth_token_endpoint") == [PS+"/person", PS+"/token"]
        elsif origin == AS
          raise "unexpected Access Server route" unless dto["auth_token_endpoint"] == AS + "/token"
        elsif origin == RS
          raise "unexpected resource scope" unless dto.fetch("scope_descriptions").keys == ["read"]
        end
      end
    end
  end
  puts "AP/PS/AS/Resource public discovery and JWKS: HTTP 200 with expected role profile"
  stage = "bootstrap"
  durable, ephemeral = Array.new(2) { OpenSSL::PKey.generate_key("ED25519") }
  pub = jwk(durable)
  thumb = b64(OpenSSL::Digest::SHA256.digest(JSON.generate(crv: pub[:crv], kty: pub[:kty], x: pub[:x])))
  enrollment = bootstrap("/bootstrap/enroll", durable, %(hwk;alg="Ed25519";kty="OKP";crv="Ed25519";x="#{pub[:x]}"), "{}", 201)
  raise "synthetic agent identifier mismatch" unless enrollment["agent"] == "aauth:#{thumb}@#{URI(AP).host}"
  now = Time.now.to_i
  delegation = [{alg:"Ed25519", typ:"jkt-s256+jwt", jwk:pub},
                {iss:"urn:jkt:sha-256:#{thumb}", iat:now, exp:now+45, jti:SecureRandom.hex(16), cnf:{jwk:jwk(ephemeral)}}]
    .map { |part| b64(JSON.generate(part)) }.join(".")
  delegation += "." + b64(durable.sign(nil, delegation))
  agent_token = bootstrap("/bootstrap/refresh", ephemeral, %(jkt-jwt;jwt="#{delegation}"), JSON.generate(ps: PS), 200).fetch("agent_token")
  stage = "person-credential"
  agent = AAuth::PersonIdentity::Agent.new(person_server: PS, private_key: ephemeral,
    agent_token: agent_token, trusted_agent_providers: [AP], resources: {RS => RS})
  person = agent.begin_acquisition(resource_id: RS)
  acquired = person.receive(response: send_signed(person.request, 200))
  unless acquired.state == :complete
    puts "Person acquisition state=#{acquired.state} error=#{acquired.error}"
    raise "Person acquisition did not complete"
  end
  stage = "authorization-challenge"
  planner = AAuth::FederatedAuthorization::Agent.from_person_identity(agent: agent, resource_id: RS, access_server: AS)
  credential = planner.person_credential(acquired.credential)
  attempt = planner.prepare(credential: credential, method: "GET", target: "/records")
  challenge = send_signed(attempt.request, 401)
  exchange = planner.begin_authorization(attempt: attempt, response: challenge, allowed_scopes: ["read"])
  raise "unexpected token-acquisition target" unless exchange.request.authority == URI(PS).host && exchange.request.target == "/token"
  stage = "authorization-grant"
  granted = exchange.receive(response: send_signed(exchange.request, 200))
  unless granted.state == :authorized && granted.credential.scopes == ["read"] &&
         granted.credential.expires_at <= acquired.credential.expires_at
    puts "Auth exchange state=#{granted.state} error=#{granted.error}"
    raise "Auth exchange did not produce scoped bounded authority"
  end
  stage = "protected-read"
  authorized_request = granted.delivery.next_attempt.request
  raise "unexpected business operation" unless authorized_request.method == "GET" && authorized_request.target == "/records"
  final = send_signed(authorized_request, 200)
  raise "synthetic subject mismatch" unless JSON.parse(final.body) == {"sub" => "directed-person-1"}
  puts "PASS Ruby #{RUBY_VERSION} public aauth #{Gem.loaded_specs.fetch('aauth').version}: immediate federated AS authority relayed by PS and one protected GET; exact read scope, bounded expiry, synthetic subject matched"
rescue StandardError => error
  code = error.respond_to?(:code) ? error.code : "no-sdk-code"
  warn "FAIL stage=#{stage} class=#{error.class} code=#{code}"
  exit 1
end
