# frozen_string_literal: true

ENV["RAILS_ENV"] = "test"
require_relative "application"
require "net/http"
require "open3"
require "timeout"
require "tmpdir"
require "uri"

module PersonIdentityDemo
  AP_HOST = "ap.example"
  PS_HOST = "ps.example"
  AP_KID = "fixture-ap"
  PS_KID = "fixture-ps"

  module_function

  def run
    installed = Gem.loaded_specs.fetch("aauth")
    entry = File.realpath(File.join(installed.full_gem_path, "lib", "aauth.rb"))
    loaded = $LOADED_FEATURES.any? { |path| path.end_with?("/aauth.rb") && File.realpath(path) == entry }
    raise "expected verified installed Gem" unless loaded && installed.version.to_s == ENV.fetch("AAUTH_EXPECTED_VERSION")

    provider, person_server = Array.new(2) { OpenSSL::PKey.generate_key("ED25519") }
    fixtures = AGENTS.keys.to_h do |agent_id|
      key = OpenSSL::PKey.generate_key("ED25519")
      [agent_id, { key: key, expires: Time.now.to_i + 1800 }]
    end
    fixtures.each do |agent_id, record|
      record[:token] = issue(provider, AP_KID, "aa-agent+jwt",
                             iss: AP, sub: agent_id, dwk: "aauth-agent.json", ps: PS,
                             cnf: { jwk: public_jwk(record.fetch(:key)) }, exp: record.fetch(:expires))
    end
    docs = {
      AP + "/.well-known/aauth-agent.json" => { issuer: AP, jwks_uri: AP + "/jwks" },
      AP + "/jwks" => { keys: [public_jwk(provider).merge("kid" => AP_KID)] },
      PS + "/.well-known/aauth-person.json" => {
        issuer: PS, jwks_uri: PS + "/jwks", person_token_endpoint: PS + "/person",
        auth_token_endpoint: PS + "/auth" # Schema presence only. Not routed.
      },
      PS + "/jwks" => { keys: [public_jwk(person_server).merge("kid" => PS_KID)] }
    }

    Dir.mktmpdir("aauth-person") do |dir|
      key, cert, metadata = %w[key.pem cert.pem discovery.json].map { |name| File.join(dir, name) }
      _, status = Open3.capture2e("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                "-subj", "/CN=#{HOST}",
                                "-addext", "subjectAltName=DNS:#{HOST},DNS:#{PS_HOST},DNS:#{AP_HOST}",
                                "-keyout", key, "-out", cert)
      raise "could not create ephemeral fixture certificate" unless status.success?

      File.write(metadata, JSON.generate(docs))
      run_https(key, cert, metadata, person_server, fixtures)
    end
    puts "PASS installed aauth #{installed.version} / Ruby #{RUBY_VERSION} / Rails #{Rails.version}"
  end

  def run_https(key, cert, metadata, person_server, fixtures)
    Open3.popen2("node", File.join(__dir__, "ingress.cjs"), key, cert, metadata) do |writer, reader, child|
      begin
        port = Timeout.timeout(10) { JSON.parse(reader.readline(128)).fetch("port") }
        transport = ->(url) { lookup(port, cert, url) }
        receiver = AAuth::PersonIdentity::Resource.new(
          resource_id: RESOURCE, request_origin: RESOURCE, trusted_person_servers: [PS],
          revocation: ->(_issuer, _id) { :active }, transport:,
          post: AAuth::PostProfile.new(replay_store: DemoReplay.new, replay_namespace: "person-demo")
        )
        ap_verifier = AAuth::Verifier.new(
          trusted_issuers: [AP], transport:,
          post: AAuth::PostProfile.new(replay_store: DemoReplay.new, replay_namespace: "person-demo-issuance")
        )
        worker = Thread.new do
          while (line = reader.gets(65_536))
            raise "unexpected ingress envelope" unless line.end_with?("\n")

            wire = JSON.parse(line)
            response = if wire.fetch("authority") == PS_HOST
              person_endpoint(wire, ap_verifier, person_server, fixtures)
            else
              dispatch(wire, receiver)
            end
            writer.puts JSON.generate(response)
            writer.flush
          end
        end
        perform(port, cert, transport, fixtures)
      ensure
        writer.close
        begin
          Process.kill("TERM", child.pid) if child.alive?
        rescue Errno::ESRCH
          # The fixture server stopped after stdin closed.
        end
        worker&.value
      end
    end
  end

  # Synthetic, in-process fixture issuer only. Its distinct PS signing key and
  # JWT serialization are independent from the SDK's Signer and Agent.
  # The only eligible Agents are this run's synthetic roster. No user or
  # production credentials, sessions, network discovery, or I/O beyond TLS.
  def person_endpoint(wire, verifier, ps_key, fixtures)
    outcome = verifier.verify_post_request(method: wire.fetch("method"), authority: PS_HOST,
                                          target: wire.fetch("target"), headers: wire.fetch("headers"),
                                          body: Base64.strict_decode64(wire.fetch("body")))
    return json(401, { error: "invalid_request" }, outcome.response_headers) unless outcome.success?
    return json(400, { error: "invalid_request" }) unless JSON.parse(outcome.verified_body) == { "resource" => RESOURCE }

    entry = fixtures[outcome.agent_id]
    subject = AGENTS[outcome.agent_id]
    return json(403, { error: "denied" }) unless entry && subject

    expires = [Time.now.to_i + 900, entry.fetch(:expires)].min
    person = issue(ps_key, PS_KID, "aa-person+jwt", iss: PS, sub: subject, aud: RESOURCE,
                   dwk: "aauth-person.json", cnf: { jwk: public_jwk(entry.fetch(:key)) }, exp: expires)
    json(200, { person_token: person, expires_in: expires - Time.now.to_i })
  rescue JSON::ParserError
    json(400, { error: "invalid_request" })
  end

  def perform(port, cert, transport, fixtures)
    challenge = transmit(port, cert, HOST, method: "GET", target: BENEFITS)
    expect(challenge, 401, "unsigned member route")
    raise "missing Person Token challenge" unless challenge["aauth-requirement"] == "requirement=person-token"

    member = agent_for(fixtures.fetch("aauth:member@ap.example"), transport)
    other = agent_for(fixtures.fetch("aauth:visitor@ap.example"), transport)
    credential = acquire(port, cert, member)
    other_credential = acquire(port, cert, other)

    signed = member.sign_request(credential:, method: "GET", target: BENEFITS)
    available = send_signed(port, cert, signed)
    expect(available, 200, "verified member")
    raise "unexpected benefits" unless JSON.parse(available.body) == {
      "benefit" => "Member tea tasting", "read_only" => true
    }

    unavailable = send_signed(port, cert, other.sign_request(credential: other_credential, method: "GET", target: BENEFITS))
    expect(unavailable, 403, "verified candidate with no membership")
    raise "authorization denial must not be a signature challenge" if unavailable["signature-error"] ||
      unavailable["accept-signature-scheme"] || unavailable["aauth-requirement"]
    raise "unexpected denial" unless JSON.parse(unavailable.body) == { "error" => "membership_required" }

    body = "{\"label\":\"茶\"}\n"
    request = member.sign_request(credential:, method: "POST", target: BENEFITS, body:)
    post = send_signed(port, cert, request)
    expect(post, 200, "verified read-only JSON POST")
    raise "POST bytes changed" unless JSON.parse(post.body).fetch("body_sha256") == OpenSSL::Digest::SHA256.hexdigest(body)
    puts "PASS Person Token challenge, Agent-signed PS issuance, member GET/POST, and host policy denial over local TLS"
  end

  def agent_for(entry, transport)
    AAuth::PersonIdentity::Agent.new(person_server: PS, private_key: entry.fetch(:key),
                                     agent_token: entry.fetch(:token), trusted_agent_providers: [AP],
                                     resources: { RESOURCE => RESOURCE }, transport:)
  end

  def acquire(port, cert, agent)
    exchange = agent.begin_acquisition(resource_id: RESOURCE)
    request = exchange.request
    raise "unexpected Person Token endpoint" unless request.authority == PS_HOST

    response = send_signed(port, cert, request)
    expect(response, 200, "fixture Person Token issuance")
    message = AAuth::PersonIdentity::Agent::Response.new(
      request:, origin: PS, status: response.code.to_i,
      headers: response.to_hash, body: response.body
    )
    step = exchange.receive(response: message)
    raise "fixture acquisition did not complete (#{step.state})" unless step.state == :complete

    step.credential
  end

  def lookup(port, cert, url)
    allowed = {
      AP + "/.well-known/aauth-agent.json" => AP_HOST,
      AP + "/jwks" => AP_HOST,
      PS + "/.well-known/aauth-person.json" => PS_HOST,
      PS + "/jwks" => PS_HOST
    }
    authority = allowed.fetch(url)
    http = transmit(port, cert, authority, method: "GET", target: URI.parse(url).request_uri)
    expect(http, 200, "fixture metadata lookup")
    # This injected adapter is deliberately narrower than production egress:
    # it can connect only to the local pinned TLS listener, never arbitrary hosts.
    http.body
  end

  def send_signed(port, cert, request)
    transmit(port, cert, request.authority, method: request.method, target: request.target,
             headers: request.headers, body: request.body)
  end

  def transmit(port, cert, authority, method:, target:, headers: {}, body: nil)
    raise "unexpected TLS authority" unless [HOST, PS_HOST, AP_HOST].include?(authority)

    http = Net::HTTP.new(authority, port, nil)
    http.ipaddr = "127.0.0.1"
    http.use_ssl = true
    http.min_version = OpenSSL::SSL::TLS1_2_VERSION
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http.verify_hostname = true
    http.cert_store = OpenSSL::X509::Store.new.tap { |store| store.add_file(cert) }
    http.open_timeout = http.read_timeout = http.write_timeout = 5
    http.max_retries = 0
    request = Net::HTTPGenericRequest.new(method, !body.nil?, true, target, headers.merge("host" => authority))
    request.body = body unless body.nil?
    http.start { |client| client.request(request) }
  end

  def public_jwk(key)
    raw = OpenSSL::ASN1.decode(key.public_to_der).value.fetch(1).value
    { "kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "x" => b64(raw) }
  end

  def issue(key, kid, type, **claims)
    wire = [b64(JSON.generate(typ: type, kid:, alg: "Ed25519")),
            b64(JSON.generate(claims.merge(iat: Time.now.to_i, jti: SecureRandom.uuid)))].join(".")
    "#{wire}.#{b64(key.sign(nil, wire))}"
  end

  def b64(bytes) = Base64.urlsafe_encode64(bytes, padding: false)
  def json(status, body, headers = {}) = { status:, headers:, body: JSON.generate(body) }

  def expect(response, status, stage)
    raise "#{stage}: expected HTTP #{status}, got #{response.code}" unless response.code.to_i == status
  end
end

PersonIdentityDemo.run
