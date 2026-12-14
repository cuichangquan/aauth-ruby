# frozen_string_literal: true

ENV["RAILS_ENV"] = "test"
require_relative "application"
require "net/http"
require "open3"
require "timeout"
require "tmpdir"
require "uri"

module PsAuthorizationDemo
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

    provider, person_server, resource_key = Array.new(3) { OpenSSL::PKey.generate_key("ED25519") }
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
        auth_token_endpoint: PS + "/auth"
      },
      PS + "/jwks" => { keys: [public_jwk(person_server).merge("kid" => PS_KID)] },
      RESOURCE + "/.well-known/aauth-resource.json" => {
        issuer: RESOURCE, jwks_uri: RESOURCE + "/jwks", scope_descriptions: SCOPES
      },
      RESOURCE + "/jwks" => { keys: [public_jwk(resource_key).merge("kid" => "resource-fixture")] }
    }

    Dir.mktmpdir("aauth-ps-auth") do |dir|
      key, cert, metadata = %w[key.pem cert.pem discovery.json].map { |name| File.join(dir, name) }
      _, status = Open3.capture2e("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                "-subj", "/CN=#{HOST}",
                                "-addext", "subjectAltName=DNS:#{HOST},DNS:#{PS_HOST},DNS:#{AP_HOST}",
                                "-keyout", key, "-out", cert)
      raise "could not create ephemeral fixture certificate" unless status.success?

      File.write(metadata, JSON.generate(docs))
      run_https(key, cert, metadata, person_server, resource_key, fixtures)
    end
    puts "PASS installed aauth #{installed.version} / Ruby #{RUBY_VERSION} / Rails #{Rails.version}"
  end

  def run_https(key, cert, metadata, person_server, resource_key, fixtures)
    Open3.popen2("node", File.join(__dir__, "ingress.cjs"), key, cert, metadata) do |writer, reader, child|
      begin
        port = Timeout.timeout(10) { JSON.parse(reader.readline(128)).fetch("port") }
        transport = ->(url) { lookup(port, cert, url) }
        controls = { revoked: false, seconds: 0, short_grant: false, deferred: false, pending: {}, consent: nil }
        count = { performed: 0 }
        time = -> { Time.now.to_i + controls.fetch(:seconds) }
        receiver = R.new(
          resource_id: RESOURCE, request_origin: RESOURCE, person_server: PS,
          scope_descriptions: SCOPES, signing_key: resource_key, key_id: "resource-fixture",
          revocation: ->(kind:, **) {
            R::Observation.new(kind == :auth && controls[:revoked] ? :revoked : :active, time.call, time.call + 8)
          },
          transport:, clock: time,
          pending_store: AAuth::PSAuthorization::MemoryPendingStore.new,
          post: AAuth::PostProfile.new(replay_store: DemoReplay.new, replay_namespace: "ps-demo")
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
              if wire.fetch("target") == "/person"
                person_endpoint(wire, ap_verifier, person_server, fixtures)
              elsif wire.fetch("method") == "GET"
                auth_poll(wire, ap_verifier, person_server, fixtures, controls)
              else
                auth_endpoint(wire, ap_verifier, person_server, resource_key, fixtures, controls)
              end
            else
              dispatch(wire, receiver, count)
            end
            writer.puts JSON.generate(response)
            writer.flush
          end
        end
        perform(port, cert, transport, fixtures, controls, count)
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
    return json(403, { error: "denied" }) unless entry && subject && fixture_agent_token?(entry, wire)

    expires = [Time.now.to_i + 900, entry.fetch(:expires)].min
    person = issue(ps_key, PS_KID, "aa-person+jwt", iss: PS, sub: subject, aud: RESOURCE,
                   dwk: "aauth-person.json", cnf: { jwk: public_jwk(entry.fetch(:key)) }, exp: expires)
    json(200, { person_token: person, expires_in: expires - Time.now.to_i })
  rescue JSON::ParserError
    json(400, { error: "invalid_request" })
  end

  # Controlled synthetic PS: independently validate issuer signatures and all
  # pairings before issuing the fixture grant. The driver changes a synthetic
  # consent state out of band; this is not a browser UI or a production service.
  def auth_endpoint(wire, verifier, ps_key, resource_key, fixtures, controls)
    proof = verifier.verify_post_request(method: wire.fetch("method"), authority: PS_HOST,
                                         target: wire.fetch("target"), headers: wire.fetch("headers"),
                                         body: Base64.strict_decode64(wire.fetch("body")))
    return json(401, { error: "invalid_agent" }, proof.response_headers) unless proof.success?

    body = JSON.parse(proof.verified_body)
    return json(400, { error: "invalid_request" }) unless body.keys.sort == %w[presented_token resource_token]

    person = decode(body.fetch("presented_token"), ps_key, "aa-person+jwt", PS_KID, "aauth-person.json")
    rt = decode(body.fetch("resource_token"), resource_key, "aa-resource+jwt", "resource-fixture", "aauth-resource.json")
    entry = fixtures.fetch(proof.agent_id)
    return json(403, { error: "fixture_agent_denied" }) unless fixture_agent_token?(entry, wire)

    jwk = public_jwk(entry.fetch(:key))
    thumbprint = b64(OpenSSL::Digest::SHA256.digest(JSON.generate(jwk.slice("crv", "kty", "x").sort.to_h)))
    subject = AGENTS.fetch(proof.agent_id)
    return json(400, { error: "invalid_request" }) unless
      person.values_at("iss", "aud", "sub", "cnf") == [PS, RESOURCE, subject, { "jwk" => jwk }] &&
      rt.values_at("iss", "aud", "ps", "sub", "presented_jti", "agent_jkt", "scope") ==
        [RESOURCE, PS, PS, subject, person.fetch("jti"), thumbprint, SCOPE]
    if controls[:deferred]
      users = controls.fetch(:pending)
      users.delete_if { |_, item| item.fetch(:expires) <= Time.now.to_i }
      return json(503, { error: "fixture_pending_full" }) if users.size >= 16

      id = SecureRandom.hex(24)
      users[id] = { agent_id: proof.agent_id, key_header: wire.fetch("headers").fetch("signature-key"),
                    subject:, person:, expires: [rt.fetch("exp"), Time.now.to_i + 30].min }
      return json(202, { status: "pending" }, "Location" => "/auth_pending/#{id}", "Retry-After" => "1")
    end
    return json(403, { error: "fixture_consent_denied" }) unless subject == "member"

    auth_result(ps_key, entry, subject, person, controls)
  rescue KeyError, TypeError, ArgumentError, JSON::ParserError, OpenSSL::OpenSSLError
    json(400, { error: "invalid_request" })
  end

  def auth_poll(wire, verifier, ps_key, fixtures, controls)
    proof = verifier.verify_request(method: wire.fetch("method"), authority: PS_HOST,
                                    target: wire.fetch("target"), headers: wire.fetch("headers"))
    return json(401, { error: "invalid_agent" }, proof.response_headers) unless proof.success?

    id = wire.fetch("target").delete_prefix("/auth_pending/")
    pending = controls.fetch(:pending)
    item = pending[id]
    return json(410, { error: "pending_gone" }) unless item && proof.agent_id == item.fetch(:agent_id) &&
      wire.fetch("headers").fetch("signature-key") == item.fetch(:key_header)

    if item.fetch(:expires) <= Time.now.to_i
      pending.delete(id)
      return json(408, { error: "pending_expired" })
    end
    unless controls[:consent]
      return json(202, { status: "pending" }, "Location" => wire.fetch("target"), "Retry-After" => "1")
    end

    pending.delete(id)
    return json(403, { error: "fixture_consent_denied" }) unless controls[:consent] == :allow &&
      item.fetch(:subject) == "member"

    auth_result(ps_key, fixtures.fetch(proof.agent_id), item.fetch(:subject), item.fetch(:person), controls)
  end

  def auth_result(ps_key, entry, subject, person, controls)
    now = Time.now.to_i
    expires = [now + (controls[:short_grant] ? 8 : 120), person.fetch("exp"), entry.fetch(:expires)].min
    grant = issue(ps_key, PS_KID, "aa-auth+jwt", iss: PS, aud: RESOURCE, ps: PS, sub: subject,
                  dwk: "aauth-person.json", cnf: { jwk: public_jwk(entry.fetch(:key)) }, scope: SCOPE, exp: expires)
    json(200, { auth_token: grant, expires_in: expires - now })
  rescue KeyError, TypeError, ArgumentError, JSON::ParserError, OpenSSL::OpenSSLError
    json(400, { error: "invalid_request" })
  end

  def decode(token, key, type, kid, kind)
    head, payload, sig = token.split(".", -1)
    header = JSON.parse(Base64.urlsafe_decode64(head))
    claims = JSON.parse(Base64.urlsafe_decode64(payload))
    raise ArgumentError unless header == { "alg" => "Ed25519", "kid" => kid, "typ" => type } &&
      key.verify(nil, Base64.urlsafe_decode64(sig), "#{head}.#{payload}") &&
      claims.fetch("dwk") == kind && claims.fetch("exp") > Time.now.to_i

    claims
  end

  def perform(port, cert, transport, fixtures, controls, count)
    unsigned = transmit(port, cert, HOST, method: "GET", target: ORDERS)
    expect(unsigned, 401, "unsigned order route")
    raise "missing Person Token challenge" unless unsigned["aauth-requirement"] == "requirement=person-token"

    member, person = agent_for(port, cert, fixtures.fetch("aauth:member@ap.example"), transport)
    visitor, visitor_person = agent_for(port, cert, fixtures.fetch("aauth:visitor@ap.example"), transport)
    approved = authorize(port, cert, member, person, "GET", expected: 401, consent: :allow, controls:)
    delivery = approved.delivery
    allowed = send_signed(port, cert, delivery.next_attempt.request)
    expect(allowed, 200, "consented GET")
    raise "unrecognized order" unless JSON.parse(allowed.body) == { "order" => "A-10", "read_only" => true }

    # Hold a read-only POST. The Agent obtains a grant, then GETs Location.
    # No repeat of the original POST. Verify the exact held UTF-8 body.
    body = "{\"order\":\"A-10\",\"label\":\"茶\"}\n"
    prepared = authorize(port, cert, member, person, "POST", body:, expected: 202)
    held = prepared.delivery
    raise "held route not selected" unless held.mode == :held_resource
    sleep 5
    signed = held.next_attempt.request
    receipt = send_signed(port, cert, signed)
    expect(receipt, 200, "held invocation poll")
    raise "verified body changed" unless JSON.parse(receipt.body)["body_sha256"] == OpenSSL::Digest::SHA256.hexdigest(body)
    completed = held.receive(response: as_response(receipt, signed, RESOURCE))
    raise "expected a terminal held result" unless completed.state == :resource_result
    subsequent = member.prepare(credential: prepared.credential, method: "GET", target: signed.target)
    repeat = send_signed(port, cert, subsequent.request)
    expect(repeat, 200, "retained invocation result")
    raise "receipt changed" unless repeat.body == receipt.body
    raise "held result executed more than once" unless count.fetch(:performed) == 2

    denied = authorize(port, cert, visitor, visitor_person, "GET", expected: 401, grant_status: 403, consent: :deny, controls:)
    raise "consent denial returned a grant" unless denied.nil?

    credentials = approved.credential
    [{ "order" => "B-20" }, { "action" => "update" }].each do |input|
      attempt = member.prepare(credential: credentials, method: "POST", target: ORDERS, body: JSON.generate(input))
      expect(send_signed(port, cert, attempt.request), 403, "application policy denial")
    end
    controls[:revoked] = true
    attempt = member.prepare(credential: credentials, method: "GET", target: ORDERS)
    expect(send_signed(port, cert, attempt.request), 401, "revoked grant")
    controls[:revoked] = false

    controls[:short_grant] = true
    short = authorize(port, cert, member, person, "GET", expected: 401).delivery.next_attempt.request
    controls[:seconds] = 10
    expect(send_signed(port, cert, short), 401, "expired grant")
    raise "denied requests ran a protected read" unless count.fetch(:performed) == 2

    puts "PASS PS consent polling, 401 retry, Resource-held 202 GET poll, exact JSON POST, denial, expiry and revocation over local TLS"
  end

  def agent_for(port, cert, entry, transport)
    agent = A.new(person_server: PS, resource_id: RESOURCE, request_origin: RESOURCE,
                  private_key: entry.fetch(:key), trusted_agent_providers: [AP],
                  agent_token: entry.fetch(:token), transport:)
    signer = AAuth::Signer.new(authority: PS_HOST, private_key: entry.fetch(:key), agent_token: entry.fetch(:token))
    request = signer.sign_request(method: "POST", target: "/person", body: JSON.generate(resource: RESOURCE))
    response = send_signed(port, cert, request)
    expect(response, 200, "fixture Person Token")
    [agent, agent.person_credential(JSON.parse(response.body).fetch("person_token"))]
  end

  def authorize(port, cert, agent, person, method, expected:, body: nil, grant_status: 200, consent: nil, controls: nil)
    attempt = agent.prepare(credential: person, method:, target: ORDERS, body:)
    response = send_signed(port, cert, attempt.request)
    expect(response, expected, "Resource challenge")
    exchange = agent.begin_authorization(attempt:, response: as_response(response, attempt.request, RESOURCE),
                                         allowed_scopes: [SCOPE])
    request = exchange.request
    if consent
      controls[:deferred], controls[:consent] = true, nil
      pending = send_signed(port, cert, request)
      expect(pending, 202, "PS consent pending")
      step = exchange.receive(response: as_response(pending, request, PS))
      raise "expected pending consent" unless step.pending?

      controls[:consent] = consent
      sleep(step.retry_after)
      request = exchange.poll_request
      raise "expected signed Agent GET poll" unless request.method == "GET" && request.authority == PS_HOST
    end
    grant = send_signed(port, cert, request)
    expect(grant, grant_status, "PS authorization")
    step = exchange.receive(response: as_response(grant, request, PS))
    if grant_status == 403
      raise "unexpected denied state" unless step.state == :denied
      return nil
    end

    raise "authorization did not complete (#{step.state})" unless step.state == :authorized

    step
  ensure
    controls[:deferred], controls[:consent] = false, nil if controls
  end

  def as_response(raw, request, origin)
    A::Response.new(request:, origin:, status: raw.code.to_i, headers: raw.to_hash, body: raw.body)
  end

  def lookup(port, cert, url)
    allowed = {
      AP + "/.well-known/aauth-agent.json" => AP_HOST,
      AP + "/jwks" => AP_HOST,
      PS + "/.well-known/aauth-person.json" => PS_HOST,
      PS + "/jwks" => PS_HOST,
      RESOURCE + "/.well-known/aauth-resource.json" => HOST, RESOURCE + "/jwks" => HOST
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

  def fixture_agent_token?(entry, wire)
    # Apply after AP + HTTP signature verification. The fixture issues one
    # exact Agent Token for each in-memory identity and private key.
    wire.fetch("headers")["signature-key"] == "sig=jwt;jwt=\"#{entry.fetch(:token)}\""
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

PsAuthorizationDemo.run
