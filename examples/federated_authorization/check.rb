# frozen_string_literal: true

require "aauth"
require "json"
require "base64"
require "securerandom"
require "rubygems/version"
require_relative "local_tls"

module FederationDemo
  AP = "https://agent.example"
  PS = "https://person.example"
  AS = "https://access.example"
  RS = "https://orders.example"
  SUBJECT = "demo-member"
  VISITOR = "demo-visitor"
  ORDER = "ORDER-1"
  SCOPE = "orders:preview"
  PATH = "/preview"
  SCOPES = {SCOPE => "Preview your own fixed-quantity order"}.freeze
  F = AAuth::FederatedAuthorization
  RESOURCE_HOLD = Gem::Version.new(AAuth::VERSION) >= Gem::Version.new("0.9.0")

  # Single-process demo stores. Production must persist replay, consent,
  # claims, and issuance and apply its own recovery/admission policy.
  class Claims
    def initialize
      @lock = Mutex.new
      @ids = {}
    end

    def claim(key:, expires_at:)
      @lock.synchronize do
        return :duplicate if @ids.key?(key)

        @ids[key] = expires_at
        :accepted
      end
    end
  end

  class Demo
    def initialize
      @network = FederationDemoTLS::Network.new
      @epoch = Time.now.to_i
      @tick = 100.0
      @approved = false
      @revoked = false
      @access_pending, @person_pending, @issued = {}, {}, {}
      @lock = Mutex.new
      @count = Hash.new(0)
      @keys = [AP, PS, AS, RS].to_h { |id| [id, OpenSSL::PKey.generate_key("ED25519")] }
      @roster = [SUBJECT, VISITOR].to_h do |sub|
        key = OpenSSL::PKey.generate_key("ED25519")
        agent = "aauth:#{sub}@#{host(AP)}"
        [agent, [sub, key, issue(AP, "aa-agent+jwt", sub: agent, dwk: "aauth-agent.json", ps: PS, cnf: {"jwk" => jwk(key)})]]
      end
      @documents = discovery
    end

    def run
      build_roles
      [AP, PS, AS, RS].each { |id| @network.serve(host(id)) { |**request| route(id, **request) } }

      first, person = agent(SUBJECT)
      unsigned = @network.transmit(host(RS), method: "GET", target: PATH)
      expect(unsigned, 401, "Person Token challenge")
      check(unsigned["aauth-requirement"] == "requirement=person-token", "wrong challenge")

      # Initial Resource challenge, PS creates a distinct signed AS POST, and
      # the AS responds 202. No business call is made before the final grant.
      acq = begin_access(first, person, method: "GET")
      initial = acq.request
      response = transmit(initial)
      expect(response, 202, "relayed approval")
      check(response["location"].start_with?("/approval/"), "expected a PS-owned poll path")
      pending = acq.receive(response: bound(response, initial, PS))
      check(pending.pending?, "expected pending Agent state")
      check(@count[:preview] == 0 && @count[:grant] == 0, "approval proceeded early")
      @lock.synchronize { @approved = true; @tick += pending.retry_after + 1 }
      poll = acq.poll_request
      check(poll.method == "GET" && poll.authority == host(PS), "expected an Agent→PS poll")
      grant = acq.receive(response: bound(transmit(poll), poll, PS))
      check(grant.state == :authorized, "deferred exchange did not authorize: #{grant.state}")
      check(grant.delivery.mode == :explicit_retry, "expected explicit continuation")
      allowed = transmit(grant.delivery.next_attempt.request)
      expect(allowed, 200, "approved GET")
      check(JSON.parse(allowed.body) == {"order" => ORDER, "read_only" => true}, "incorrect preview")
      expect(transmit(fresh_poll(initial, poll)), 410, "terminal PS poll")
      check(@count.values_at(:access_post, :access_get, :grant, :preview) == [1, 1, 1, 1], "unexpected approved side effects")

      body = "{\"order\":\"#{ORDER}\",\"quantity\":1,\"label\":\"茶\"}\n"
      request = first.prepare(credential: grant.credential, method: "POST", target: PATH, body:).request
      accepted = transmit(request)
      expect(accepted, 200, "approved JSON POST")
      check(JSON.parse(accepted.body).fetch("body_sha256") == OpenSSL::Digest::SHA256.hexdigest(body), "changed verified bytes")

      # A valid proof, valid body digest and correct scope are not sufficient:
      # the authenticated Host still decides which order and quantity to preview.
      [{order: "OTHER", quantity: 1}, {order: ORDER, quantity: 2}].each do |input|
        request = first.prepare(credential: grant.credential, method: "POST", target: PATH, body: JSON.generate(input)).request
        expect(transmit(request), 403, "order policy refused")
      end

      visitor, visitor_person = agent(VISITOR)
      exchange = begin_access(visitor, visitor_person, method: "GET")
      request = exchange.request
      denied = transmit(request)
      expect(denied, 403, "AS policy refused")
      step = exchange.receive(response: bound(denied, request, PS))
      check(step.state == :denied && step.credential.nil?, "denial produced credentials")

      @lock.synchronize { @revoked = true }
      request = first.prepare(credential: grant.credential, method: "GET", target: PATH).request
      revoked = transmit(request)
      expect(revoked, 401, "revoked Auth Token")
      check(revoked["signature-error"] == "error=revoked_jwt", "revocation was not the refusal reason")
      @lock.synchronize { @revoked = false; @epoch += 50 }
      expired = transmit(request)
      expect(expired, 401, "expired Auth Token")
      check(expired["signature-error"] == "error=expired_jwt", "token expiry was not the refusal reason")
      check(@count.values_at(:grant, :preview, :access_post, :access_get) == [1, 2, 2, 1], "denied operations produced effects")
      puts "PASS real TLS: AP discovery, Person Token, separate PS/AS approval polls, signed GET/JSON POST, AS and application denial, revocation/expiry"
      puts "PASS exactly one grant and two read-only previews; no order mutation or payment paths"
      if RESOURCE_HOLD
        @lock.synchronize { @hold_enabled = true }
        held_delivery("GET")
        held_delivery("POST", body:)
        puts "PASS held TLS delivery: GET and JSON POST each invoke once, same result after response loss; 1 business POST total"
      end
    ensure
      @network.close
    end

    private

    def held_delivery(method, body: nil)
      @lock.synchronize { @approved = false }
      before = @lock.synchronize { @count.values_at(:business_get, :business_post, :held_preview, :preview) }
      planner, person = agent(SUBJECT, resource_hold: true)
      attempt = planner.prepare(credential: person, method:, target: PATH, body:)
      initial = transmit(attempt.request)
      expect(initial, 202, "Resource hold challenge")
      check(initial["location"].start_with?("/delivery/"), "expected a Resource-owned poll")
      acq = planner.begin_authorization(attempt:, response: bound(initial, attempt.request, RS), allowed_scopes: [SCOPE])
      request = acq.request
      pending = acq.receive(response: bound(transmit(request), request, PS))
      check(pending.pending? && @lock.synchronize { @count.values_at(:held_preview, :preview) == before[2..3] }, "preview executed before approval")
      @lock.synchronize { @approved = true; @tick += pending.retry_after + 5 }
      poll = acq.poll_request
      step = acq.receive(response: bound(transmit(poll), poll, PS))
      check(step.state == :authorized && step.delivery.mode == :held_resource, "expected held delivery")
      delivery = step.delivery
      first = delivery.next_attempt.request
      check(first.method == "GET" && first.authority == host(RS) && first.target == initial["location"] && first.body.nil?, "incorrect result poll")
      dropped = transmit(first)
      expect(dropped, 200, "first result, dropped at Agent")
      delivery.mark_poll_response_lost
      @lock.synchronize { @epoch += 5; @tick += 5 }
      second = delivery.next_attempt.request
      check(second.method == "GET" && second.authority == host(RS) && second.target == first.target && second.body.nil?,
            "incorrect recovery poll")
      recovered = transmit(second)
      expect(recovered, 200, "recovered result")
      final = delivery.receive(response: bound(recovered, second, RS))
      check(final.state == :resource_result && dropped.body == final.response.body, "recovery returned a different result")
      result = JSON.parse(final.response.body)
      expected = {"order" => ORDER, "read_only" => true}
      expected["body_sha256"] = OpenSSL::Digest::SHA256.hexdigest(body) if method == "POST"
      check(result == expected, "held result or body changed")
      delta = @lock.synchronize { @count.values_at(:business_get, :business_post, :held_preview, :preview) }.zip(before).map { |after, prior| after - prior }
      check(delta == (method == "GET" ? [1, 0, 1, 0] : [0, 1, 1, 0]), "held business request or preview was repeated")
      puts "PASS held #{method}: approval pending=0 invocations, approved=1 invocation, duplicate=0"
    end

    def build_roles
      hold = RESOURCE_HOLD ? {resource_hold: true, pending_store: AAuth::PSAuthorization::MemoryPendingStore.new,
                              pending_path_prefix: "/delivery/"} : {}
      @resource = F::Resource.new(
        access_server: AS, person_server: PS, resource_id: RS, request_origin: RS,
        scope_descriptions: SCOPES, signing_key: @keys.fetch(RS), key_id: "orders", revocation: method(:observe),
        post: post("orders"), transport: method(:lookup), clock: method(:clock), monotonic_clock: method(:monotonic), **hold
      )
      @person = F::PersonServer.new(
        issuer: PS, access_server: AS, auth_token_target: "/token", trusted_resources: [RS], trusted_agent_providers: [AP],
        signing_key: @keys.fetch(PS), key_id: "person", revocation: method(:observe), post: post("person-relay"),
        transport: method(:lookup), clock: method(:clock), monotonic_clock: method(:monotonic)
      )
      @access = F::AccessServer.new(
        issuer: AS, token_target: "/token", trusted_person_servers: [PS], trusted_resources: [RS], trusted_agent_providers: [AP],
        signing_key: @keys.fetch(AS), key_id: "access", revocation: method(:observe), post: post("access"),
        claim_issuance: method(:claim_issuance), transport: method(:lookup), clock: method(:clock),
        monotonic_clock: method(:monotonic)
      )
      @person_agent = AAuth::Verifier.new(
        trusted_issuers: [AP], transport: method(:lookup), post: post("person-identity"),
        clock: method(:clock), monotonic_clock: method(:monotonic)
      )
    end

    def route(role, method:, authority:, target:, headers:, body:)
      document = @documents[role + target]
      return json(200, document) if method == "GET" && document

      case [role, method]
      when [PS, "POST"]
        return fixture_person(authority:, target:, headers:, body:) if target == "/person"
        return ps_start(authority:, target:, headers:, body:) if target == "/token"
      when [PS, "GET"]
        return ps_poll(authority:, target:, headers:) if target.start_with?("/approval/")
      when [AS, "POST"]
        return as_start(authority:, target:, headers:, body:) if target == "/token"
      when [AS, "GET"]
        return as_poll(authority:, target:, headers:) if target.start_with?("/pending/")
      when [RS, "GET"], [RS, "POST"]
        return resource_poll(authority:, target:, headers:) if method == "GET" && target.start_with?("/delivery/")
        if target == PATH
          @lock.synchronize { @count[method == "POST" ? :business_post : :business_get] += 1 }
          return resource(method:, authority:, target:, headers:, body:)
        end
      end
      problem(404, "unknown_demo_route")
    rescue F::Error, F::ServerWire::Error, JSON::ParserError => error
      warn "fixture adapter rejected #{role} #{method}: #{error.respond_to?(:code) ? error.code : :invalid_json}" if ENV["AAUTH_DEMO_DEBUG"]
      problem(400, "invalid_demo_request")
    end

    def fixture_person(authority:, target:, headers:, body:)
      proof = @person_agent.verify_post_request(method: "POST", authority:, target:, headers:, body:)
      return problem(401, "invalid_agent") unless proof.success?
      return problem(403, "denied") unless JSON.parse(proof.verified_body) == {"resource" => RS}

      sub, key, = @roster.fetch(proof.agent_id)
      token = issue(PS, "aa-person+jwt", sub:, dwk: "aauth-person.json", aud: RS, cnf: {"jwk" => jwk(key)})
      json(200, {"person_token" => token, "expires_in" => 500})
    end

    def ps_start(authority:, target:, headers:, body:)
      exchange = @person.begin_exchange(authority:, target:, headers:, body:, authorize: ->(evidence) {
        evidence.person_server == PS && evidence.resource == RS
      })
      request = exchange.request
      step = exchange.receive(response: bound(transmit(request), request, AS))
      return translate(step) unless step.requirement&.pending?

      route = "/approval/#{SecureRandom.hex(24)}"
      @lock.synchronize { @person_pending[route] = [headers.fetch("signature-key"), exchange] }
      pending(route)
    end

    def ps_poll(authority:, target:, headers:)
      proof = @person_agent.verify_request(method: "GET", authority:, target:, headers:)
      return problem(401, "invalid_agent") unless proof.success?

      entry = @lock.synchronize { @person_pending[target] }
      return problem(410, "gone") unless entry && entry.first == headers["signature-key"]

      exchange = entry.last
      outgoing = exchange.poll_request
      raw = transmit(outgoing)
      step = exchange.receive(response: bound(raw, outgoing, AS))
      return pending(target) if step.requirement&.pending?

      @lock.synchronize { @person_pending.delete(target) }
      translate(step)
    end

    def as_start(authority:, target:, headers:, body:)
      context = @access.admit_request(authority:, target:, headers:, body:)
      @lock.synchronize { @count[:access_post] += 1 }
      return problem(403, "denied") unless eligible?(context.evidence)

      route = "/pending/#{SecureRandom.hex(24)}"
      ready = @access.hold(exchange: context, pending_target: route)
      @lock.synchronize { @access_pending[route] = ready }
      pending(route)
    end

    def as_poll(authority:, target:, headers:)
      entry = @lock.synchronize { @access_pending[target] }
      return problem(410, "gone") unless entry

      continuation = @access.admit_continuation(exchange: entry, method: "GET", authority:, target:, headers:)
      @lock.synchronize { @count[:access_get] += 1 }
      return pending(target) unless @lock.synchronize { @approved }

      grant = @access.issue(exchange: entry, scopes: [SCOPE], lifetime: 45, continuation:)
      @lock.synchronize { @access_pending.delete(target); @count[:grant] += 1 }
      response(200, grant.body)
    end

    def resource(method:, authority:, target:, headers:, body:)
      proof = @resource.admit_request(method:, authority:, target:, headers:, body:, policy: ->(evidence) {
        if evidence.credential_kind == :person
          if RESOURCE_HOLD && @hold_enabled && evidence.issuer == PS && evidence.subject == SUBJECT && valid_order?(evidence)
            F::Resource::Decision.hold(required_scopes: [SCOPE])
          else
            F::Resource::Decision.challenge(required_scopes: [SCOPE])
          end
        elsif evidence.issuer == PS && evidence.subject == SUBJECT && valid_order?(evidence)
          F::Resource::Decision.allow(required_scopes: [SCOPE])
        else
          F::Resource::Decision.deny
        end
      })
      return [proof.status, proof.response_headers, proof.body] unless proof.authorized?

      @lock.synchronize { @count[:preview] += 1 }
      result = {"order" => ORDER, "read_only" => true}
      result["body_sha256"] = OpenSSL::Digest::SHA256.hexdigest(proof.evidence.verified_body) if method == "POST"
      json(200, result)
    end

    def resource_poll(authority:, target:, headers:)
      result = @resource.poll_pending(authority:, target:, headers:, policy: ->(evidence) {
        if evidence.issuer == PS && evidence.subject == SUBJECT && %w[GET POST].include?(evidence.method) &&
           evidence.target == PATH && valid_order?(evidence)
          F::Resource::Decision.allow(required_scopes: [SCOPE])
        else
          F::Resource::Decision.deny
        end
      }, invoke: ->(evidence) {
        @lock.synchronize { @count[:held_preview] += 1 }
        result = {"order" => ORDER, "read_only" => true}
        result["body_sha256"] = OpenSSL::Digest::SHA256.hexdigest(evidence.verified_body) if evidence.method == "POST"
        F::Resource::PendingReceipt.new(status: 200, headers: {"content-type" => "application/json"}, body: JSON.generate(result))
      })
      [result.status, result.response_headers, result.body]
    end

    def valid_order?(evidence)
      return true if evidence.method == "GET"

      order = JSON.parse(evidence.verified_body)
      order.is_a?(Hash) && order["order"] == ORDER && order["quantity"].eql?(1)
    rescue JSON::ParserError
      false
    end

    def clock = @lock.synchronize { @epoch }
    def monotonic = @lock.synchronize { @tick }
    def eligible?(evidence) = evidence.person_server == PS && evidence.subject == SUBJECT &&
      evidence.resource == RS && evidence.requested_scopes == [SCOPE]

    def claim_issuance(id:, evidence:, scopes:)
      @lock.synchronize do
        return false unless @approved && !@revoked && eligible?(evidence) && scopes == [SCOPE] && !@issued.key?(id)

        @issued[id] = true
      end
    end

    def observe(kind:, **_proof)
      @lock.synchronize do
        F::Resource::Observation.new(kind == :auth && @revoked ? :revoked : :active, @epoch, @epoch + 15)
      end
    end

    def post(namespace) = AAuth::PostProfile.new(replay_store: Claims.new, replay_namespace: namespace)
    def translate(step)
      case step.state
      when :authorized then response(200, step.grant.body)
      when :denied then problem(403, "denied")
      else problem(503, "as_unreachable")
      end
    end
    def pending(path)
      json(202, {"status" => "pending"}, "Location" => path, "Retry-After" => "1", "AAuth-Requirement" => "requirement=approval")
    end
    def response(status, body, fields = {})
      [status, {"Content-Type" => "application/json", "Cache-Control" => "no-store"}.merge(fields), body]
    end
    def json(status, data, fields = {}) = response(status, JSON.generate(data), fields)
    def problem(status, code) = json(status, {"status" => status, "error" => code}, "Content-Type" => "application/problem+json")

    def agent(sub, resource_hold: false)
      _name, key, token = @roster.fetch("aauth:#{sub}@#{host(AP)}")
      if resource_hold
        token = issue(AP, "aa-agent+jwt", sub: "aauth:#{sub}@#{host(AP)}", dwk: "aauth-agent.json",
                      ps: PS, cnf: {"jwk" => jwk(key)})
      end
      configured = {person_server: PS, private_key: key, agent_token: token, trusted_agent_providers: [AP],
                    transport: method(:lookup), clock: method(:clock), monotonic_clock: method(:monotonic)}
      identity = AAuth::PersonIdentity::Agent.new(**configured, resources: {RS => RS})
      start = identity.begin_acquisition(resource_id: RS)
      raw = transmit(start.request)
      expect(raw, 200, "Person Token issuance")
      person = start.receive(response: bound(raw, start.request, PS))
      check(person.credential, "Person Token rejected: #{person.state}")
      hold = RESOURCE_HOLD ? {resource_hold:} : {}
      verifier = F::Agent.from_person_identity(agent: identity, resource_id: RS, access_server: AS, **hold)
      [verifier, verifier.person_credential(person.credential)]
    end

    def fresh_poll(initial, poll)
      signer = AAuth::Signer.new(authority: host(PS), private_key: @roster.values.first[1],
                                 agent_token: @roster.values.first[2], clock: method(:clock))
      check(initial.authority == host(PS), "wrong PS role")
      signer.sign_request(method: "GET", target: poll.target)
    end
    def begin_access(agent, credential, method:)
      attempt = agent.prepare(credential:, method:, target: PATH)
      response = transmit(attempt.request)
      expect(response, 401, "Resource challenge")
      agent.begin_authorization(attempt:, response: bound(response, attempt.request, RS), allowed_scopes: [SCOPE])
    end
    def bound(raw, request, origin)
      F::Agent::Response.new(request:, origin:, status: raw.code.to_i, headers: raw.to_hash, body: raw.body)
    end
    def transmit(request)
      @network.transmit(request.authority, method: request.method, target: request.target,
                        headers: request.headers, body: request.body)
    end
    def lookup(url)
      raise "unexpected synthetic discovery URL" unless @documents.key?(url)

      uri = URI.parse(url)
      raw = @network.transmit(uri.host, method: "GET", target: uri.request_uri)
      expect(raw, 200, "fixture discovery")
      raw.body
    end
    def host(id) = id.delete_prefix("https://")

    def discovery
      {
        AP + "/.well-known/aauth-agent.json" => {issuer: AP, jwks_uri: AP + "/keys"},
        PS + "/.well-known/aauth-person.json" => {
          issuer: PS, jwks_uri: PS + "/keys", person_token_endpoint: PS + "/person", auth_token_endpoint: PS + "/token"
        },
        AS + "/.well-known/aauth-access.json" => {issuer: AS, jwks_uri: AS + "/keys", auth_token_endpoint: AS + "/token"},
        RS + "/.well-known/aauth-resource.json" => {issuer: RS, jwks_uri: RS + "/keys", scope_descriptions: SCOPES},
        AP + "/keys" => {keys: [jwk(@keys.fetch(AP)).merge("kid" => "agent")]},
        PS + "/keys" => {keys: [jwk(@keys.fetch(PS)).merge("kid" => "person")]},
        AS + "/keys" => {keys: [jwk(@keys.fetch(AS)).merge("kid" => "access")]},
        RS + "/keys" => {keys: [jwk(@keys.fetch(RS)).merge("kid" => "orders")]}
      }
    end
    def issue(issuer, typ, **claims)
      kid = host(issuer).split(".").first
      header = {typ:, kid:, alg: "Ed25519"}
      payload = claims.merge(iss: issuer, jti: SecureRandom.uuid, iat: @epoch, exp: @epoch + 500)
      input = [header, payload].map { b64(JSON.generate(_1)) }.join(".")
      "#{input}.#{b64(@keys.fetch(issuer).sign(nil, input))}"
    end
    def jwk(key)
      raw = OpenSSL::ASN1.decode(key.public_to_der).value.fetch(1).value
      {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "x" => b64(raw)}
    end
    def b64(value) = Base64.urlsafe_encode64(value, padding: false)
    def expect(raw, status, stage) = check(raw.code.to_i == status, "#{stage}: expected #{status}, received #{raw.code}")
    def check(value, message)
      raise message unless value
    end
  end
end

if ENV["AAUTH_EXPECTED_VERSION"]
  expected = ENV.fetch("AAUTH_EXPECTED_VERSION")
  gem = Gem.loaded_specs.fetch("aauth")
  path = File.realpath(File.join(gem.full_gem_path, "lib", "aauth.rb"))
  unless gem.version.to_s == expected && $LOADED_FEATURES.any? { |name| name.end_with?("/aauth.rb") && File.realpath(name) == path }
    abort "expected installed Gem aauth #{expected}"
  end
  puts "Installed Gem: aauth #{expected}, Ruby #{RUBY_VERSION}"
end

FederationDemo::Demo.new.run
