# frozen_string_literal: true

require "aauth"
require "base64"
require "json"
require "net/http"
require "open3"
require "openssl"
require "securerandom"
require "timeout"
require "tmpdir"
require "uri"

module SignedRequestsDemo
  AUTHORITY = "shop.example"
  ISSUER = "https://provider.example"
  AGENT = "aauth:buyer@provider.example"
  OTHER_AGENT = "aauth:viewer@provider.example"
  KID = "demo-provider"
  module_function

  # A simulated external Agent Provider. The SDK does not issue tokens.
  def public_jwk(key)
    raw = OpenSSL::ASN1.decode(key.public_to_der).value.fetch(1).value
    { "kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519",
      "x" => Base64.urlsafe_encode64(raw, padding: false) }
  end

  def issue_token(provider, agent, subject)
    now = Time.now.to_i
    head = { typ: "aa-agent+jwt", alg: "Ed25519", kid: KID }
    claims = { iss: ISSUER, sub: subject, dwk: "aauth-agent.json", jti: SecureRandom.uuid,
               iat: now, exp: now + 300, cnf: { jwk: public_jwk(agent) } }
    signed = [head, claims].map { |part| Base64.urlsafe_encode64(JSON.generate(part), padding: false) }.join(".")
    "#{signed}.#{Base64.urlsafe_encode64(provider.sign(nil, signed), padding: false)}"
  end

  # A single-process test fixture, not a production replay store.
  class DemoStore
    def initialize = @claims = {}

    def claim(key:, expires_at:)
      return :duplicate if @claims.key?(key)

      @claims[key] = expires_at
      :accepted
    end
  end

  def build_verifier(provider, post: nil)
    jwks_uri = "#{ISSUER}/keys"
    discovery = {
      "#{ISSUER}/.well-known/aauth-agent.json" => JSON.generate(issuer: ISSUER, jwks_uri: jwks_uri),
      jwks_uri => JSON.generate(keys: [public_jwk(provider).merge("kid" => KID)])
    }
    AAuth::Verifier.new(trusted_issuers: [ISSUER], transport: ->(url) { discovery.fetch(url.to_s) }, post: post)
  end

  def dispatch(input, verifier)
    method, target, headers, encoded = input.values_at("method", "target", "headers", "body")
    body = Base64.strict_decode64(encoded)
    args = { method: method, authority: AUTHORITY, target: target, headers: headers }
    result = if method == "GET"
      verifier.verify_request(**args, body: nil)
    else
      verifier.verify_post_request(**args, body: body)
    end
    unless result.success?
      return { status: result.error == :replay_unavailable ? 503 : 401,
               headers: result.response_headers, body: {} }
    end
    return { status: 403, body: {} } unless [result.issuer, result.agent_id] == [ISSUER, AGENT]

    # Only process bytes from the successful verification result.
    outcome = if method == "GET"
      _path, query = target.split("?", 2)
      quantities = URI.decode_www_form(query.to_s).select { |name, _| name == "quantity" }
      quantity = quantities.first&.last
      return { status: 400, body: {} } unless quantities.length == 1 && /\A(?:[1-9]|10)\z/.match?(quantity)

      n = Integer(quantity, 10)
      { quantity: n, total_jpy: 500 * n, target: target }
    else
      verified = result.verified_body
      json = verified.dup.force_encoding(Encoding::UTF_8)
      return { status: 400, body: {} } unless json.valid_encoding?

      parsed = JSON.parse(json, allow_duplicate_key: false)
      n = parsed["quantity"] if parsed.is_a?(Hash)
      return { status: 400, body: {} } unless n.is_a?(Integer) && n.between?(1, 10)

      { quantity: n, total_jpy: 500 * n, target: target,
        sha256: OpenSSL::Digest::SHA256.hexdigest(verified) }
    end
    { status: 200, body: outcome }
  rescue JSON::ParserError
    { status: 400, body: {} }
  end

  # Explicitly pin destination and trust, preserve raw request target and bytes,
  # and do not follow redirects or automatically retry. Port translation below
  # is a local TCP relay detail, not a change to the logical HTTPS origin.
  def transmit(port, cert, method:, target:, headers: {}, body: nil)
    http = Net::HTTP.new(AUTHORITY, port, nil)
    http.ipaddr = "127.0.0.1"
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http.verify_hostname = true
    http.cert_store = OpenSSL::X509::Store.new.tap { |store| store.add_file(cert) }
    http.open_timeout = http.read_timeout = http.write_timeout = 5
    http.max_retries = 0
    request = Net::HTTPGenericRequest.new(method, !body.nil?, true, target, headers.merge("host" => AUTHORITY))
    request.body = body unless body.nil?
    http.start { |session| session.request(request) }
  end

  def send_signed(signer, port, cert, **request)
    signed = signer.sign_request(**request)
    raise "unexpected authority" unless signed.authority == AUTHORITY

    transmit(port, cert, method: signed.method, target: signed.target, headers: signed.headers, body: signed.body)
  end

  def run
    installed = Gem.loaded_specs.fetch("aauth")
    entry = File.realpath(File.join(installed.full_gem_path, "lib", "aauth.rb"))
    unless $LOADED_FEATURES.any? { |path| path.end_with?("/aauth.rb") && File.realpath(path) == entry }
      raise "expected the installed aauth Gem"
    end
    expected_version = ENV.fetch("AAUTH_EXPECTED_VERSION", installed.version.to_s)
    raise "expected installed aauth #{expected_version}" unless installed.version.to_s == expected_version
    puts "aauth #{installed.version} on Ruby #{RUBY_VERSION}"
    provider, buyer, viewer = Array.new(3) { OpenSSL::PKey.generate_key("ED25519") }
    post = AAuth::PostProfile.new(replay_store: DemoStore.new, replay_namespace: "signed-demo")
    verifier = build_verifier(provider, post: post)
    allowed = AAuth::Signer.new(authority: AUTHORITY, private_key: buyer, agent_token: issue_token(provider, buyer, AGENT))
    denied = AAuth::Signer.new(authority: AUTHORITY, private_key: viewer, agent_token: issue_token(provider, viewer, OTHER_AGENT))
    Dir.mktmpdir("aauth-demo") do |dir|
      key = File.join(dir, "key.pem")
      cert = File.join(dir, "certificate.pem")
      _, status = Open3.capture2e("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                  "-subj", "/CN=#{AUTHORITY}", "-addext", "subjectAltName=DNS:#{AUTHORITY}",
                                  "-keyout", key, "-out", cert)
      raise "could not create demo certificate" unless status.success?
      Open3.popen2("node", File.join(__dir__, "ingress.cjs"), key, cert) do |stdin, stdout, child|
        begin
          port = Timeout.timeout(10) { JSON.parse(stdout.readline).fetch("port") }
          worker = Thread.new do
            stdout.each_line do |line|
              stdin.puts JSON.generate(dispatch(JSON.parse(line), verifier))
              stdin.flush
            end
          end
          get_path = "/prices/tea?quantity=3&name=%E8%8C%B6&name=tea"
          get = send_signed(allowed, port, cert, method: "GET", target: get_path)
          result = JSON.parse(get.body)
          raise "GET verification failed" unless get.code == "200" && result["target"] == get_path && result["total_jpy"] == 1500
          puts "PASS HTTPS GET: signed raw query preserved and identity accepted"

          post_path = "/prices/tea?"
          body = "{ \"quantity\": 4, \"name\": \"茶\" }\n"
          post = send_signed(allowed, port, cert, method: "POST", target: post_path, body: body)
          result = JSON.parse(post.body)
          unless post.code == "200" && result["target"] == post_path && result["total_jpy"] == 2000 &&
                 result["sha256"] == OpenSSL::Digest::SHA256.hexdigest(body)
            raise "POST verification failed"
          end
          puts "PASS HTTPS POST: explicit empty query and exact signed UTF-8 bytes preserved"

          anonymous = transmit(port, cert, method: "GET", target: get_path)
          unless anonymous.code == "401" && anonymous["aauth-requirement"] == "requirement=agent-token"
            raise "unsigned request should receive an Agent Token challenge"
          end
          puts "PASS unsigned GET: rejected with an Agent Token challenge"

          forbidden = send_signed(denied, port, cert, method: "GET", target: get_path)
          raise "authenticated agent must still be authorized" unless forbidden.code == "403"
          puts "PASS signed GET from a different agent: denied by application policy"
        ensure
          stdin.close
          begin
            Process.kill("TERM", child.pid) if child.alive?
          rescue Errno::ESRCH
            # The child can exit normally as soon as stdin closes.
          end
          worker&.join
        end
      end
    end
  end
end

SignedRequestsDemo.run if $PROGRAM_NAME == __FILE__
