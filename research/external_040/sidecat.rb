# frozen_string_literal: true

ENV["AAUTH_INTEROP_MODE"] = "installed"
ENV["AAUTH_EXPECTED_VERSION"] = "0.4.0"
require_relative "../sender_wire/ruby_sdk"
require "base64"
require "json"
require "openssl"

demo = File.join(Gem.loaded_specs.fetch("aauth").full_gem_path, "examples", "signed_requests")
require File.join(demo, "run.rb")

ISSUER = "https://ap.aauth.sidecat.dev"
AUTHORITIES = %w[api.aauth.sidecat.dev go-api.aauth.sidecat.dev].freeze

# This single-process fixture is not an application replay store.
class LocalReplay
  def initialize = @reservations = {}
  def claim(key:, expires_at:)
    return :duplicate if @reservations.key?(key)

    @reservations[key] = expires_at
    :accepted
  end
end

def check(condition, label)
  abort "FAIL #{RUBY_VERSION} #{label}" unless condition

  warn "PASS #{RUBY_VERSION} #{label}"
end

begin
  data = JSON.parse($stdin.read(64 * 1024))
  subject = data.fetch("agent_id")
  metadata = JSON.generate(data.fetch("metadata"))
  transport = lambda do |url|
    case url
    when "#{ISSUER}/.well-known/aauth-agent.json" then metadata
    when "#{ISSUER}/.well-known/jwks.json" then JSON.generate(data.fetch("keys"))
    else raise ArgumentError, "unexpected fixture URL"
    end
  end

  profile = AAuth::PostProfile.new(replay_store: LocalReplay.new, replay_namespace: "local-sidecat-research")
  local = AAuth::Verifier.new(trusted_issuers: [ISSUER], transport: transport, post: profile)
  direct = AAuth::Verifier.new(trusted_issuers: [ISSUER])
  disallowed = AAuth::Verifier.new(trusted_issuers: ["https://trusted.example"])
  version = OpenSSL::OPENSSL_LIBRARY_VERSION
  warn "PASS #{RUBY_VERSION} runtime #{version}"
  requests = data.fetch("requests")
  abort "FAIL unexpected fixture matrix" unless requests.map { |request| request["method"] } == %w[GET POST]
  get = requests.first.transform_keys(&:to_sym)
  get.delete(:body_b64)
  result = direct.verify_request(**get)
  if result.error == :key_unavailable
    warn "LIMIT #{RUBY_VERSION} direct issuer discovery unavailable; separately check the fetched JWKS"
  else
    check(result.success? && result.issuer == ISSUER && result.agent_id == subject,
          "default discovery and signed GET (#{result.error || 'accepted'})")
  end
  check(disallowed.verify_request(**get).error == :invalid_issuer, "local issuer allowlist rejects")

  Dir.mktmpdir("aauth-external") do |dir|
    key = File.join(dir, "key.pem")
    cert = File.join(dir, "certificate.pem")
    _, status = Open3.capture2e("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                "-subj", "/CN=shop.example", "-addext", "subjectAltName=DNS:shop.example",
                                "-keyout", key, "-out", cert)
    abort "FAIL could not create test certificate" unless status.success?
    Open3.popen2("node", File.join(demo, "ingress.cjs"), key, cert) do |stdin, stdout, child|
      begin
        port = Timeout.timeout(10) { JSON.parse(stdout.readline).fetch("port") }
        worker = Thread.new do
          stdout.each_line do |line|
            fixture = JSON.parse(line)
            method, target, headers = fixture.values_at("method", "target", "headers")
            body = method == "POST" ? Base64.strict_decode64(fixture.fetch("body")) : nil
            input = { method: method, authority: "shop.example", target: target, headers: headers, body: body }
            verified = method == "POST" ? local.verify_post_request(**input) : local.verify_request(**input)
            response = if verified.success? && verified.issuer == ISSUER && verified.agent_id == subject
              result_body = { sub: verified.agent_id, target: target }
              result_body[:body_sha256] = OpenSSL::Digest::SHA256.hexdigest(verified.verified_body) if method == "POST"
              { status: 200, body: result_body }
            else
              { status: 401, body: { error: verified.error, body_returned: method == "POST" && !verified.verified_body.nil? } }
            end
            stdin.puts(JSON.generate(response))
            stdin.flush
          end
        end
        requests.each do |fixture|
          method, target, headers = fixture.values_at("method", "target", "headers")
          body = fixture["body_b64"] && Base64.strict_decode64(fixture.fetch("body_b64"))
          input = { method: method, target: target, headers: headers, body: body }
          reply = SignedRequestsDemo.transmit(port, cert, **input)
          response = JSON.parse(reply.body)
          expected = { "sub" => subject, "target" => target }
          expected["body_sha256"] = OpenSSL::Digest::SHA256.hexdigest(body) if method == "POST"
          check(reply.code == "200" && response == expected, "Python by Sidecat -> Ruby local HTTPS #{method} (fetched JWKS)")
          next unless method == "POST"

          replay = SignedRequestsDemo.transmit(port, cert, **input)
          check(replay.code == "401" && JSON.parse(replay.body) == { "error" => "replay_detected", "body_returned" => false },
                "local atomic replay gate rejects exact duplicate without a verified body")
        end
      ensure
        stdin.close unless stdin.closed?
        begin
          Process.kill("TERM", child.pid) if child.alive?
        rescue Errno::ESRCH
          # The data pipe may have closed first.
        end
        worker&.join
      end
    end
  end

  outbound = AUTHORITIES.map do |host|
    signer = AAuth::Signer.new(authority: host, private_key: OpenSSL::PKey.read(data.fetch("private_pem")),
                              agent_token: data.fetch("token"))
    signer.sign_request(method: "GET", target: "/whoami").headers
  end
  puts JSON.generate(outbound)
rescue StandardError => error
  location = error.backtrace_locations&.find { |frame| frame.absolute_path == __FILE__ }
  abort "FAIL #{RUBY_VERSION} harness #{error.class} at line #{location&.lineno || '?'}"
end
