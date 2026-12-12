# frozen_string_literal: true

require "socket"
require_relative "../signed_requests/run"

# Synthetic keys, an ephemeral TLS certificate and a connected socket pair.
# No path or TCP port is available for clients to call the Rails worker.
module RailsFixture
  extend self
  include SignedRequestsDemo

  def check_install
    spec = Gem.loaded_specs.fetch("aauth")
    expected = File.realpath(File.join(spec.full_gem_path, "lib", "aauth.rb"))
    loaded = $LOADED_FEATURES.any? { |path| path.end_with?("/aauth.rb") && File.realpath(path) == expected }
    version = ENV.fetch("AAUTH_EXPECTED_VERSION")
    raise "expected the installed aauth #{version}" unless loaded && spec.version.to_s == version

    puts "Ruby #{RUBY_VERSION} / Rails #{Rails.version} / Rack #{Rack.release} / aauth #{spec.version}"
  end

  def signer(provider, subject = AGENT)
    key = OpenSSL::PKey.generate_key("ED25519")
    AAuth::Signer.new(authority: AUTHORITY, private_key: key, agent_token: issue_token(provider, key, subject))
  end

  def serve(endpoint, mode)
    Dir.mktmpdir("aauth-rails") do |dir|
      key, cert = %w[key.pem cert.pem].map { |file| File.join(dir, file) }
      _, status = Open3.capture2e("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                 "-subj", "/CN=#{AUTHORITY}", "-addext", "subjectAltName=DNS:#{AUTHORITY}",
                                 "-keyout", key, "-out", cert)
      raise "test certificate setup failed" unless status.success?

      socket, peer = UNIXSocket.pair
      pid = Process.spawn("node", File.expand_path("../signed_requests/ingress.cjs", __dir__),
                          key, cert, mode, in: peer, out: peer)
      peer.close
      port = Timeout.timeout(10) { JSON.parse(socket.readline(128)).fetch("port") }
      worker = Thread.new do
        while (line = socket.gets(262_144))
          raise "incomplete or oversized envelope" unless line.end_with?("\n")

          socket.puts JSON.generate(endpoint.call(JSON.parse(line)))
        end
      rescue Errno::ECONNRESET
        raise unless socket.closed?
      end
      yield port, cert
    ensure
      peer&.close unless peer&.closed?
      if pid
        begin
          Process.kill("TERM", pid)
        rescue Errno::ESRCH
          # The ingress has already exited.
        end
        Process.wait(pid)
      end
      worker&.value
      socket&.close
    end
  end
end
