# frozen_string_literal: true

ENV["RAILS_ENV"] = "test"
require_relative "application"
require_relative "check_state"

module ResourceManagedDemo
  module Check
    extend self

    def run
      installed = Gem.loaded_specs.fetch("aauth")
      actual = File.realpath(File.join(installed.full_gem_path, "lib/aauth.rb"))
      loaded = $LOADED_FEATURES.any? { |path| path.end_with?("/aauth.rb") && File.realpath(path) == actual }
      raise "expected the installed candidate" unless loaded && installed.version.to_s == ENV.fetch("AAUTH_EXPECTED_VERSION")

      provider = OpenSSL::PKey.generate_key("ED25519")
      verifier = HTTP.build_verifier(provider)
      allowed = fixture_signer(provider, HTTP::AGENT)
      other = fixture_signer(provider, HTTP::OTHER_AGENT)
      browser_auth = "Basic #{Base64.strict_encode64("#{PUBLIC_ACCOUNT}:#{SecureRandom.hex(32)}")}"
      store = State.new

      Dir.mktmpdir("aauth-rma") do |dir|
        key, cert = %w[key.pem cert.pem].map { |name| File.join(dir, name) }
        _, status = Open3.capture2e("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                                   "-subj", "/CN=#{AUTHORITY}", "-addext", "subjectAltName=DNS:#{AUTHORITY}",
                                   "-keyout", key, "-out", cert)
        raise "certificate setup failed" unless status.success?

        Open3.popen2("node", File.join(__dir__, "ingress.cjs"), key, cert) do |writer, reader, child|
          begin
            port = Timeout.timeout(10) { JSON.parse(reader.readline(128)).fetch("port") }
            worker = Thread.new do
              while (line = reader.gets(65_536))
                raise "unexpected ingress envelope" unless line.end_with?("\n")

                writer.puts JSON.generate(ResourceManagedDemo.dispatch(JSON.parse(line), verifier, store, browser_auth))
                writer.flush
              end
            end
            perform(port, cert, allowed, other, browser_auth)
          ensure
            writer.close
            begin
              Process.kill("TERM", child.pid) if child.alive?
            rescue Errno::ESRCH
              # Node stopped after stdin closed.
            end
            worker&.value
          end
        end
      end
      puts "PASS installed aauth #{installed.version} / Ruby #{RUBY_VERSION} / Rails #{Rails.version}"
    end

    def perform(port, cert, allowed, other, browser_auth)
      interaction = signed(port, cert, allowed, "/access", interaction: true)
      expect(interaction, 202, "initial approval")
      # Parse the Resource response using SDK wire helpers, independently of
      # HTTP and browser-session implementation.
      state = response_state(interaction, "/access")
      raise "expected pending interaction" unless state.pending? && state.interaction_url && state.interaction_code
      expect(signed(port, cert, allowed, state.poll_target), 202, "pending poll")
      auth = { "authorization" => browser_auth }
      act(port, cert, state, auth, "approve")
      delivery = signed(port, cert, allowed, state.poll_target)
      expect(delivery, 200, "terminal delivery")
      token = response_state(delivery, state.poll_target).session_token
      raise "missing grant" unless token
      expect(signed(port, cert, allowed, state.poll_target), 410, "consumed pending request")
      puts "PASS authenticated browser approval and one-time signed poll delivery"

      read = signed(port, cert, allowed, "/orders/tea", session_token: token)
      expect(read, 200, "protected order")
      order = JSON.parse(read.body)
      raise "unexpected order" unless order.values_at("order_id", "total_jpy") == ["tea-001", 1500]
      replacement = response_state(read, "/orders/tea").session_token
      raise "expected session rotation" unless replacement && replacement != token
      expect(signed(port, cert, allowed, "/orders/tea", session_token: replacement), 200, "rotated session")
      expect(signed(port, cert, allowed, "/orders/other", session_token: replacement), 403, "out-of-scope operation")
      puts "PASS scoped order read, replacement token, and unrelated order denied"

      direct = signed(port, cert, allowed, "/access/direct")
      expect(direct, 200, "explicit direct policy")
      direct_token = response_state(direct, "/access/direct").session_token
      expect(signed(port, cert, allowed, "/orders/tea", session_token: direct_token), 200, "direct grant order")
      expect(signed(port, cert, other, "/access/direct"), 403, "unauthorized synthetic identity")
      puts "PASS explicit no-interaction enrollment and unauthorized identity denied"

      prompt = signed(port, cert, allowed, "/access", interaction: true)
      expect(prompt, 202, "second approval")
      deny = response_state(prompt, "/access")
      act(port, cert, deny, auth, "deny")
      denied = signed(port, cert, allowed, deny.poll_target)
      expect(denied, 403, "user denial")
      raise "denial contained credentials" if denied["aauth-access"]
      expect(signed(port, cert, allowed, deny.poll_target), 410, "consumed denial")
      puts "PASS browser denial, no session issued, terminal request gone"
    end

    def response_state(response, request_target)
      headers = response.to_hash.transform_values { |values| values.length == 1 ? values.first : values }
      AAuth::ResourceManaged::Response.parse(origin: ORIGIN, request_target:, status: response.code.to_i,
                                            headers:, body: response.body)
    end

    def act(port, cert, prompt, auth, decision)
      interaction = URI.parse(prompt.interaction_url)
      raise "unexpected interaction origin" unless interaction.scheme == "https" &&
        interaction.host == AUTHORITY && interaction.port == 443

      code = URI.encode_www_form(code: prompt.interaction_code)
      page = HTTP.transmit(port, cert, method: "GET", target: "#{interaction.path}?#{code}", headers: auth)
      expect(page, 200, "authenticated review page")
      csrf = page.body[/name="csrf" value="([0-9a-f]{64})"/, 1]
      raise "no review CSRF token" unless csrf

      response = HTTP.transmit(port, cert, method: "POST", target: interaction.path,
                               headers: auth.merge("content-type" => "application/x-www-form-urlencoded"),
                               body: URI.encode_www_form(csrf:, decision:))
      expect(response, 200, "authenticated review decision")
    end

    def signed(port, cert, signer, target, **options)
      request = signer.sign_resource_request(method: "GET", target:, **options)
      HTTP.transmit(port, cert, method: request.method, target: request.target, headers: request.headers, body: request.body)
    end

    def fixture_signer(provider, agent)
      key = OpenSSL::PKey.generate_key("ED25519")
      AAuth::Signer.new(authority: AUTHORITY, private_key: key, agent_token: HTTP.issue_token(provider, key, agent))
    end

    def expect(response, status, stage)
      raise "#{stage}: expected HTTP #{status}, got #{response.code}" unless response.code.to_i == status
    end
  end
end

ResourceManagedDemo::StateCheck.run
ResourceManagedDemo::Check.run
