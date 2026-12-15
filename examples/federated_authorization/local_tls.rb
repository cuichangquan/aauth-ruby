# frozen_string_literal: true

require "net/http"
require "openssl"
require "socket"
require "uri"

# Small loopback-only HTTP/1.1 fixture, not a production ingress layer.
module FederationDemoTLS
  class Network
    def initialize
      @ports = {}
      @ca_key = OpenSSL::PKey::EC.generate("prime256v1")
      @ca = certificate("Demo ephemeral CA", @ca_key, ca: true)
      @store = OpenSSL::X509::Store.new.tap { |store| store.add_cert(@ca) }
      @listeners = []
    end

    def serve(authority, &handler)
      key = OpenSSL::PKey::EC.generate("prime256v1")
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
      ctx.cert = certificate(authority, key, ca: false)
      ctx.key = key
      tcp = TCPServer.new("127.0.0.1", 0)
      @ports[authority] = tcp.addr[1]
      tls = OpenSSL::SSL::SSLServer.new(tcp, ctx)
      # Run TLS handshake in the worker so a PS→AS call and AS metadata
      # discovery can re-enter an already active synthetic role.
      tls.start_immediately = false
      listener = Thread.new do
        workers = []
        loop do
          socket = tls.accept
          workers.reject! { |worker| !worker.alive? }
          workers << Thread.new(socket) do |client|
            client.accept
            handle(client, authority, handler)
          rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
            nil
          ensure
            begin
              client.close
            rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
              nil
            end
          end
        end
      rescue IOError, Errno::EBADF
        nil
      ensure
        workers.each { |worker| worker.join(7) || worker.kill }
      end
      @listeners << [tcp, listener]
    end

    def transmit(authority, method:, target:, headers: {}, body: nil)
      http = Net::HTTP.new(authority, @ports.fetch(authority), nil)
      http.ipaddr = "127.0.0.1"
      http.use_ssl = true
      http.min_version = OpenSSL::SSL::TLS1_2_VERSION
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER
      http.verify_hostname = true
      http.cert_store = @store
      http.open_timeout = http.read_timeout = http.write_timeout = 6
      http.max_retries = 0
      request = Net::HTTPGenericRequest.new(method, !body.nil?, true, target, headers.merge("host" => authority))
      request.body = body unless body.nil?
      http.start { |client| client.request(request) }
    end

    def close
      @listeners.each { |tcp, _thread| tcp.close }
      @listeners.each { |_tcp, thread| thread.join(8) || thread.kill }
    end

    private

    def certificate(name, key, ca:)
      cert = OpenSSL::X509::Certificate.new
      cert.version = 2
      cert.serial = OpenSSL::BN.rand(128).to_i
      cert.subject = OpenSSL::X509::Name.new([["CN", name]])
      cert.issuer = ca ? cert.subject : @ca.subject
      cert.public_key = key
      cert.not_before = Time.now - 60
      cert.not_after = Time.now + 3600
      ext = OpenSSL::X509::ExtensionFactory.new
      ext.subject_certificate = cert
      ext.issuer_certificate = ca ? cert : @ca
      cert.add_extension(ext.create_extension("basicConstraints", ca ? "CA:TRUE" : "CA:FALSE", true))
      cert.add_extension(ext.create_extension("keyUsage", ca ? "keyCertSign" : "digitalSignature", true))
      unless ca
        cert.add_extension(ext.create_extension("subjectAltName", "DNS:#{name}"))
        cert.add_extension(ext.create_extension("extendedKeyUsage", "serverAuth"))
      end
      cert.sign(@ca_key, OpenSSL::Digest::SHA256.new)
      cert
    end

    def handle(socket, authority, handler)
      request = read_request(socket, authority)
      status, fields, body = request ? handler.call(**request) : [400, {}, ""]
      write_response(socket, status, fields, body)
    end

    def read_request(socket, authority)
      line = socket.gets("\n", 8192)
      return unless line&.match?(/\A(?:GET|POST) \/[!-~]* HTTP\/1\.1\r\n\z/)

      method, target, = line.split(" ")
      return if target.start_with?("//")

      headers = {}
      total = 0
      loop do
        row = socket.gets("\n", 16_400)
        return unless row&.end_with?("\r\n")
        break if row == "\r\n"

        total += row.bytesize
        return if total > 48_000 || headers.size >= 48

        name, separator, value = row.delete_suffix("\r\n").partition(":")
        return if separator.empty? || !name.match?(/\A[a-zA-Z0-9-]+\z/)

        name = name.downcase
        return if headers.key?(name)

        headers[name] = value.strip
      end
      return unless headers.delete("host") == authority && !headers.key?("transfer-encoding")

      size = headers.delete("content-length") || "0"
      return unless size.match?(/\A(?:0|[1-9][0-9]{0,4})\z/) && size.to_i <= 16_384

      body = size.to_i.zero? ? nil : socket.read(size.to_i)
      return unless body.to_s.bytesize == size.to_i

      {method:, authority:, target:, headers:, body:}
    end

    def write_response(socket, status, headers, body)
      payload = body.to_s.b
      socket.write("HTTP/1.1 #{status} Demo\r\n")
      headers.each { |name, value| socket.write("#{name}: #{value}\r\n") }
      socket.write("Content-Length: #{payload.bytesize}\r\nConnection: close\r\n\r\n")
      socket.write(payload)
    end
  end
end
