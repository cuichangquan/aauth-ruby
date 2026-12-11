# frozen_string_literal: true

require "socket"
require "openssl"
require "json"

def send_request(request, duplicate: nil)
  body = request.fetch("body").b
  fields = request.fetch("headers").to_a
  fields += [duplicate] if duplicate
  fields += [["Host", "shop.example"], ["Content-Length", body.bytesize.to_s], ["Connection", "close"]]
  wire = "#{request.fetch('method')} #{request.fetch('target')} HTTP/1.1\r\n" +
         fields.map { |key, value| "#{key}: #{value}\r\n" }.join + "\r\n"
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.set_params(ca_file: "/tmp/fixture.crt")
  TCPSocket.open("proxy", 9443) do |tcp|
    ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
    ssl.hostname = "shop.example"
    ssl.connect
    ssl.post_connection_check("shop.example")
    ssl.write(wire.b + body)
    status_line = ssl.gets
    headers = {}
    while (line = ssl.gets) && line != "\r\n"
      key, value = line.split(":", 2)
      headers[key.downcase] = value.strip
    end
    code = Integer(status_line.split.fetch(1), 10)
    data = if headers["transfer-encoding"] == "chunked"
             count = Integer(ssl.gets.strip, 16)
             count.zero? ? "" : ssl.read(count)
           elsif headers["content-length"]
             ssl.read(Integer(headers.fetch("content-length"), 10))
           else
             ssl.read
           end
    [code, data]
  end
end

fixtures = JSON.parse(File.read("/tmp/fixture-requests.json"))
fixtures.each do |req|
  code, data = send_request(req)
  abort "expected accepted signed POST, got #{code}" unless code == 200
  seen = JSON.parse(data)
  bytes = req.fetch("body").b
  abort "raw target changed" unless seen.fetch("target") == req.fetch("target")
  abort "content changed" unless seen.fetch("bytes") == bytes.bytesize &&
                                seen.fetch("sha256") == OpenSSL::Digest::SHA256.hexdigest(bytes)
  abort "verified body did not reach protected handler" unless seen.fetch("quantity") == 3
end
# Ordinary ingress refusal: singleton fields cannot repeat even identically.
%w[Content-Type Content-Digest Signature-Key Signature-Input Signature].each do |name|
  code, = send_request(fixtures.first, duplicate: [name, fixtures.first.fetch("headers").fetch(name)])
  abort "expected ingress rejection for repeated #{name}, got #{code}" unless code == 400
end
oversize = fixtures.first.merge("headers" => {"Content-Type" => "application/json"}, "body" => JSON.generate({"value" => "a" * 65_536}))
code, = send_request(oversize)
abort "expected bounded body refusal, got #{code}" unless code == 413
code, = send_request(fixtures.first)
abort "expected replay refusal, got #{code}" unless code == 401
puts "PASS: three exact signed targets, exact UTF-8 bytes, 5 repeated singleton refusals, 413 bounded admission and 401 replay refusal"
