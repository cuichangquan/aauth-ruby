# frozen_string_literal: true

gem "json", "2.19.9"
require_relative "fixture"
require_relative "post_endpoint"
require_relative "database"

include RailsFixture
include FixtureDatabase
check_install
prepare_database

provider = OpenSSL::PKey.generate_key("ED25519")
buyer = signer(provider)
viewer = signer(provider, SignedRequestsDemo::OTHER_AGENT)
body = "{ \"quantity\": 3, \"name\": \"茶\" }\n"
path = QuoteEndpoint::PATH
sample = buyer.sign_request(method: "POST", target: path, body: body)
frame = { "method" => sample.method, "target" => sample.target,
          "headers" => sample.headers.merge("host" => sample.authority),
          "body" => Base64.strict_encode64(sample.body) }
expected = { "total_jpy" => 1500, "sha256" => OpenSSL::Digest::SHA256.hexdigest(body) }
dispatches = 0
app = lambda do |env|
  dispatches += 1
  Rails.application.call(env)
end

# Synchronize two independent Ruby processes with their own database sessions.
# Fork before starting the HTTPS worker and before opening either connection.
ready_r, ready_w = IO.pipe
go_r, go_w = IO.pipe
workers = 2.times.map do
  fork do
    ready_r.close
    go_w.close
    PG.connect do |db|
      endpoint = PostEndpoint.new(post_verifier(provider, db), app: app)
      ready_w.write(".")
      go_r.read(1)
      response = endpoint.call(frame)
      case response.fetch(:status)
      when 200
        raise "unexpected quote" unless dispatches == 1 && response[:body] == expected
        exit! 0
      when 401
        raise "unexpected replay" unless dispatches.zero? && response.dig(:headers, "Signature-Error") == "error=invalid_signature"
        exit! 2
      else
        raise "unexpected status"
      end
    end
  end
end
ready_w.close
go_r.close
Timeout.timeout(15) do
  raise "worker did not connect" unless ready_r.read(2) == ".."
  go_w.write("..")
  go_w.close
  results = workers.map { |pid| Process.wait2(pid).last.exitstatus }
  raise "expected one quote and one duplicate" unless results.sort == [0, 2]
end
ready_r.close
puts "PASS two Rails workers: exactly one quote dispatched"

PG.connect do |db|
  endpoint = PostEndpoint.new(post_verifier(provider, db), app: app)
  raise "lost reservation" unless endpoint.call(frame)[:status] == 401 && dispatches.zero?
  puts "PASS reconnect: reservation retained"

  serve(endpoint, "rails-post") do |port, cert|
    request = buyer.sign_request(method: "POST", target: "#{path}?", body: body)
    args = { method: request.method, target: request.target, headers: request.headers, body: request.body }
    accepted = transmit(port, cert, **args)
    raise "wrong quote" unless accepted.code == "200" && JSON.parse(accepted.body) == expected
    duplicate = transmit(port, cert, **args)
    raise "duplicate" unless duplicate.code == "401" && dispatches == 1
    forbidden = send_signed(viewer, port, cert, method: "POST", target: path, body: body)
    raise "policy" unless forbidden.code == "403" && forbidden["signature-error"].nil?
    puts "PASS Rails POST 200, 401, 403: exact verified UTF-8 bytes, duplicate and viewer"

    ['{"quantity":0}', '{"quantity":1,"quantity":2}'].each do |bad_quote|
      bad = send_signed(buyer, port, cert, method: "POST", target: path, body: bad_quote)
      raise "bad quote" unless bad.code == "400"
    end
    puts "PASS Rails POST 400: quantity range and duplicate JSON keys"
  end
end

closed = PG.connect
closed.close
endpoint = PostEndpoint.new(post_verifier(provider, closed), app: app)
before = dispatches
raise "store failure" unless endpoint.call(frame)[:status] == 503 && dispatches == before
puts "PASS endpoint 503: unavailable store stops before Rails"
