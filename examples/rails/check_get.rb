# frozen_string_literal: true

require_relative "fixture"
require_relative "endpoint"

include RailsFixture
check_install
provider = OpenSSL::PKey.generate_key("ED25519")
buyer = signer(provider)
viewer = signer(provider, SignedRequestsDemo::OTHER_AGENT)
dispatches = 0
app = lambda do |env|
  dispatches += 1
  Rails.application.call(env)
end
endpoint = QuoteEndpoint.new(build_verifier(provider), app: app)

serve(endpoint, "rails-get") do |port, cert|
  path = QuoteEndpoint::PATH
  [path, "#{path}?", "#{path}?tag=%e8%8C%B6&quantity=3&tag=tea"].each do |target|
    response = send_signed(buyer, port, cert, method: "GET", target: target)
    total = target.include?("quantity") ? 1500 : 500
    expected = { "target" => target, "total_jpy" => total }
    raise "wrong quote or target" unless response.code == "200" && JSON.parse(response.body) == expected
  end
  puts "PASS Rails GET 200: absent, empty, repeated and escaped query preserved"

  denied = send_signed(viewer, port, cert, method: "GET", target: path)
  raise "policy" unless denied.code == "403" && denied["signature-error"].nil?
  raise "unexpected dispatch count" unless dispatches == 4
  puts "PASS Rails 403: verified viewer has no quote permission"

  unsigned = transmit(port, cert, method: "GET", target: path)
  raise "challenge" unless unsigned.code == "401" && unsigned["aauth-requirement"] == "requirement=agent-token"
  other = signer(OpenSSL::PKey.generate_key("ED25519"))
  invalid = send_signed(other, port, cert, method: "GET", target: path)
  raise "wrong fixture provider" unless invalid.code == "401" && invalid["signature-error"]
  post = send_signed(buyer, port, cert, method: "POST", target: path, body: "{}")
  raise "GET-only route" unless post.code == "405"
  raise "unverified dispatch" unless dispatches == 4
  outage = AAuth::Verifier.new(
    trusted_issuers: [SignedRequestsDemo::ISSUER],
    transport: ->(_url) { raise AAuth::IssuerKeys::Unavailable }
  )
  request = buyer.sign_request(method: "GET", target: path)
  frame = { "method" => "GET", "target" => path, "body" => "",
            "headers" => request.headers.merge("host" => request.authority) }
  failure = QuoteEndpoint.new(outage, app: app).call(frame)
  raise "key lookup failure" unless failure[:status] == 503 && dispatches == 4
  puts "PASS endpoint 503: synthetic discovery outage stops before Rails"
  puts "PASS HTTPS 401, 401, 405: challenge, wrong provider signature and POST stop before Rails"
end
