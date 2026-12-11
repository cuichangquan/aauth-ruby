# frozen_string_literal: true

require_relative "../../lib/aauth"
require_relative "../../test/support/post_fixture"

class FixtureSet
  include PostFixture

  def run
    setup
    body = "{ \"tea\": \"玉露\", \"quantity\": 3 }\n"
    cases = [
      signed(target: "/orders/%E8%8C%B6?tag=z&tag=%e8%8c%b6", body: body, nonce: "ordinary-query"),
      signed(target: "/orders?", body: body, nonce: "empty-query"),
      signed(target: "/orders", body: body, nonce: "absent-query")
    ]
    File.write("/tmp/fixture-jwk.json", JSON.generate(jwk(@provider, "provider")))
    File.write("/tmp/fixture-requests.json", JSON.generate(cases))
  end
end

FixtureSet.new.run
