# frozen_string_literal: true

# Offline test-only signer and issuer.
module PostFixture
  ISSUER = "https://provider.example"
  AGENT_ID = "aauth:Tea@provider.example"
  NOW = 1_800_000_000
  BODY = %({"tea":"玉露","quantity":3}\n)
  BASE_COMPONENTS = %w[@method @authority @path signature-key content-digest content-type].freeze

  def setup
    @provider = OpenSSL::PKey.generate_key("ED25519")
    @agent = OpenSSL::PKey.generate_key("ED25519")
    @now = NOW
    @calls = []
    @verifier = verifier
  end

  def verifier(**options)
    AAuth::Verifier.new(trusted_issuers: [ISSUER], clock: -> { @now }, transport: method(:fetch), **options)
  end

  def fetch(url)
    @calls << url
    case url
    when "#{ISSUER}/.well-known/aauth-agent.json"
      JSON.generate("issuer" => ISSUER, "jwks_uri" => "#{ISSUER}/keys")
    when "#{ISSUER}/keys"
      JSON.generate("keys" => [jwk(@provider, "provider")])
    else
      flunk("unexpected issuer IO")
    end
  end

  def b64url(bytes) = Base64.urlsafe_encode64(bytes, padding: false)

  def jwk(key, kid)
    raw = OpenSSL::ASN1.decode(key.public_to_der).value.fetch(1).value
    {"kty" => "OKP", "crv" => "Ed25519", "alg" => "Ed25519", "x" => b64url(raw), "kid" => kid}
  end

  # Offline synthetic issuer and signer exercising ordinary standards-shaped POSTs.
  def signed(target: "/orders?tag=one&tag=%E8%8C%B6", body: BODY, media_type: "Application/JSON",
             components: nil, signer: @agent, created: NOW, nonce: nil, token_expires: NOW + 300, issued_at: NOW)
    protected_header = b64url(JSON.generate("alg" => "Ed25519", "kid" => "provider", "typ" => "aa-agent+jwt"))
    claims = b64url(JSON.generate("iss" => ISSUER, "sub" => AGENT_ID, "jti" => "test-token",
                                  "iat" => issued_at, "exp" => token_expires, "dwk" => "aauth-agent.json",
                                  "cnf" => {"jwk" => jwk(@agent, "agent")}))
    token_input = "#{protected_header}.#{claims}"
    compact = "#{token_input}.#{b64url(@provider.sign(nil, token_input))}"
    path, delimiter, query = target.partition("?")
    components ||= delimiter.empty? ? BASE_COMPONENTS : BASE_COMPONENTS + ["@query"]
    digest = Base64.strict_encode64(OpenSSL::Digest::SHA256.digest(body.b))
    values = {"@method" => "POST", "@authority" => "shop.example", "@path" => path, "@query" => "?#{query}",
              "signature-key" => "sig=jwt;jwt=\"#{compact}\"", "content-type" => media_type,
              "content-digest" => "sha-256=:#{digest}:"}
    items = components.map(&:inspect)
    params = "(#{items.join(' ')});created=#{created};keyid=\"agent\""
    params += ";nonce=#{nonce.inspect}" if nonce
    base = components.map { |name| "#{name.inspect}: #{values.fetch(name)}" }
    base << "\"@signature-params\": #{params}"
    signature = Base64.strict_encode64(signer.sign(nil, base.join("\n")))
    {
      method: "POST", authority: "shop.example", target: target, body: body,
      headers: {"Signature-Key" => values.fetch("signature-key"), "Signature-Input" => "sig=#{params}",
                "Signature" => "sig=:#{signature}:", "Content-Type" => " \t#{media_type}\t",
                "Content-Digest" => " \t#{values.fetch('content-digest')} "}
    }
  end

end
