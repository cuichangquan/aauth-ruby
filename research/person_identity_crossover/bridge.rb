# frozen_string_literal: true

require "aauth"
require "aauth/person_identity/resource"
require "aauth/person_identity/agent"
require "base64"
require "json"
require "openssl"
require "uri"

# Synthetic in-process bridge. There are no network calls from this process.
# The Go parent supplies this trusted adapter for its own logical transport.
module Peer
  RESOURCE = "https://resource.example"
  PS = "https://person.example"
  AP = "https://agents.example"
  MAX_LINE = 1 << 20

  def self.read_line
    line = $stdin.gets(MAX_LINE + 1)
    return unless line
    raise "oversize message" unless line.end_with?("\n") && line.bytesize <= MAX_LINE

    JSON.parse(line)
  end

  def self.write(message)
    $stdout.puts(JSON.generate(message))
    $stdout.flush
  end

  def self.decode(value)
    Base64.strict_decode64(value) if value
  end

  def self.encode(value)
    Base64.strict_encode64(value) if value
  end

  def self.request(url:, method: "GET", headers: {}, body: nil)
    write(operation: "request", url:, method:, headers:, body: encode(body))
    result = read_line
    raise "transport association failed" unless result.fetch("operation") == "response" && result.fetch("url") == url
    result
  end

  def self.fetch_json(url)
    result = request(url:)
    raise "unexpected discovery status" unless result.fetch("status") == 200
    decode(result.fetch("body"))
  end

  # One short-lived single-process smoke; not an application replay store.
  class Replay
    def initialize
      @seen = {}
      @lock = Mutex.new
    end

    def claim(key:, expires_at:)
      @lock.synchronize do
        return :duplicate if @seen.key?(key)
        @seen[key] = expires_at
        :accepted
      end
    end
  end
end

begin
  while (input = Peer.read_line)
    operation = input.fetch("operation")
    output = case operation
    when "setup"
      # Snapshot the setup timestamp, not the reassigned loop variable.
      setup_time = input.fetch("now")
      clock = -> { setup_time }
      resource = AAuth::PersonIdentity::Resource.new(
        resource_id: Peer::RESOURCE, request_origin: Peer::RESOURCE,
        trusted_person_servers: [Peer::PS], revocation: ->(*) { :active },
        post: AAuth::PostProfile.new(replay_store: Peer::Replay.new, replay_namespace: "person-wire-test"),
        transport: Peer.method(:fetch_json), clock:
      )
      agent = AAuth::PersonIdentity::Agent.new(
        person_server: Peer::PS, private_key: OpenSSL::PKey.read(input.fetch("key_pem")),
        agent_token: input.fetch("token"), trusted_agent_providers: [Peer::AP],
        resources: { Peer::RESOURCE => Peer::RESOURCE }, transport: Peer.method(:fetch_json), clock:
      )
      {}
    when "verify"
      url = URI.parse(input.fetch("url"))
      result = resource.verify_request(method: input.fetch("method"), authority: url.host,
                                       target: url.request_uri, headers: input.fetch("headers"),
                                       body: Peer.decode(input["body"]))
      raise "Ruby Resource rejected synthetic proof: #{result.error}" unless result.success?
      { issuer: result.identity.issuer, subject: result.identity.subject, body: Peer.encode(result.verified_body) }
    when "acquire"
      exchange = agent.begin_acquisition(resource_id: Peer::RESOURCE)
      signed = exchange.request
      origin = "https://#{signed.authority}"
      reply = Peer.request(url: origin + signed.target, method: signed.method,
                           headers: signed.headers, body: signed.body)
      response = AAuth::PersonIdentity::Agent::Response.new(
        request: signed, origin:, status: reply.fetch("status"), headers: reply.fetch("headers"),
        body: Peer.decode(reply.fetch("body"))
      )
      step = exchange.receive(response:)
      credential = step.credential
      raise "Ruby Agent did not acquire synthetic Person Token: #{step.state}" unless credential
      {}
    when "sign"
      url = URI.parse(input.fetch("url"))
      signed = agent.sign_request(credential:, method: input.fetch("method"),
                                  target: url.request_uri, body: Peer.decode(input["body"]))
      { method: signed.method, url: "https://#{signed.authority}#{signed.target}",
        headers: signed.headers, body: Peer.encode(signed.body) }
    else
      raise "unexpected bridge operation"
    end
    Peer.write(output.merge(operation: "result"))
  end
rescue AAuth::PersonIdentity::Agent::Error => error
  warn "Ruby Agent rejected synthetic exchange: #{error.code}"
  exit 1
end
