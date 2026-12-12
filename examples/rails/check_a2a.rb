# frozen_string_literal: true

gem "json", "2.19.9"
require_relative "fixture"
require_relative "task_endpoint"
require_relative "database"

include RailsFixture
include FixtureDatabase
check_install
prepare_database
puts "a2a-rails #{Gem.loaded_specs.fetch('a2a-rails').version} / agent2agent #{Gem.loaded_specs.fetch('agent2agent').version}"

def message(id, text, task_id = nil)
  value = { messageId: id, role: "ROLE_USER", parts: [{ text: text }] }
  value[:taskId] = task_id if task_id
  { message: value }
end

def rpc_frame(sender, id, method, params)
  bytes = JSON.generate(jsonrpc: "2.0", id: id, method: method, params: params)
  signed = sender.sign_request(method: "POST", target: "/a2a", body: bytes)
  { method: signed.method, target: signed.target, body: signed.body,
    headers: signed.headers.merge("a2a-version" => TaskEndpoint::VERSION) }
end

def rpc_response(port, cert, frame)
  response = transmit(port, cert, **frame)
  raise "unexpected transport response" unless response.code == "200" && response["a2a-version"] == "1.0"

  JSON.parse(response.body)
end

provider = OpenSSL::PKey.generate_key("ED25519")
buyer = signer(provider)
viewer = signer(provider, SignedRequestsDemo::OTHER_AGENT)
calls = 0
runtime = lambda do |**options|
  calls += 1
  A2A::Rails.runtime.call(**options)
end

PG.connect do |db|
  verifier = post_verifier(provider, db, namespace: "rails-a2a-v1")
  serve(TaskEndpoint.new(verifier, app: runtime), "rails-a2a") do |port, cert|
    start = rpc_frame(buyer, "1", "SendMessage", message("m1", "tea"))
    unsigned = start.merge(headers: { "a2a-version" => "1.0", "content-type" => "application/json" })
    raise "challenge" unless transmit(port, cert, **unsigned).code == "401" && calls.zero?

    task = rpc_response(port, cert, start).fetch("result").fetch("task")
    task_id = task.fetch("id")
    context_id = task.fetch("contextId")
    raise "expected question" unless task.dig("status", "state") == "TASK_STATE_INPUT_REQUIRED"
    puts "PASS signed SendMessage: input required"
    raise "replay" unless transmit(port, cert, **start).code == "401" && calls == 1
    puts "PASS unsigned and repeated HTTP requests stop before A2A dispatch"

    foreign = rpc_frame(viewer, "2", "GetTask", { id: task_id })
    refused = rpc_response(port, cert, foreign)
    raise "Task owner" unless refused.dig("error", "code") == -32_001 && !refused.key?("result")
    puts "PASS Task ownership: a second verified principal cannot retrieve the Task"

    reply = rpc_frame(buyer, "3", "SendMessage", message("m2", "3", task_id))
    finished = rpc_response(port, cert, reply).fetch("result").fetch("task")
    raise "continuation" unless finished.values_at("id", "contextId") == [task_id, context_id]
    raise "expected completion" unless finished.dig("status", "state") == "TASK_STATE_COMPLETED"
    raise "wrong quote" unless finished.dig("artifacts", 0, "parts", 0, "text") == "1500 JPY"

    lookup = rpc_frame(buyer, "4", "GetTask", { id: task_id })
    stored = rpc_response(port, cert, lookup).fetch("result")
    raise "GetTask" unless stored.values_at("id", "contextId", "status", "artifacts") ==
                           finished.values_at("id", "contextId", "status", "artifacts")
    raise "unexpected dispatch count" unless calls == 4
    puts "PASS signed continuation and GetTask: same Task, same context, completed quote of 1500 JPY"
  end
end
