# frozen_string_literal: true

require "pg"
require_relative "../../lib/aauth"
require_relative "../../test/support/post_fixture"

# Isolated reference probe only, not a production adapter. Dedicated fresh
# autocommit connections; no retries, cleanup, or uncommitted success.
class DemoPostgresStore
  SQL = <<~SQL
    WITH eligible AS (
      SELECT $2::bigint > EXTRACT(EPOCH FROM statement_timestamp()) AS ok
    ), claimed AS (
      INSERT INTO aauth_test_replay (claim_key, expires_at)
      SELECT $1, $2::bigint FROM eligible WHERE ok
      ON CONFLICT (claim_key) DO NOTHING
      RETURNING claim_key
    )
    SELECT CASE WHEN EXISTS (SELECT 1 FROM claimed) THEN 'accepted'
                WHEN (SELECT ok FROM eligible) THEN 'duplicate'
                ELSE 'unavailable' END AS verdict
  SQL

  def initialize(connection) = @connection = connection

  def claim(key:, expires_at:)
    return :unavailable unless @connection.transaction_status == PG::PQTRANS_IDLE

    result = @connection.exec_params(SQL, [key, expires_at])
    return :unavailable unless @connection.transaction_status == PG::PQTRANS_IDLE

    {"accepted" => :accepted, "duplicate" => :duplicate}.fetch(result.getvalue(0, 0), :unavailable)
  rescue PG::Error
    :unavailable
  end
end

class Probe
  include PostFixture

  def run
    unless ENV.values_at("PGHOST", "PGDATABASE", "PGUSER") == %w[database replay_test replay_test]
      abort "run only inside the disposable replay Compose project"
    end

    setup
    @now = Time.now.to_i
    request = signed(created: @now, issued_at: @now, token_expires: @now + 120)
    PG.connect do |db|
      db.exec("CREATE TABLE aauth_test_replay (claim_key text PRIMARY KEY, expires_at bigint NOT NULL)")
    end

    ready_r, ready_w = IO.pipe
    go_r, go_w = IO.pipe
    workers = 2.times.map do
      fork do
        ready_r.close
        go_w.close
        PG.connect do |connection|
          ready_w.write(".")
          go_r.read(1)
          exit!(verify(request, connection) == :accepted ? 0 : 2)
        end
      end
    end
    ready_w.close
    go_r.close
    abort "worker did not connect" unless ready_r.read(2) == ".."
    go_w.write("..")
    go_w.close
    statuses = workers.map { |pid| Process.wait2(pid).last.exitstatus }
    abort "expected one acceptance and one duplicate" unless statuses.sort == [0, 2]

    PG.connect do |db|
      abort "reservation not persisted" unless db.exec("SELECT COUNT(*) FROM aauth_test_replay").getvalue(0, 0) == "1"
      abort "reconnect did not reject duplicate" unless verify(request, db) == :duplicate
    end
    puts "PASS: two verifier processes, one accepted, one duplicate; reconnect preserves denial"
  end

  def verify(request, connection)
    profile = AAuth::PostProfile.new(replay_store: DemoPostgresStore.new(connection),
                                     replay_namespace: "isolated-post-replay-v1")
    result = verifier(post: profile).verify_post_request(**request)
    unless result.success?
      abort "unexpected rejection: #{result.error}" unless result.error == :replay_detected
      :duplicate
    else
      abort "invalid internal admission" unless result.agent_id == AGENT_ID && result.verified_body == request.fetch(:body).b
      :accepted
    end
  end
end

Probe.new.run
