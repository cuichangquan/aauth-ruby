# frozen_string_literal: true

require "pg"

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
