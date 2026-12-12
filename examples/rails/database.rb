# frozen_string_literal: true

require_relative "../post_replay_store/postgres_store"

module FixtureDatabase
  def prepare_database
    unless ENV.values_at("PGHOST", "PGDATABASE", "PGUSER") == %w[database replay_test replay_test]
      abort "run inside the disposable Rails Compose project"
    end

    PG.connect do |db|
      puts "PostgreSQL #{db.parameter_status('server_version')} / pg #{PG::VERSION}"
      db.exec("CREATE TABLE IF NOT EXISTS aauth_test_replay (claim_key text PRIMARY KEY, expires_at bigint NOT NULL)")
    end
  end

  def post_verifier(provider, db, namespace: "rails-quote-v1")
    profile = AAuth::PostProfile.new(replay_store: DemoPostgresStore.new(db), replay_namespace: namespace)
    build_verifier(provider, post: profile)
  end
end
