# frozen_string_literal: true

require_relative "lib/aauth/version"

Gem::Specification.new do |spec|
  spec.name = "aauth"
  spec.version = AAuth::VERSION
  spec.authors = ["ChangQuan Cui"]
  spec.summary = "Sign and verify AAuth agent identity requests in Ruby"
  spec.description = "An independent, draft-00 Agent Identity Access signer and verifier for bodyless HTTPS GET and opt-in JSON POST with Ed25519."
  spec.homepage = "https://github.com/cuichangquan/aauth-ruby"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.4", "< 4.1"
  spec.required_rubygems_version = ">= 3.5.3"
  spec.files = Dir.glob("lib/**/*.rb").sort + %w[
    README.md README.ja.md LICENSE CHANGELOG.md docs/POST_INTEGRATION.md docs/SIGNING.md
    examples/price_lookup/demo.rb examples/post_wire/demo.rb examples/signed_requests/README.md
    examples/signed_requests/run.rb examples/signed_requests/ingress.cjs
    examples/post_replay_store/postgres_store.rb
    examples/rails/Dockerfile examples/rails/Dockerfile.dockerignore examples/rails/README.md
    examples/rails/compose.yml examples/rails/post.yml examples/rails/run.sh examples/rails/check_fields.cjs
    examples/rails/application.rb examples/rails/database.rb examples/rails/fixture.rb
    examples/rails/endpoint.rb examples/rails/post_endpoint.rb examples/rails/task_endpoint.rb
    examples/rails/check_get.rb examples/rails/check_post.rb examples/rails/check_a2a.rb
    examples/post_wire/fixtures/python_post.json examples/post_wire/fixtures/go_post.json
    examples/post_wire/fixtures/python_sdk_post.json examples/post_wire/fixtures/go_sdk_post.json
  ]
  spec.require_paths = ["lib"]
  spec.metadata = {
    "source_code_uri" => spec.homepage,
    "documentation_uri" => "#{spec.homepage}/blob/main/README.md",
    "changelog_uri" => "#{spec.homepage}/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "#{spec.homepage}/issues",
    "rubygems_mfa_required" => "true"
  }
  spec.add_dependency "fast-sfv", "~> 0.2.1"
  spec.add_dependency "base64", "~> 0.3.0"
end
