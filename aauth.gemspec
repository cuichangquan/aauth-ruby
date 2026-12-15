# frozen_string_literal: true

require_relative "lib/aauth/version"

Gem::Specification.new do |spec|
  spec.name = "aauth"
  spec.version = AAuth::VERSION
  spec.authors = ["ChangQuan Cui"]
  spec.summary = "Sign and verify AAuth agent requests in Ruby"
  spec.description = "An independent Ruby SDK for Ed25519 Agent Identity, Resource-Managed, Person Identity and PS/AS Authorization profiles under AAuth draft 00."
  spec.homepage = "https://github.com/cuichangquan/aauth-ruby"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.4", "< 4.1"
  spec.required_rubygems_version = ">= 3.5.3"
  spec.files = Dir.glob("lib/**/*.rb").sort + %w[
    README.md README.ja.md LICENSE CHANGELOG.md docs/POST_INTEGRATION.md docs/SIGNING.md
    docs/RESOURCE_MANAGED_ACCESS.md docs/V0_5_0_RESOURCE_MANAGED_ACCESS.md
    docs/PERSON_IDENTITY_ACCESS.md docs/V0_6_0_PERSON_IDENTITY_ACCESS.md
    docs/PS_AUTHORIZATION_ACCESS.md docs/PS_AUTHORIZATION_DESIGN.md
    docs/FEDERATED_AUTHORIZATION_ACCESS.md docs/FEDERATED_AUTHORIZATION_DESIGN.md
    docs/FEDERATED_DEFERRED_DELIVERY_DESIGN.md
    examples/federated_authorization/Dockerfile examples/federated_authorization/README.md
    examples/federated_authorization/check.rb examples/federated_authorization/local_tls.rb
    docs/V0_6_0_PERSON_IDENTITY_REVIEW.md docs/V0_6_0_PERSON_IDENTITY_FOUNDATION.md
    examples/price_lookup/demo.rb examples/post_wire/demo.rb examples/signed_requests/README.md
    examples/signed_requests/run.rb examples/signed_requests/ingress.cjs
    examples/post_replay_store/postgres_store.rb
    examples/rails/Dockerfile examples/rails/Dockerfile.dockerignore examples/rails/README.md
    examples/rails/compose.yml examples/rails/post.yml examples/rails/run.sh examples/rails/check_fields.cjs
    examples/rails/application.rb examples/rails/database.rb examples/rails/fixture.rb
    examples/rails/endpoint.rb examples/rails/post_endpoint.rb examples/rails/task_endpoint.rb
    examples/rails/check_get.rb examples/rails/check_post.rb examples/rails/check_a2a.rb
    examples/resource_managed_rails/Dockerfile examples/resource_managed_rails/Dockerfile.dockerignore
    examples/resource_managed_rails/README.md examples/resource_managed_rails/application.rb
    examples/resource_managed_rails/check.rb examples/resource_managed_rails/check_state.rb
    examples/resource_managed_rails/ingress.cjs examples/resource_managed_rails/state.rb
    examples/person_identity_rails/Dockerfile examples/person_identity_rails/Dockerfile.dockerignore
    examples/person_identity_rails/README.md examples/person_identity_rails/application.rb
    examples/person_identity_rails/check.rb examples/person_identity_rails/ingress.cjs
    examples/ps_authorization_rails/Dockerfile examples/ps_authorization_rails/Dockerfile.dockerignore
    examples/ps_authorization_rails/README.md examples/ps_authorization_rails/check.rb
    examples/ps_authorization_rails/application.rb examples/ps_authorization_rails/ingress.cjs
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
