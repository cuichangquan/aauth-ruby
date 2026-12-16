# frozen_string_literal: true

require "rubygems/package"
require "tmpdir"

abort "usage: ruby script/check_candidate.rb FILE CANDIDATE_VERSION PUBLISHED_VERSION" unless ARGV.length == 3
file, candidate, published = ARGV
abort "expected version numbers" unless [candidate, published].all? { |v| /\A\d+\.\d+\.\d+\z/.match?(v) }
abort "candidate must be newer than the published pin" unless Gem::Version.new(candidate) > Gem::Version.new(published)

package = Gem::Package.new(file)
package.verify
abort "package name or version mismatch" unless package.spec.name == "aauth" && package.spec.version.to_s == candidate

Dir.mktmpdir("aauth-package-check") do |dir|
  package.extract_files(dir)
  read = ->(relative) { File.read(File.join(dir, relative), encoding: "UTF-8") }
  %w[examples/rails/run.sh examples/rails/check_get.rb examples/rails/check_post.rb
     examples/rails/check_a2a.rb examples/signed_requests/run.rb
     examples/signed_requests/ingress.cjs examples/post_replay_store/postgres_store.rb
     docs/RESOURCE_MANAGED_ACCESS.md docs/V0_5_0_RESOURCE_MANAGED_ACCESS.md
     examples/resource_managed_rails/Dockerfile examples/resource_managed_rails/Dockerfile.dockerignore
     examples/resource_managed_rails/README.md examples/resource_managed_rails/application.rb
     examples/resource_managed_rails/check.rb examples/resource_managed_rails/check_state.rb
     examples/resource_managed_rails/ingress.cjs examples/resource_managed_rails/state.rb].each do |path|
    abort "packaged example mismatch: #{path}" unless read.call(path) == File.read(path, encoding: "UTF-8")
  end
  if Gem::Version.new(candidate) >= Gem::Version.new("0.7.0")
    %w[lib/aauth/ps_authorization/agent.rb lib/aauth/ps_authorization/resource.rb
       lib/aauth/ps_authorization/held.rb lib/aauth/ps_authorization/token.rb
       docs/PS_AUTHORIZATION_ACCESS.md docs/PS_AUTHORIZATION_DESIGN.md
       examples/ps_authorization_rails/Dockerfile examples/ps_authorization_rails/Dockerfile.dockerignore
       examples/ps_authorization_rails/README.md examples/ps_authorization_rails/application.rb
       examples/ps_authorization_rails/check.rb examples/ps_authorization_rails/ingress.cjs].each do |path|
      abort "packaged PS Authorization content mismatch: #{path}" unless read.call(path) == File.read(path, encoding: "UTF-8")
    end
  end
  if Gem::Version.new(candidate) >= Gem::Version.new("0.8.0")
    federation = Dir.glob("lib/aauth/federated_authorization/*.rb") + %w[
      docs/FEDERATED_AUTHORIZATION_ACCESS.md docs/FEDERATED_AUTHORIZATION_DESIGN.md
      examples/federated_authorization/Dockerfile examples/federated_authorization/README.md
      examples/federated_authorization/check.rb examples/federated_authorization/local_tls.rb
    ]
    if Gem::Version.new(candidate) >= Gem::Version.new("0.9.0")
      federation << "docs/FEDERATED_DEFERRED_DELIVERY_DESIGN.md"
    end
    federation.each do |path|
      abort "packaged federation content mismatch: #{path}" unless read.call(path) == File.read(path, encoding: "UTF-8")
    end
    dependencies = package.spec.runtime_dependencies.map { |d| [d.name, d.requirement.to_s] }.sort
    abort "unexpected runtime dependencies" unless dependencies == [["base64", "~> 0.3.0"], ["fast-sfv", "~> 0.2.1"]]
  end
  version_source = read.call("lib/aauth/version.rb")
  abort "source version mismatch" unless version_source.include?("VERSION = \"#{candidate}\"")
  changelog = read.call("CHANGELOG.md")
  abort "missing candidate changelog heading" unless changelog.lines.find { |line| line.start_with?("## ") }&.chomp ==
                                                    "## #{candidate} (unreleased)"
  {"README.md" => "Release status:", "README.ja.md" => "公開状況："}.each do |name, marker|
    doc = read.call(name)
    status = doc.split("\n\n").find { |block| block.include?(marker) }
    abort "#{name}: release status missing or out of date" unless status&.include?("v#{candidate}") &&
      status.include?("v#{published}")
    abort "#{name}: wrong public pin" unless doc.include?("gem \"aauth\", \"= #{published}\"") &&
      doc.include?("https://rubygems.org/gems/aauth/versions/#{published}")
  end
  abort "packaged POST guide has stale availability" unless read.call("docs/POST_INTEGRATION.md").include?("since v0.2.0")
  abort "packaged example is missing the signing API reference" unless
    read.call("examples/price_lookup/demo.rb").include?("public AAuth::Signer API")
end

puts "PASS packaged version #{candidate}, unreleased changelog, bilingual README status and public pin #{published}"
