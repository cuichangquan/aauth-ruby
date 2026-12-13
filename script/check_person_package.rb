# frozen_string_literal: true

require "rubygems/package"
require "tmpdir"

abort "usage: check_person_package.rb GEM" unless ARGV.length == 1
archive = Gem::Package.new(ARGV.first)
archive.verify
abort "wrong Gem name" unless archive.spec.name == "aauth"
abort "unexpected dependencies" unless archive.spec.runtime_dependencies.map(&:name).sort == %w[base64 fast-sfv]
required = %w[
  docs/PERSON_IDENTITY_ACCESS.md
  lib/aauth/person_identity/agent.rb
  lib/aauth/person_identity/resource.rb
  examples/person_identity_rails/Dockerfile.dockerignore
] + Dir["lib/aauth/person_identity/**/*.rb"] + Dir["examples/person_identity_rails/*"].reject { |file| File.directory?(file) }
abort "missing demo manifest" unless required.include?("examples/person_identity_rails/Dockerfile")
Dir.mktmpdir("aauth-person-package") do |tmp|
  archive.extract_files(tmp)
  required.uniq.each do |path|
    abort "packaged file missing or not byte-identical: #{path}" unless
      archive.spec.files.include?(path) && File.binread(File.join(tmp, path)) == File.binread(path)
  end
end
puts "PASS installed Gem manifest and existing runtime dependencies"
