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
