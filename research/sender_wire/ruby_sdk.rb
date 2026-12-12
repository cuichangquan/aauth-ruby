# frozen_string_literal: true

require "aauth"

# Verify what each harness process actually loaded, not just what was installed.
mode = ENV.fetch("AAUTH_INTEROP_MODE", "source")
repo = File.realpath(File.join(__dir__, "../.."))
spec = Gem.loaded_specs["aauth"]
expected =
  case mode
  when "source"
    abort "source mode unexpectedly activated an installed aauth Gem" if spec && File.realpath(spec.full_gem_path) != repo
    File.join(repo, "lib", "aauth.rb")
  when "installed"
    version = ENV.fetch("AAUTH_EXPECTED_VERSION")
    home = File.realpath(ENV.fetch("GEM_HOME"))
    expected_spec = File.join(home, "specifications", "aauth-#{version}.gemspec")
    expected_root = File.join(home, "gems", "aauth-#{version}")
    abort "aauth #{version} not loaded from the isolated installation" unless
      spec && spec.version.to_s == version && File.realpath(spec.loaded_from) == expected_spec &&
      File.realpath(spec.full_gem_path) == expected_root
    File.join(expected_root, "lib", "aauth.rb")
  else
    abort "unknown interop mode"
  end

loaded = $LOADED_FEATURES.filter_map do |path|
  File.realpath(path) if File.basename(path) == "aauth.rb"
end
abort "aauth SDK loaded from an unexpected path" unless loaded == [File.realpath(expected)]
abort "aauth SDK loaded an unexpected version" if spec && AAuth::VERSION != spec.version.to_s
warn "aauth #{AAuth::VERSION} (#{mode}) from #{loaded.fetch(0)}"
