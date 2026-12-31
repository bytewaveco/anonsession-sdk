# frozen_string_literal: true

require_relative "lib/anonsession/version"

Gem::Specification.new do |spec|
  spec.name = "anonsession"
  spec.version = AnonSession::VERSION
  spec.authors = ["Bytewave"]
  spec.email = ["support@anonsession.com"]

  spec.summary = "Official AnonSession Ruby SDK for anonymous sessions and progressive account upgrades"
  spec.description = <<~DESC.strip
    Non-invasive anonymous sessions and progressive account upgrades for Ruby backends,
    Rails/Sinatra/Rack apps, CLIs, and autonomous agents. Verifies anonymous JWTs locally
    with zero network hops across ES256, RS256, and Post-Quantum ML-DSA-44 / ML-DSA-65,
    verifies signed webhooks, solves SHA-256 Proof-of-Work challenges, and completes all
    four atomic claim flows.
  DESC
  spec.homepage = "https://github.com/bytewaveco/anonsession-sdk"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.1"

  spec.metadata = {
    "homepage_uri" => spec.homepage,
    "source_code_uri" => "#{spec.homepage}/tree/main/sdks/ruby",
    "bug_tracker_uri" => "#{spec.homepage}/issues",
    "documentation_uri" => "https://rubydoc.info/gems/anonsession",
    "rubygems_mfa_required" => "true"
  }

  spec.files = Dir.glob("{lib}/**/*.rb") + %w[LICENSE README.md anonsession.gemspec]
  spec.require_paths = ["lib"]

  # Zero runtime gem dependencies (uses Ruby stdlib only, with core pack/unpack base64url).
end
