require_relative "lib/aliaszero/version"

Gem::Specification.new do |s|
  s.name = "aliaszero"
  s.version = AliasZero::VERSION
  s.summary = "Send contact form messages to an AliasZero relay from Ruby, Rails or any Rack app."
  s.authors = ["AliasZero contributors"]
  s.license = "MIT"
  s.required_ruby_version = ">= 3.0"
  s.files = Dir["lib/**/*.rb"] + ["README.md"]
  s.require_paths = ["lib"]
  # Standard library only: openssl, net/http, json, securerandom, base64 is not used.
end
