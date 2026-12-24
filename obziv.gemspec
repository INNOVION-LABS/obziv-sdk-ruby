Gem::Specification.new do |spec|
  spec.name          = "obziv"
  spec.version       = "0.1.1"
  spec.authors       = ["Obziv"]
  spec.email         = ["dev@obziv.com"]
  spec.summary       = "Official Ruby & Rails SDK for Obziv observability, distributed tracing, and AI monitoring"
  spec.homepage      = "https://docs.obziv.com/sdks/ruby"
  spec.license       = "MIT"
  spec.required_ruby_version = ">= 3.0"
  spec.metadata      = {
    "homepage_uri" => "https://obziv.com",
    "source_code_uri" => "https://github.com/INNOVION-LABS/obziv-sdk-ruby",
    "documentation_uri" => "https://docs.obziv.com/sdks/ruby",
    "bug_tracker_uri" => "https://github.com/INNOVION-LABS/obziv-sdk-ruby/issues"
  }
  spec.files         = Dir["lib/**/*.rb", "README.md", "LICENSE"]
  spec.require_paths = ["lib"]
end
