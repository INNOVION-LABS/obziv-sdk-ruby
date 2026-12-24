<p align="center">
  <a href="https://obziv.com">
    <img src="https://raw.githubusercontent.com/INNOVION-LABS/obziv-sdk-ruby/main/.github/assets/banner.svg" alt="Obziv Ruby SDK" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/INNOVION-LABS/obziv-sdk-ruby/releases"><img src="https://img.shields.io/github/v/release/INNOVION-LABS/obziv-sdk-ruby?style=flat-square&color=D8CBB3&labelColor=1E1E1C" alt="Release" /></a>
  <a href="https://github.com/INNOVION-LABS/obziv-sdk-ruby/actions/workflows/publish.yml"><img src="https://img.shields.io/github/actions/workflow/status/INNOVION-LABS/obziv-sdk-ruby/publish.yml?style=flat-square&label=CI&labelColor=1E1E1C" alt="CI" /></a>
  <a href="https://docs.obziv.com/sdks/ruby"><img src="https://img.shields.io/badge/docs-docs.obziv.com-D8CBB3?style=flat-square&labelColor=1E1E1C" alt="Docs" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-48C78E?style=flat-square&labelColor=1E1E1C" alt="MIT License" /></a>
</p>

Official zero-dependency Ruby & Rails SDK for [Obziv](https://obziv.com): Rack/Rails HTTP middleware, automatic ActiveRecord SQL instrumentation, outbound HTTP tracing, background job spans, structured logs, metrics, and local source code context (`+/-5` lines).

## Features

- **Distributed Tracing & W3C `traceparent`**: Automatic end-to-end trace propagation across HTTP servers, outbound requests, and background workers.
- **Exact Source Attribution**: Captures caller `file_path:line_number` and local source context (`+/-5` lines) on database, HTTP, and error spans so issues jump straight to the offending line.
- **Automatic PII & Secret Redaction**: Strips passwords, API keys, bearer tokens, cookies, and sensitive query parameters before leaving your service.
- **Non-Blocking Async Batching**: Bounded in-memory queue with background flushing and graceful shutdown so telemetry never slows down user requests.
- **Zero-Config Production Defaults**: Defaults to `https://ingest.obziv.com` and reads `OBZIV_API_KEY`, `OBZIV_SERVICE_NAME`, and `OBZIV_ENVIRONMENT` from environment variables.

## Prerequisites: Get Your API Key

Before installing, you need an Obziv project API key (`OBZIV_API_KEY`):

1. Create a free account at [obziv.com/register](https://obziv.com/register) (or sign in at [obziv.com/login](https://obziv.com/login)).
2. Create a project inside your workspace.
3. Open **Project -> API Keys & Ingestion** and generate an API key (`obz_live_...`).
4. Set `OBZIV_API_KEY` in your environment before starting your app.

## Installation

```ruby
# Gemfile (RubyGems)
gem "obziv"

# Or install directly from GitHub v0.1.1 release
gem "obziv", git: "https://github.com/INNOVION-LABS/obziv-sdk-ruby.git", tag: "v0.1.1"
```

## Quickstart (Rails / Rack)

```ruby
# config/initializers/obziv.rb
require "obziv"

Obziv.init(
  api_key: ENV.fetch("OBZIV_API_KEY"),
  service_name: "storefront-rails",
  environment: ENV.fetch("OBZIV_ENVIRONMENT", Rails.env)
)

# Auto-trace ActiveRecord SQL queries with file_path:line_number + source snippet
Obziv.instrument_active_record!

# config/application.rb
config.middleware.insert_before 0, Obziv::RackMiddleware
```

## Manual Spans, Jobs & Exceptions

```ruby
Obziv.trace_db("postgresql", "SELECT * FROM users WHERE id = $1") do
  User.find(user_id)
end

Obziv.trace_external("POST", "https://api.stripe.com/v1/charges") do
  Stripe::Charge.create(amount: 2000, currency: "usd")
end

Obziv.observe_job("InvoiceSyncJob", attributes: { "job.queue" => "billing" }) do
  InvoiceSync.run
end
```

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `OBZIV_API_KEY` | Yes | - | Project API key (`obz_live_...`) from your Obziv dashboard |
| `OBZIV_SERVICE_NAME` | No | App default | Logical service name displayed in Obziv |
| `OBZIV_ENVIRONMENT` | No | `production` | Environment name (`production`, `staging`, `development`) |
| `OBZIV_INGEST_URL` | No | `https://ingest.obziv.com` | Collector endpoint URL |

## Documentation & Support

- Full SDK reference: [docs.obziv.com/sdks/ruby](https://docs.obziv.com/sdks/ruby)
- Issues & feature requests: [GitHub Issues](https://github.com/INNOVION-LABS/obziv-sdk-ruby/issues)
- Security disclosures: `security@obziv.com`

## License

MIT License. See [LICENSE](LICENSE) for details.
