# frozen_string_literal: true

require "minitest/autorun"
require "stringio"
require_relative "../lib/obziv"

class ObzivRubySDKTest < Minitest::Test
  def setup
    @captured = []
    @posted = []
    @client = Obziv.init(api_key: "obz_test_ruby", service_name: "rails-api", environment: "staging", background_flush: false)
    captured = @captured
    posted = @posted
    @client.define_singleton_method(:record_span) { |span| captured << span }
    @client.define_singleton_method(:post_json) { |path, payload| posted << [path, payload] }
  end

  def test_rack_middleware_traces_http_and_nested_db_and_ignores_health
    app = lambda do |_env|
      Obziv.trace_db("postgresql", "SELECT * FROM users WHERE id = $1") { :ok }
      [200, { "Content-Type" => "application/json" }, ['{"ok":true,"token":"secret_resp_123"}']]
    end
    mw = Obziv::RackMiddleware.new(app)

    # /health skipped
    mw.call("REQUEST_METHOD" => "GET", "PATH_INFO" => "/health")
    assert_equal 0, @captured.length

    req_body = StringIO.new('{"sku":"OBZ-1","password":"super-secret-password","api_key":"sk_live_123"}')
    status, headers, = mw.call(
      "REQUEST_METHOD" => "POST",
      "PATH_INFO" => "/api/v1/orders",
      "QUERY_STRING" => "page=1&token=leak_me",
      "CONTENT_TYPE" => "application/json",
      "rack.input" => req_body,
      "HTTP_X_REAL_IP" => "10.0.0.5",
      "HTTP_X_FORWARDED_FOR" => "10.0.0.2, 159.195.42.80",
      "HTTP_USER_AGENT" => "ruby-test"
    )
    assert_equal 200, status
    assert headers["X-Trace-ID"]
    assert_equal 2, @captured.length

    db_span = @captured.find { |s| s[:kind] == "db" }
    http_span = @captured.find { |s| s[:kind] == "http" }
    assert_equal http_span[:trace_id], db_span[:trace_id]
    assert_equal http_span[:span_id], db_span[:parent_span_id]
    assert_equal "159.195.42.80", http_span[:attributes]["http.client_ip"]
    assert_includes http_span[:attributes]["http.query_string"], "REDACTED"
    refute_includes http_span[:attributes]["http.query_string"], "leak_me"
    assert_equal "***REDACTED***", http_span[:input_payload]["password"]
    assert_equal "***REDACTED***", http_span[:input_payload]["api_key"]
    assert_equal "***REDACTED***", http_span[:output_payload]["token"]
  end

  def test_observe_job_external_and_endpoints
    Obziv.observe_job("CRON sync_orders") do
      Obziv.start_span("orders.compute") do
        Obziv.trace_external("GET", "https://api.example.com/v1/orders?api_key=secret_key") { 200 }
      end
    end

    job_span = @captured.find { |s| s[:kind] == "worker" }
    inner_span = @captured.find { |s| s[:name] == "orders.compute" }
    ext_span = @captured.find { |s| s[:kind] == "external" }
    refute_nil job_span
    refute_nil inner_span
    refute_nil ext_span
    assert_equal job_span[:trace_id], ext_span[:trace_id]
    assert_equal job_span[:span_id], inner_span[:parent_span_id]
    assert_equal inner_span[:span_id], ext_span[:parent_span_id]
    refute_includes ext_span[:attributes]["http.url"], "secret_key"

    @client.record_metric("ruby.test.gauge", 42)
    @client.record_log("INFO", "hello ruby")
    @client.flush
    assert_equal "/api/v1/telemetry/metrics", @posted[0][0]
    assert_equal "/api/v1/telemetry/logs", @posted[1][0]
  end
end
