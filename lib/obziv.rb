# frozen_string_literal: true

require "json"
require "net/http"
require "securerandom"
require "uri"
require "ipaddr"
require "time"

module Obziv
  VERSION = "0.1.0"
  DEFAULT_INGEST_URL = "https://ingest.obziv.com"
  DEFAULT_IGNORE_PATHS = %w[/health /health/ /healthz /healthz/ /ready /ready/ /livez /livez/ /metrics /metrics/].freeze
  SENSITIVE_KEYS = %w[
    authorization api_key apikey token secret password passwd pwd x-api-key
    cookie set-cookie credit_card card_number cvv ssn private_key jwt session bearer pin
  ].freeze
  MAX_PAYLOAD_CAPTURE_BYTES = 8192
  MAX_BUFFERED_SPANS = 5000
  SENSITIVE_JSON_RE = /("[^"]*(?:password|passwd|pwd|secret|token|api_?key|authorization|cookie|credit_?card|card_?number|cvv|ssn|private_?key|jwt|session|bearer)[^"]*"\s*:\s*)("[^"\\]*(?:\\.[^"\\]*)*"|[^,}\]\s]+)/i
  SENSITIVE_KV_RE = /\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api_?key|authorization|cookie|credit_?card|card_?number|cvv|ssn|private_?key|jwt|session|bearer)[a-z0-9_.-]*\s*[:=]\s*)([^\s&;,"']+)/i
  SENSITIVE_BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+\/=-]{8,}/i
  CODE_CTX_SECRET_RE = /(obz_live_[A-Za-z0-9_\-]{12,}|sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._~+\/=-]{12,})/i
  @code_ctx_mutex = Mutex.new
  @code_ctx_cache = {}

  def self.extract_code_context(file_path, line_number, radius: 5)
    return nil if file_path.nil? || line_number.nil?

    target = line_number.to_i
    return nil if target < 1

    norm = file_path.to_s.tr("\\", "/")
    return nil if norm.empty? || norm.include?("/gems/") || norm.start_with?("<internal:")

    resolved = File.absolute_path?(file_path.to_s) ? file_path.to_s : File.expand_path(file_path.to_s, Dir.pwd)
    all_lines = @code_ctx_mutex.synchronize do
      if @code_ctx_cache.key?(resolved)
        @code_ctx_cache[resolved]
      else
        @code_ctx_cache.shift if @code_ctx_cache.size >= 120
        lines = File.file?(resolved) ? File.readlines(resolved, chomp: true) : nil
        @code_ctx_cache[resolved] = lines
      end
    end
    return nil if all_lines.nil? || target > all_lines.length

    start_line = [1, target - radius].max
    end_line = [all_lines.length, target + radius].min
    snippet = (start_line..end_line).map do |ln|
      text = (all_lines[ln - 1] || "").to_s
      text = "#{text[0, 240]}…" if text.length > 240
      text = text.gsub(CODE_CTX_SECRET_RE, "***REDACTED***")
      { line_number: ln, content: text, is_target: ln == target }
    end
    { start_line: start_line, end_line: end_line, target_line: target, lines: snippet }
  rescue StandardError
    nil
  end

  def self.capturable_content_type?(content_type)
    return false if content_type.nil? || content_type.to_s.strip.empty?

    ct = content_type.to_s.split(";", 2).first.to_s.strip.downcase
    %w[
      application/json
      application/problem+json
      application/vnd.api+json
      application/x-www-form-urlencoded
      application/graphql
      text/plain
    ].include?(ct) || ct.end_with?("+json")
  end

  def self.sensitive_key?(key)
    kl = key.to_s.downcase
    SENSITIVE_KEYS.any? { |sk| kl.include?(sk) }
  end

  def self.redact_text(str)
    str.to_s
       .gsub(SENSITIVE_JSON_RE, '\1"***REDACTED***"')
       .gsub(SENSITIVE_KV_RE, '\1***REDACTED***')
       .gsub(SENSITIVE_BEARER_RE, "Bearer ***REDACTED***")
  end

  def self.sanitize_query_string(raw_qs)
    qs = raw_qs.to_s.strip
    return "" if qs.empty?

    pairs = URI.decode_www_form(qs).map do |k, v|
      [k, sensitive_key?(k) ? "***REDACTED***" : v]
    end
    URI.encode_www_form(pairs)
  rescue StandardError
    redact_text(qs)
  end

  def self.sanitize_url(raw_url)
    url = raw_url.to_s.strip
    return "" if url.empty?

    parsed = URI.parse(url)
    parsed.userinfo = nil if parsed.respond_to?(:userinfo=)
    parsed.fragment = nil if parsed.respond_to?(:fragment=)
    parsed.query = sanitize_query_string(parsed.query) if parsed.query && !parsed.query.empty?
    parsed.to_s
  rescue StandardError
    redact_text(url)
  end

  def self.extract_json_error(raw)
    return nil if raw.nil?

    trimmed = raw.to_s.strip
    return nil if trimmed.empty?

    parsed = JSON.parse(trimmed)
    return nil unless parsed.is_a?(Hash)

    %w[error message detail].each do |k|
      val = parsed[k]
      return val.to_s.strip[0, 400] if val.is_a?(String) && !val.strip.empty?
    end
    nil
  rescue StandardError
    nil
  end

  def self.sanitize_payload(value, max_chars: 2000, depth: 0)
    return nil if value.nil?
    return "[MaxDepth]" if depth > 8

    case value
    when String
      stripped = value.strip
      return nil if stripped.empty?

      begin
        parsed = JSON.parse(stripped)
        sanitize_payload(parsed, max_chars: max_chars, depth: depth + 1)
      rescue StandardError
        if !stripped.start_with?("{", "[") && stripped.include?("=")
          begin
            pairs = URI.decode_www_form(stripped)
            unless pairs.empty?
              form_obj = {}
              pairs.first(50).each { |k, v| form_obj[k] = sensitive_key?(k) ? "***REDACTED***" : v }
              return form_obj
            end
          rescue StandardError
            # Fall through to regex redaction
          end
        end
        safe = redact_text(stripped)
        safe.length > max_chars ? "#{safe[0, max_chars]}...(truncated)" : safe
      end
    when Hash
      cleaned = {}
      value.each do |k, v|
        cleaned[k] = sensitive_key?(k) ? "***REDACTED***" : sanitize_payload(v, max_chars: max_chars, depth: depth + 1)
      end
      serialized = JSON.generate(cleaned)
      serialized.length > max_chars ? { "_truncated" => true, "preview" => redact_text(serialized[0, max_chars]) } : cleaned
    when Array
      value.first(20).map { |item| sanitize_payload(item, max_chars: max_chars, depth: depth + 1) }
    else
      value
    end
  end

  module Context
    def self.trace_id
      Thread.current[:obziv_trace_id]
    end

    def self.span_id
      Thread.current[:obziv_span_id]
    end

    def self.with_trace(trace_id, span_id)
      prev_t = Thread.current[:obziv_trace_id]
      prev_s = Thread.current[:obziv_span_id]
      Thread.current[:obziv_trace_id] = trace_id
      Thread.current[:obziv_span_id] = span_id
      yield
    ensure
      Thread.current[:obziv_trace_id] = prev_t
      Thread.current[:obziv_span_id] = prev_s
    end
  end

  class Client
    attr_accessor :api_key, :ingest_url, :service_name, :environment

    def initialize(api_key: nil, ingest_url: nil, service_name: nil, environment: nil, batch_size: 20, flush_interval: 1.5, background_flush: true)
      @api_key = api_key || ENV["OBZIV_API_KEY"]
      @ingest_url = (ingest_url || ENV["OBZIV_INGEST_URL"] || DEFAULT_INGEST_URL).sub(%r{/+$}, "")
      @service_name = service_name || ENV["OBZIV_SERVICE_NAME"] || "ruby-service"
      @environment = environment || ENV["OBZIV_ENVIRONMENT"] || "production"
      @batch_size = batch_size
      @flush_interval = flush_interval
      @mutex = Mutex.new
      @buffer = Hash.new { |h, k| h[k] = [] }
      @buffered_count = 0
      @async_queue = []
      @last_ingest_err_at = nil
      @closed = false
      start_flusher if background_flush && @api_key && !@api_key.empty?
    end

    def record_span(span)
      return unless @api_key && !@api_key.empty?

      fp = span[:file_path] || span["file_path"]
      ln = span[:line_number] || span["line_number"]
      if fp && ln
        attrs = (span[:attributes] || span["attributes"] || {}).dup
        unless attrs.key?("code.context") || attrs.key?(:"code.context")
          ctx = Obziv.extract_code_context(fp, ln)
          if ctx
            attrs["code.context"] = ctx
            span = span.merge(attributes: attrs)
          end
        end
      end

      tid = span[:trace_id] || span["trace_id"] || Context.trace_id || "trc_#{SecureRandom.hex(8)}"
      should_wake = false
      @mutex.synchronize do
        return if @buffered_count >= MAX_BUFFERED_SPANS

        @buffer[tid] << span.merge(trace_id: tid)
        @buffered_count += 1
        should_wake = @buffered_count >= @batch_size
      end
      wake_flusher if should_wake
    end

    def record_metric(name, value, unit: "", metric_type: "gauge", attributes: {})
      return unless @api_key && !@api_key.empty?

      enqueue_async("/api/v1/telemetry/metrics", {
        service_name: @service_name,
        environment: @environment,
        metrics: [{
          name: name,
          value: value.to_f,
          unit: unit,
          type: metric_type,
          timestamp: Time.now.utc.iso8601(6),
          attributes: attributes
        }]
      })
    end

    def record_log(level, message, attributes: {}, trace_id: nil, span_id: nil)
      return unless @api_key && !@api_key.empty?

      enqueue_async("/api/v1/telemetry/logs", {
        service_name: @service_name,
        environment: @environment,
        logs: [{
          level: level.to_s.upcase,
          message: message.to_s,
          timestamp: Time.now.utc.iso8601(6),
          trace_id: trace_id || Context.trace_id,
          span_id: span_id || Context.span_id,
          attributes: attributes
        }]
      })
    end

    def flush
      batches = nil
      async_items = nil
      @mutex.synchronize do
        unless @buffer.empty?
          batches = @buffer
          @buffer = Hash.new { |h, k| h[k] = [] }
          @buffered_count = 0
        end
        unless @async_queue.empty?
          async_items = @async_queue
          @async_queue = []
        end
      end

      batches&.each do |tid, spans|
        root = spans.find { |s| s[:parent_span_id].nil? } || spans.first
        post_json("/api/v1/telemetry/ingest", {
          trace_id: tid,
          name: root[:name] || "ruby.trace",
          service_name: @service_name,
          environment: @environment,
          spans: spans
        })
      end

      async_items&.each do |path, payload|
        post_json(path, payload)
      end
    end

    def close
      @mutex.synchronize { @closed = true }
      flush
    end

    private

    def enqueue_async(path, payload)
      @mutex.synchronize do
        return if @async_queue.length >= 2000

        @async_queue << [path, payload]
      end
      wake_flusher
    end

    def start_flusher
      @flusher = Thread.new do
        loop do
          sleep(@flush_interval)
          flush
          break if @mutex.synchronize { @closed }
        end
      rescue StandardError
        # Never crash host process from background telemetry thread
      end
      @flusher.abort_on_exception = false
    end

    def wake_flusher
      return unless @flusher&.alive?

      @flusher.wakeup if @flusher.status == "sleep"
    rescue StandardError
      nil
    end

    def post_json(path, payload)
      uri = URI.parse("#{@ingest_url}#{path}")
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = 3
      http.read_timeout = 5
      req = Net::HTTP::Post.new(uri.request_uri)
      req["Content-Type"] = "application/json"
      req["X-API-Key"] = @api_key
      req["User-Agent"] = "obziv-sdk-ruby/#{VERSION}"
      req.body = JSON.generate(payload)
      resp = http.request(req)
      if resp && resp.code.to_i >= 400
        should_log = false
        now_t = Time.now.to_i
        @mutex.synchronize do
          if !@last_ingest_err_at || (now_t - @last_ingest_err_at) >= 60
            @last_ingest_err_at = now_t
            should_log = true
          end
        end
        if should_log
          detail = resp.body.to_s.strip
          begin
            parsed = JSON.parse(detail)
            detail = parsed["message"].to_s if parsed.is_a?(Hash) && parsed["message"]
          rescue StandardError
            # Non-JSON error body
          end
          warn "[Obziv] Telemetry rejected (HTTP #{resp.code}): #{detail[0, 320]}"
        end
      end
      resp
    rescue StandardError
      nil
    end
  end

  class RackMiddleware
    def initialize(app, ignore_paths: nil, capture_payloads: true)
      @app = app
      @ignore_paths = ignore_paths || DEFAULT_IGNORE_PATHS
      @capture_payloads = capture_payloads
    end

    def call(env)
      path = env["PATH_INFO"] || "/"
      return @app.call(env) if skip_path?(path)

      trace_id = env["HTTP_X_TRACE_ID"] || env["HTTP_X_REQUEST_ID"] || "trc_rb_#{SecureRandom.hex(8)}"
      root_span_id = "spn_root_#{SecureRandom.hex(6)}"
      start_t = Time.now.utc
      mono_start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      status = 500
      error = nil
      method = env["REQUEST_METHOD"] || "GET"
      req_body_raw = nil
      resp_body_raw = nil

      if @capture_payloads && !%w[GET HEAD OPTIONS TRACE].include?(method.upcase) && Obziv.capturable_content_type?(env["CONTENT_TYPE"])
        rack_in = env["rack.input"]
        if rack_in.respond_to?(:read) && rack_in.respond_to?(:rewind)
          cl = env["CONTENT_LENGTH"].to_i
          if cl <= 0 || cl <= MAX_PAYLOAD_CAPTURE_BYTES
            data = rack_in.read(MAX_PAYLOAD_CAPTURE_BYTES)
            rack_in.rewind
            req_body_raw = data if data && !data.empty?
          end
        end
      end

      Context.with_trace(trace_id, root_span_id) do
        begin
          status, headers, body = @app.call(env)
          if headers.is_a?(Hash)
            headers = headers.dup if headers.frozen?
            headers["X-Trace-ID"] = trace_id
          end
          if @capture_payloads && headers.is_a?(Hash)
            resp_ct = headers["Content-Type"] || headers["content-type"]
            if Obziv.capturable_content_type?(resp_ct) && body.is_a?(Array)
              joined = body.map(&:to_s).join
              resp_body_raw = joined[0, MAX_PAYLOAD_CAPTURE_BYTES] unless joined.empty?
            end
          end
          [status, headers, body]
        rescue StandardError => e
          error = e
          raise
        ensure
          dur_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - mono_start) * 1000.0).round(2)
          client = Obziv.client
          if client
            bt = error&.backtrace_locations&.first
            is_err = !error.nil? || status.to_i >= 500
            err_msg = if error
                        "#{error.class}: #{error.message}"
                      elsif status.to_i >= 500
                        Obziv.extract_json_error(resp_body_raw) || "HTTP #{status} on #{method} #{path}"
                      end
            attrs = {
              "http.method" => method,
              "http.path" => path,
              "http.route" => path,
              "http.status_code" => status.to_i,
              "http.client_ip" => extract_client_ip(env),
              "http.user_agent" => env["HTTP_USER_AGENT"],
              "http.referer" => Obziv.sanitize_url(env["HTTP_REFERER"]),
              "process.component" => "api"
            }
            qs = Obziv.sanitize_query_string(env["QUERY_STRING"])
            attrs["http.query_string"] = qs unless qs.empty?

            span_hash = {
              trace_id: trace_id,
              span_id: root_span_id,
              name: "#{method} #{path}",
              kind: "http",
              start_time: start_t.iso8601(6),
              end_time: (start_t + (dur_ms / 1000.0)).iso8601(6),
              duration_ms: dur_ms,
              status_code: is_err ? "ERROR" : "OK",
              error_message: err_msg,
              file_path: bt&.path,
              line_number: bt&.lineno,
              function_name: bt&.label,
              attributes: attrs
            }
            if @capture_payloads
              safe_in = Obziv.sanitize_payload(req_body_raw)
              span_hash[:input_payload] = safe_in unless safe_in.nil?
              safe_out = Obziv.sanitize_payload(resp_body_raw)
              span_hash[:output_payload] = safe_out unless safe_out.nil?
            end
            client.record_span(span_hash)
          end
        end
      end
    end

    private

    def skip_path?(path)
      path.start_with?("/assets/", "/static/") || @ignore_paths.include?(path)
    end

    def extract_client_ip(env)
      candidates = []
      %w[HTTP_CF_CONNECTING_IP HTTP_TRUE_CLIENT_IP].each do |k|
        v = env[k].to_s.strip
        candidates << v unless v.empty?
      end
      env["HTTP_X_FORWARDED_FOR"].to_s.split(",").each do |part|
        p = part.strip
        candidates << p unless p.empty?
      end
      real = env["HTTP_X_REAL_IP"].to_s.strip
      candidates << real unless real.empty?
      remote = env["REMOTE_ADDR"].to_s.strip
      candidates << remote unless remote.empty?

      candidates.find { |ip| !private_ip?(ip) } || candidates.first || ""
    end

    def private_ip?(raw)
      addr = IPAddr.new(raw)
      addr.loopback? || addr.private? || addr.link_local?
    rescue IPAddr::InvalidAddressError
      true
    end
  end

  class << self
    attr_accessor :client

    def init(api_key: nil, ingest_url: nil, service_name: nil, environment: nil, batch_size: 20, flush_interval: 1.5, background_flush: true)
      @client = Client.new(
        api_key: api_key,
        ingest_url: ingest_url,
        service_name: service_name,
        environment: environment,
        batch_size: batch_size,
        flush_interval: flush_interval,
        background_flush: background_flush
      )
      at_exit { @client&.close }
      @client
    end

    def flush
      @client&.flush
    end

    def find_caller_location
      cwd = Dir.pwd.tr("\\", "/").chomp("/")
      caller_locations(2, 20)&.each do |loc|
        p = loc.path.to_s.tr("\\", "/")
        next if p.empty? || p.include?("/obziv.rb") || p.include?("/gems/") || p.start_with?("<internal:", "(eval")
        rel = !cwd.empty? && p.start_with?("#{cwd}/") ? p[(cwd.length + 1)..] : p
        return [rel, loc.lineno, loc.label]
      end
      [nil, nil, nil]
    end

    def start_span(name, kind: "internal", attributes: {})
      trace_id = Context.trace_id || "trc_rb_#{SecureRandom.hex(8)}"
      parent_id = Context.span_id
      span_id = "spn_#{SecureRandom.hex(6)}"
      c_file, c_line, c_func = find_caller_location
      start_t = Time.now.utc
      mono_start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      err = nil
      Context.with_trace(trace_id, span_id) do
        begin
          yield
        rescue StandardError => e
          err = e
          raise
        ensure
          dur_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - mono_start) * 1000.0).round(2)
          @client&.record_span(
            trace_id: trace_id,
            span_id: span_id,
            parent_span_id: parent_id,
            name: name.to_s,
            kind: kind.to_s,
            start_time: start_t.iso8601(6),
            end_time: (start_t + (dur_ms / 1000.0)).iso8601(6),
            duration_ms: dur_ms,
            status_code: err ? "ERROR" : "OK",
            error_message: err ? "#{err.class}: #{err.message}" : nil,
            file_path: c_file,
            line_number: c_line,
            function_name: c_func,
            attributes: attributes
          )
        end
      end
    end

    def observe_job(name, attributes: {})
      span_name = name.to_s.start_with?("JOB ", "CRON ") ? name.to_s : "JOB #{name}"
      trace_id = "trc_job_#{SecureRandom.hex(8)}"
      span_id = "spn_job_#{SecureRandom.hex(6)}"
      c_file, c_line, c_func = find_caller_location
      start_t = Time.now.utc
      mono_start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      err = nil
      Context.with_trace(trace_id, span_id) do
        begin
          yield
        rescue StandardError => e
          err = e
          raise
        ensure
          dur_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - mono_start) * 1000.0).round(2)
          @client&.record_span(
            trace_id: trace_id,
            span_id: span_id,
            name: span_name,
            kind: "worker",
            start_time: start_t.iso8601(6),
            end_time: (start_t + (dur_ms / 1000.0)).iso8601(6),
            duration_ms: dur_ms,
            status_code: err ? "ERROR" : "OK",
            error_message: err ? "#{err.class}: #{err.message}" : nil,
            file_path: c_file,
            line_number: c_line,
            function_name: c_func,
            attributes: { "process.component" => "worker" }.merge(attributes)
          )
        end
      end
    end

    def trace_external(method, url)
      clean = sanitize_url(url)
      parsed = begin
        URI.parse(clean)
      rescue StandardError
        nil
      end
      host = parsed&.host.to_s
      path = parsed&.path.to_s.empty? ? "/" : parsed.path.to_s
      name = host.empty? ? "#{method.to_s.upcase} #{path}" : "#{method.to_s.upcase} #{host}#{path}"
      start_span(name, kind: "external", attributes: {
        "http.method" => method.to_s.upcase,
        "http.url" => clean,
        "http.host" => host,
        "http.path" => path,
        "process.component" => "external"
      }) { yield }
    end

    def capture_exception(err, attributes: {})
      return unless err

      bt = err.backtrace_locations&.first
      now_t = Time.now.utc.iso8601(6)
      @client&.record_span(
        trace_id: Context.trace_id || "trc_err_#{SecureRandom.hex(8)}",
        span_id: "spn_err_#{SecureRandom.hex(6)}",
        parent_span_id: Context.span_id,
        name: "exception: #{err.class}",
        kind: "internal",
        start_time: now_t,
        end_time: now_t,
        duration_ms: 0.0,
        status_code: "ERROR",
        error_message: "#{err.class}: #{err.message}",
        file_path: bt&.path,
        line_number: bt&.lineno,
        function_name: bt&.label,
        attributes: { "error.type" => err.class.to_s }.merge(attributes)
      )
    end

    def trace_db(db_system, sql)
      start_t = Time.now.utc
      mono_start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      c_file, c_line, c_func = find_caller_location
      err = nil
      begin
        yield
      rescue StandardError => e
        err = e
        raise
      ensure
        if Context.trace_id || err
          dur_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - mono_start) * 1000.0).round(2)
          op = sql.to_s.strip.split(/\s+/).first&.upcase || "QUERY"
          @client&.record_span(
            trace_id: Context.trace_id || "trc_#{SecureRandom.hex(8)}",
            span_id: "spn_db_#{SecureRandom.hex(6)}",
            parent_span_id: Context.span_id,
            name: op,
            kind: "db",
            start_time: start_t.iso8601(6),
            end_time: (start_t + (dur_ms / 1000.0)).iso8601(6),
            duration_ms: dur_ms,
            status_code: err ? "ERROR" : "OK",
            error_message: err ? "#{err.class}: #{err.message}" : nil,
            file_path: c_file,
            line_number: c_line,
            function_name: c_func,
            attributes: {
              "db.system" => db_system,
              "db.operation" => op,
              "db.statement" => sql.to_s[0, 500],
              "process.component" => "db"
            }
          )
        end
      end
    end

    # Subscribe to Rails ActiveSupport::Notifications for zero-config ActiveRecord DB tracing
    def instrument_active_record!
      return unless defined?(ActiveSupport::Notifications)

      ActiveSupport::Notifications.subscribe("sql.active_record") do |_name, started, finished, _id, payload|
        next if payload[:name] == "SCHEMA" || Context.trace_id.nil?

        dur_ms = ((finished - started) * 1000.0).round(2)
        sql = payload[:sql].to_s
        op = sql.strip.split(/\s+/).first&.upcase || "QUERY"
        c_file, c_line, c_func = find_caller_location
        @client&.record_span(
          trace_id: Context.trace_id,
          span_id: "spn_db_#{SecureRandom.hex(6)}",
          parent_span_id: Context.span_id,
          name: "#{op} #{payload[:name]}".strip,
          kind: "db",
          start_time: started.utc.iso8601(6),
          end_time: finished.utc.iso8601(6),
          duration_ms: dur_ms,
          status_code: payload[:exception] ? "ERROR" : "OK",
          error_message: payload[:exception]&.join(": "),
          file_path: c_file,
          line_number: c_line,
          function_name: c_func,
          attributes: {
            "db.system" => "activerecord",
            "db.operation" => op,
            "db.statement" => sql[0, 500],
            "process.component" => "db"
          }
        )
      end
    end
  end
end
