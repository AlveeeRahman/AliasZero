require "json"
require "net/http"
require "uri"

module AliasZero
  # Sends signed mail to an AliasZero relay's POST /inbound. Keep
  # ALIASZERO_SECRET on the server, in an environment variable or Rails
  # credentials, never in a page.
  class Client
    STATUSES = %w[forwarded replied dropped duplicate].freeze

    attr_reader :endpoint, :support_address

    # transport: ->(method, url, headers, body, timeout) { [status, body] }
    # clock: -> { Integer unix time }
    def initialize(endpoint:, secret:, support_address: "", transport: nil, clock: nil, health_url: nil, timeout: 30, logger: nil)
      uri = URI.parse(endpoint.to_s)
      raise ArgumentError, "aliaszero: endpoint must be an http or https URL" unless %w[http https].include?(uri.scheme) && !uri.host.to_s.empty?
      raise ArgumentError, "aliaszero: secret must be at least 32 characters, the same rule the server uses" if secret.to_s.length < 32

      @endpoint = endpoint
      @secret = secret
      @support_address = support_address.to_s
      @transport = transport || method(:net_http)
      @clock = clock || -> { Time.now.to_i }
      @timeout = timeout
      trimmed = endpoint.sub(%r{/+\z}, "")
      @health = health_url || (trimmed.end_with?("/inbound") ? trimmed.sub(%r{/inbound\z}, "/healthz") : nil)
      warning = self.class.plain_http_warning(endpoint)
      (logger ? logger.warn(warning) : warn(warning)) unless warning.empty?
    end

    # Never shows the secret.
    def inspect
      "#<AliasZero::Client endpoint=#{@endpoint.inspect} support=#{@support_address.inspect}>"
    end
    alias to_s inspect

    def self.plain_http_warning(endpoint)
      u = URI.parse(endpoint.to_s)
      return "" unless u.scheme == "http"

      host = u.host.to_s.delete("[]")
      return "" if host == "localhost" || host == "::1" || host.start_with?("127.")

      "AliasZero: #{host}:#{u.port} is reached over plain http, so the message travels unencrypted. Use https:// unless this is a private network you control."
    rescue URI::InvalidURIError
      ""
    end

    # Posts one raw RFC 5322 message, signed, for delivery to the support
    # address to. Returns "forwarded", "replied", "dropped" or "duplicate".
    def send_raw(raw, to:, envelope_from:)
      raw = raw.b
      ts = @clock.call.to_s
      headers = {
        "Content-Type" => "message/rfc822",
        "User-Agent" => "aliaszero-ruby/#{VERSION}",
        "X-AliasZero-Timestamp" => ts,
        "X-AliasZero-From" => envelope_from,
        "X-AliasZero-To" => to,
        "X-AliasZero-Signature" => Signature.sign(@secret, ts, envelope_from, to, raw)
      }
      begin
        status, text = @transport.call("POST", @endpoint, headers, raw, @timeout)
      rescue StandardError => e
        raise Error.new(:temporary, "AliasZero unreachable: #{e.message}")
      end
      data = begin
        JSON.parse(text.to_s[0, 65_536])
      rescue JSON::ParserError
        {}
      end
      data = {} unless data.is_a?(Hash)
      return data["status"] if status.between?(200, 299) && STATUSES.include?(data["status"])

      why = [data["reject"], data["error"]].find { |v| v.is_a?(String) && !v.empty? } || "HTTP #{status}"
      kind = case status
             when 413, 422 then :rejected
             when 401 then :auth
             when 400 then :bad_request
             else :temporary
             end
      raise Error.new(kind, why, status)
    end

    # Cleans and checks contact form input, builds the message and sends it.
    # A filled honeypot returns status "ignored" and sends nothing.
    def submit_contact(contact, to: "", default_subject: "")
      c = contact.clean
      return { status: "ignored", message_id: "" } unless c.website.to_s.empty?

      errs = c.errors
      to = to.to_s.empty? ? @support_address.to_s : to.to_s
      # The relay takes mail from its own domain for its own, so a visitor
      # who types an address there would never be heard. This message wins
      # over the others for the email field, also for "x@support.domain."
      d = AliasZero.domain_of(c.email)
      errs = errs.merge("email" => OWN_ADDRESS_ERROR) if !to.empty? && !d.empty? && d == AliasZero.domain_of(to)
      raise ValidationError, errs unless errs.empty?
      raise ArgumentError, "aliaszero: no support address" if to.empty?

      m = Message.from_contact(c, to: to, default_subject: default_subject, date: Time.at(@clock.call))
      { status: send_raw(m.raw, to: m.envelope_to, envelope_from: m.envelope_from), message_id: m.message_id }
    end

    # Whether GET /healthz answers "ok". The relay answers it only on its own host.
    def health
      return false unless @health

      status, text = @transport.call("GET", @health, {}, "", @timeout)
      status == 200 && text.to_s[0, 64].strip == "ok"
    rescue StandardError
      false
    end

    private

    def net_http(method, url, headers, body, timeout)
      uri = URI.parse(url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = timeout
      http.read_timeout = timeout
      req = method == "POST" ? Net::HTTP::Post.new(uri) : Net::HTTP::Get.new(uri)
      headers.each { |k, v| req[k] = v }
      req.body = body if method == "POST"
      res = http.request(req)
      [res.code.to_i, res.body.to_s]
    end
  end
end
