require "json"
require "uri"

module AliasZero
  # A Rack app for a contact form. It takes JSON or a URL-encoded form with
  # name, email, subject, message, website (the honeypot) and, in JSON, a
  # fields object, and answers with the same JSON as the other AliasZero
  # handlers:
  #
  #   200 {"ok":true,"status":"forwarded"}   sent, or "ignored" for a filled honeypot
  #   400 {"ok":false,"errors":{...}}        a field is wrong, nothing was sent
  #   422 {"ok":false,"error":"..."}         AliasZero refused it for good
  #   502 {"ok":false,"error":"..."}         a server-side problem, details stay out of the answer
  #
  # Rails, in config/routes.rb:
  #   post "/contact", to: AliasZero::ContactApp.new(client: AliasZero::Client.new(...))
  #
  # Put a captcha and a rate limit (for example rack-attack) in front of it.
  class ContactApp
    UNAVAILABLE = "Your message could not be sent right now. Please try again later."
    # The relay's reason can name a mail server or say why an address was
    # stopped. It stays on the error that on_result gets.
    REFUSED = "Your message was refused and was not sent. Please contact us another way."

    def initialize(client:, allowed_origins: [], max_body_bytes: 65_536, default_subject: "", on_result: nil)
      @client = client
      @allowed = allowed_origins
      @max = max_body_bytes
      @default_subject = default_subject
      @on_result = on_result
    end

    def call(env)
      headers = {}
      origin = env["HTTP_ORIGIN"].to_s
      unless origin.empty?
        o = URI.parse(origin) rescue nil
        same = o && o.host && "#{o.host}#{o.port && o.port != o.default_port ? ":#{o.port}" : ''}" == env["HTTP_HOST"].to_s
        unless same
          return answer(403, headers, { ok: false, error: "origin not allowed" }) unless @allowed.include?(origin)

          headers["access-control-allow-origin"] = origin
          headers["vary"] = "Origin"
        end
      end
      method = env["REQUEST_METHOD"].to_s.upcase
      if method == "OPTIONS"
        headers["access-control-allow-methods"] = "POST"
        headers["access-control-allow-headers"] = "Content-Type"
        return [204, headers, []]
      end
      unless method == "POST"
        headers["allow"] = "POST, OPTIONS"
        return answer(405, headers, { ok: false, error: "method not allowed" })
      end
      return answer(413, headers, { ok: false, error: "request too large" }) if env["CONTENT_LENGTH"].to_i > @max

      input = env["rack.input"]
      body = input ? input.read(@max + 1).to_s : ""
      return answer(413, headers, { ok: false, error: "request too large" }) if body.bytesize > @max

      type = env["CONTENT_TYPE"].to_s.split(";").first.to_s.strip.downcase
      contact =
        case type
        when "application/json"
          parsed = JSON.parse(body) rescue nil
          return answer(400, headers, { ok: false, error: "could not read the form" }) unless parsed.is_a?(Hash)

          Contact.from_hash(parsed)
        when "application/x-www-form-urlencoded"
          form = URI.decode_www_form(body.force_encoding(Encoding::UTF_8)).to_h rescue nil
          return answer(400, headers, { ok: false, error: "could not read the form" }) unless form

          form.delete("fields")
          Contact.from_hash(form)
        else
          return answer(415, headers, { ok: false, error: "send JSON or a URL-encoded form" })
        end
      submit(contact, headers)
    end

    def submit(contact, headers = {})
      err = nil
      code, out =
        begin
          r = @client.submit_contact(contact, default_subject: @default_subject)
          [200, { ok: true, status: r[:status] }]
        rescue ValidationError => e
          err = e
          [400, { ok: false, errors: e.errors }]
        rescue Error => e
          err = e
          # Auth and network problems are ours, not the visitor's.
          e.rejected? ? [422, { ok: false, error: REFUSED }] : [502, { ok: false, error: UNAVAILABLE }]
        rescue StandardError => e
          err = e
          [502, { ok: false, error: UNAVAILABLE }]
        end
      @on_result&.call(out, err)
      answer(code, headers, out)
    end

    private

    def answer(status, headers, body)
      [status, headers.merge("content-type" => "application/json"), [JSON.generate(body)]]
    end
  end
end
