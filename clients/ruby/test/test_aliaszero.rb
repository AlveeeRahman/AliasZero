# ruby -Ilib -Itest test/test_aliaszero.rb
# Set ALIASZERO_DEV_URL to also run the end to end tests against
# cmd/aliaszero-devserver, as scripts/ci.sh does.
require "minitest/autorun"
require "json"
require "securerandom"
require "stringio"
require "aliaszero"

REPO = File.expand_path("../../..", __dir__)
# A fresh random secret for each run, so no fixed value sits in the repo.
SECRET = SecureRandom.hex(16)
DEV_SECRET = "aliaszero-dev-secret-do-not-use-in-production"
DEV_URL = ENV["ALIASZERO_DEV_URL"].to_s

module Helpers
  def fake(status, body, clock: -> { 1_800_000_000 })
    seen = {}
    t = lambda do |m, u, h, b, _|
      seen.merge!(method: m, url: u, headers: h, body: b)
      [status, body]
    end
    [AliasZero::Client.new(endpoint: "http://127.0.0.1:8090/inbound", secret: SECRET, support_address: "support@example.com", transport: t, clock: clock), seen]
  end

  def parse(raw)
    head, body = raw.split("\r\n\r\n", 2)
    h = {}
    head.gsub(/\r\n[ \t]+/, " ").split("\r\n").each do |line|
      k, v = line.split(":", 2)
      h[k.downcase] = v.lstrip
    end
    [h, body.delete("\r\n").unpack1("m").force_encoding("UTF-8")]
  end

  def decode_words(s)
    s.gsub(/\?=\s+=\?/, "?==?").gsub(/=\?UTF-8\?b\?([^?]*)\?=/i) { Regexp.last_match(1).unpack1("m") }.force_encoding("UTF-8")
  end
end

class TestCore < Minitest::Test
  include Helpers

  def test_signature_matches_the_shared_vector
    v = JSON.parse(File.read(File.join(REPO, "internal/server/testdata/signature.json")))
    assert_equal v["signature"], AliasZero::Signature.sign(v["secret"], v["ts"], v["from"], v["to"], v["body"])
    assert AliasZero::Signature.verify(v["secret"], v["ts"], v["from"], v["to"], v["body"], v["signature"], now: v["ts"].to_i + 60)
    refute AliasZero::Signature.verify(v["secret"], v["ts"], v["from"], v["to"], v["body"], v["signature"], now: v["ts"].to_i + 301)
    refute AliasZero::Signature.verify(v["secret"], v["ts"], v["from"], v["to"], "#{v['body']}x", v["signature"], now: v["ts"].to_i)
  end

  # The cases every client answers the same (internal/server/testdata/client-vectors.json).
  def test_shared_client_vectors
    v = JSON.parse(File.read(File.join(REPO, "internal/server/testdata/client-vectors.json")))
    sig = JSON.parse(File.read(File.join(REPO, "internal/server/testdata/signature.json")))
    v["start"].each do |c|
      assert_equal [c["customer"], c["as"], c["want"]], [c["customer"], c["as"], AliasZero.start_address(v["prefix"], v["support_domain"], c["customer"], as: c["as"])]
    end
    v["case"].each { |c| assert_equal c["want"], AliasZero.start_address(c["prefix"], c["support_domain"], c["customer"]) }
    v["email"].each do |c|
      e = AliasZero::Contact.new(name: "n", email: c["email"], message: "m").clean.errors
      assert_equal [c["email"], c["valid"]], [c["email"], !e.key?("email")]
    end
    client, = fake(200, '{"status":"forwarded"}')
    v["own"].each do |c|
      own = begin
        client.submit_contact(AliasZero::Contact.new(name: "n", email: c["email"], message: "m"))
        false
      rescue AliasZero::ValidationError => e
        e.errors["email"] == AliasZero::OWN_ADDRESS_ERROR
      end
      assert_equal [c["email"], c["own"]], [c["email"], own]
    end
    v["verify"].each do |c|
      got = AliasZero::Signature.verify(sig["secret"], c["ts"], sig["from"], sig["to"], sig["body"], c["signature"], now: v["now"])
      assert_equal [c["name"], c["want"]], [c["name"], got]
    end
  end

  def test_clean_line_and_text
    assert_equal "a b c", AliasZero.clean_line(" a\r\nb\u0000 c \n")
    assert_equal "jane", AliasZero.clean_line(" jane　")
    assert_equal "ok", AliasZero.clean_line("o\xffk".b)
    assert_equal "one\ntwo", AliasZero.clean_text("one\r\ntwo\r")
  end

  def test_errors_match_the_other_clients
    e = AliasZero::Contact.new.clean.errors
    assert_equal({ "name" => "Please enter your name.", "email" => "Please enter your email address.", "message" => "Please write a message." }, e)
    e = AliasZero::Contact.new(name: "é" * 101, email: "nope", subject: "s" * 201, message: "m" * 20_001).clean.errors
    assert_equal "Keep your name under 100 characters.", e["name"]
    assert_equal "Please enter a valid email address.", e["email"]
    assert_equal "Keep the subject under 200 characters.", e["subject"]
    assert_equal "Keep the message under 20000 characters.", e["message"]
    assert_empty AliasZero::Contact.new(name: "é" * 100, email: "jane@customer.example", message: "hi").clean.errors
    many = (1..21).to_h { |i| ["k#{i}", "v"] }
    assert_equal "Too many or too long extra fields.", AliasZero::Contact.new(name: "a", email: "a@b.example", message: "m", fields: many).errors["fields"]
  end

  def test_start_address_matches_the_go_client
    assert_equal "reply+new.jane.doe=example.org@example.com", AliasZero.start_address("reply+", "example.com", "Jane <Jane.Doe@Example.org>")
    assert_equal "reply+new.d.sample=acme-nord.de.example@example.com", AliasZero.start_address("reply+", "example.com", "d.sample@acme-nord.de.example")
    assert_equal "", AliasZero.start_address("reply+", "example.com", "not an address")
    assert_equal "", AliasZero.start_address("reply+", "example.com", "")
    assert_equal "reply+new.jane.doe=example.org=founder@example.com", AliasZero.start_address("reply+", "example.com", "Jane <Jane.Doe@Example.org>", as: "Founder")
    assert_equal "", AliasZero.start_address("reply+", "example.com", "jane@example.org", as: "a@b")
    assert_equal "", AliasZero.start_address("reply+", "example.com", "jane@example.org", as: "x=y")
  end

  def test_subject_start_matches_the_go_client
    assert_equal "jane.doe@example.org: Your listing is live", AliasZero.subject_start("Jane <Jane.Doe@Example.org>", "Your listing is live")
    assert_equal "d.sample@acme-nord.de.example: Hi", AliasZero.subject_start("d.sample@acme-nord.de.example", " Hi\r\n")
    assert_equal "", AliasZero.subject_start("not an address", "x")
    assert_equal "", AliasZero.subject_start("j@#{"a." * 150}example", "Hi")
  end

  def test_message_shape
    c = AliasZero::Contact.new(name: 'Jane "J" Doe', email: "jane@customer.example", message: "line one\r\nline two", fields: { "plan" => "pro", "company" => "Acme" }).clean
    m = AliasZero::Message.from_contact(c, to: "support@example.com", date: Time.at(1_800_000_000))
    h, body = parse(m.raw)
    assert_equal '"Jane \"J\" Doe" <jane@customer.example>', h["from"]
    assert_equal "<support@example.com>", h["to"]
    assert_equal "Contact form", h["subject"]
    assert_equal "Fri, 15 Jan 2027 08:00:00 +0000", h["date"]
    assert_match(/\A<[0-9a-f]{32}@example\.com>\z/, h["message-id"])
    assert_equal "line one\r\nline two\r\n\r\n--\r\ncompany: Acme\r\nplan: pro\r\n", body
  end

  def test_non_ascii_headers_decode_back
    name = "Jané #{'Ünïcødé ' * 10}"
    c = AliasZero::Contact.new(name: name, email: "jane@customer.example", subject: "Résumé ✓", message: "hi").clean
    h, = parse(AliasZero::Message.from_contact(c, to: "support@example.com").raw)
    assert_equal "Résumé ✓", decode_words(h["subject"])
    words = h["from"].split(" <").first
    assert words.split(" ").all? { |w| w.length <= 75 }
    assert_equal AliasZero.clean_line(name), decode_words(words)
  end

  def test_subject_line_break_cannot_add_a_header
    c = AliasZero::Contact.new(name: "a", email: "a@b.example", subject: "hi\r\nBcc: x@evil.example", message: "m").clean
    h, = parse(AliasZero::Message.from_contact(c, to: "support@example.com").raw)
    refute h.key?("bcc")
  end
end

class TestClient < Minitest::Test
  include Helpers

  def test_refuses_short_secret_and_bad_endpoint
    assert_raises(ArgumentError) { AliasZero::Client.new(endpoint: "http://127.0.0.1/inbound", secret: "short") }
    assert_raises(ArgumentError) { AliasZero::Client.new(endpoint: "ftp://x/inbound", secret: SECRET) }
    assert_equal "", AliasZero::Client.plain_http_warning("http://127.0.0.1:8090/inbound")
    assert_includes AliasZero::Client.plain_http_warning("http://relay.example.com:8090/inbound"), "relay.example.com:8090"
    refute_includes fake(200, "").first.inspect, SECRET
  end

  def test_signs_the_post
    c, seen = fake(200, '{"status":"forwarded"}')
    assert_equal "forwarded", c.send_raw("From: a@b.example\r\n\r\nhi\r\n", to: "support@example.com", envelope_from: "a@b.example")
    assert_equal "message/rfc822", seen[:headers]["Content-Type"]
    assert_equal AliasZero::Signature.sign(SECRET, "1800000000", "a@b.example", "support@example.com", seen[:body]), seen[:headers]["X-AliasZero-Signature"]
  end

  def test_maps_answers_to_the_four_kinds
    [[422, '{"reject":"unknown recipient"}', :rejected, "unknown recipient"],
     [413, "", :rejected, "HTTP 413"],
     [401, '{"error":"bad signature"}', :auth, "bad signature"],
     [400, "{}", :bad_request, "HTTP 400"],
     [503, "down", :temporary, "HTTP 503"],
     [200, '{"status":"weird"}', :temporary, "HTTP 200"]].each do |status, body, kind, reason|
      e = assert_raises(AliasZero::Error) { fake(status, body).first.send_raw("x", to: "support@example.com", envelope_from: "a@b.example") }
      assert_equal [kind, reason], [e.kind, e.reason], "HTTP #{status}"
    end
    down = AliasZero::Client.new(endpoint: "http://127.0.0.1:8090/inbound", secret: SECRET, transport: ->(*) { raise IOError, "refused" })
    assert_equal :temporary, assert_raises(AliasZero::Error) { down.send_raw("x", to: "s@example.com", envelope_from: "a@b.example") }.kind
    refute down.health
  end

  def test_submit_contact
    c, seen = fake(200, '{"status":"forwarded"}')
    assert_equal({ status: "ignored", message_id: "" }, c.submit_contact(AliasZero::Contact.new(name: "a", email: "a@b.example", message: "m", website: "x")))
    assert_empty seen
    e = assert_raises(AliasZero::ValidationError) { c.submit_contact(AliasZero::Contact.new(name: "", email: "x", message: "")) }
    assert_equal "Please enter your name.", e.errors["name"]
    assert_equal "forwarded", c.submit_contact(AliasZero::Contact.new(name: " Jane ", email: "jane@customer.example", message: "hello"))[:status]
    assert_equal "jane@customer.example", seen[:headers]["X-AliasZero-From"]
  end
end

class TestContactApp < Minitest::Test
  include Helpers

  def env(method, body = "", type: "application/json", origin: nil, host: "example.com")
    e = { "REQUEST_METHOD" => method, "CONTENT_TYPE" => type, "CONTENT_LENGTH" => body.bytesize.to_s, "HTTP_HOST" => host, "rack.input" => StringIO.new(body) }
    e["HTTP_ORIGIN"] = origin if origin
    e
  end

  def body(res) = JSON.parse(res[2].join)

  def test_answers_like_the_other_handlers
    app = AliasZero::ContactApp.new(client: fake(200, '{"status":"forwarded"}').first, allowed_origins: ["https://www.example.com"])
    good = JSON.generate(name: "Jane", email: "jane@customer.example", message: "hi", fields: { plan: "pro" })
    r = app.call(env("POST", good))
    assert_equal [200, { "ok" => true, "status" => "forwarded" }], [r[0], body(r)]
    assert_equal 200, app.call(env("POST", "name=Jane&email=jane%40customer.example&message=hi", type: "application/x-www-form-urlencoded; charset=UTF-8"))[0]
    r = app.call(env("POST", '{"name":""}'))
    assert_equal [400, "Please enter your email address."], [r[0], body(r)["errors"]["email"]]
    assert_equal 400, app.call(env("POST", "not json"))[0]
    assert_equal 415, app.call(env("POST", good, type: "text/plain"))[0]
    assert_equal 405, app.call(env("GET"))[0]
    assert_equal 413, app.call(env("POST", "x" * 65_537))[0]
    assert_equal 403, app.call(env("POST", good, origin: "https://evil.example"))[0]
    r = app.call(env("OPTIONS", origin: "https://www.example.com"))
    assert_equal [204, "https://www.example.com"], [r[0], r[1]["access-control-allow-origin"]]
    assert_equal 200, app.call(env("POST", good, origin: "https://example.com"))[0]
  end

  def test_hides_server_problems
    logged = []
    app = AliasZero::ContactApp.new(client: fake(401, '{"error":"bad signature"}').first, on_result: ->(_b, e) { logged << e })
    r = app.call(env("POST", JSON.generate(name: "Jane", email: "jane@customer.example", message: "hi")))
    assert_equal [502, AliasZero::ContactApp::UNAVAILABLE], [r[0], body(r)["error"]]
    assert_kind_of AliasZero::Error, logged.first
  end

  def test_keeps_the_refusal_reason_out_of_the_answer
    logged = []
    app = AliasZero::ContactApp.new(client: fake(422, '{"reject":"private.example refused the message over Line: 550 5.1.1 owner@private.example unknown"}').first, on_result: ->(_b, e) { logged << e })
    r = app.call(env("POST", JSON.generate(name: "Jane", email: "jane@customer.example", message: "hi")))
    assert_equal [422, AliasZero::ContactApp::REFUSED], [r[0], body(r)["error"]]
    refute_includes r[2].join, "private.example"
    assert_includes logged.first.reason, "private.example"
  end
end

unless DEV_URL.empty?
  class TestEndToEnd < Minitest::Test
    include Helpers

    def client(secret: DEV_SECRET, clock: nil)
      AliasZero::Client.new(endpoint: "#{DEV_URL}/inbound", secret: secret, support_address: "support@example.com", clock: clock)
    end

    def reset = Net::HTTP.post(URI("#{DEV_URL}/_dev/reset"), "")
    def outbox = JSON.parse(Net::HTTP.get(URI("#{DEV_URL}/_dev/outbox")))

    def test_contact_form_is_forwarded_with_a_reply_address
      reset
      assert client.health
      r = client.submit_contact(AliasZero::Contact.new(name: "Jané Doe", email: "jane@customer.example", subject: "Résumé ✓ from Ruby", message: "Hello from Ruby"))
      assert_equal "forwarded", r[:status]
      out = outbox
      assert_equal 1, out.size
      assert_equal "owner@gmail.example", out[0]["rcpt"]
      h, = parse(out[0]["raw"].gsub("\r\n", "\n").gsub("\n", "\r\n"))
      assert_match(/<reply\+[^@>]+@example\.com>/, h["reply-to"])
      assert_equal "Résumé ✓ from Ruby", decode_words(h["subject"])
      # The forward has its own Message-ID, with the returned id last in References.
      assert_equal r[:message_id], h["references"].split.last
      refute_equal r[:message_id], h["message-id"]
    end

    def test_rack_app_posts_through
      reset
      app = AliasZero::ContactApp.new(client: client)
      b = JSON.generate(name: "Rack visitor", email: "rack@customer.example", message: "via Rack")
      r = app.call({ "REQUEST_METHOD" => "POST", "CONTENT_TYPE" => "application/json", "CONTENT_LENGTH" => b.bytesize.to_s, "rack.input" => StringIO.new(b) })
      assert_equal 200, r[0]
      assert_equal 1, outbox.size
    end

    def test_refusals
      c = AliasZero::Contact.new(name: "a", email: "a@customer.example", message: "m")
      assert_equal :auth, assert_raises(AliasZero::Error) { client(secret: "z" * 40).submit_contact(c) }.kind
      assert_equal :auth, assert_raises(AliasZero::Error) { client(clock: -> { Time.now.to_i - 600 }).submit_contact(c) }.kind
      assert_equal :rejected, assert_raises(AliasZero::Error) { client.submit_contact(c, to: "nobody@example.com") }.kind
    end
  end
end
