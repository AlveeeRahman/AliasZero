# AliasZero client for Ruby

`clients/ruby` is the `aliaszero` gem, for Ruby 3.0 or newer, standard library only. It signs and sends mail to AliasZero's `POST /inbound`, and it has a Rack app for contact forms that works in Rails, Sinatra or plain Rack.

It is not on RubyGems. Install it by path in your `Gemfile`:

```ruby
gem "aliaszero", path: "../AliasZero/clients/ruby"
```

## Rails

`config/routes.rb`:

```ruby
AZ_CLIENT = AliasZero::Client.new(
  endpoint: ENV.fetch("ALIASZERO_ENDPOINT", "http://127.0.0.1:8090/inbound"),
  secret: ENV.fetch("ALIASZERO_SECRET"),
  support_address: "support@example.com",
)

Rails.application.routes.draw do
  post "/contact", to: AliasZero::ContactApp.new(client: AZ_CLIENT)
end
```

The form posts JSON or a normal URL-encoded form with `name`, `email`, `subject`, `message` and the empty honeypot field `website`. It gets the same answers as the other clients (see [../README.md](../README.md#responses)). Pass `allowed_origins: ["https://www.example.com"]` when another site posts to it from a browser.

A Rack app mounted in routes skips Rails' CSRF check, so put a rate limit in front of it, for example with `rack-attack`, and a captcha on the form.

`ENV.fetch("ALIASZERO_SECRET")` runs whenever Rails loads its routes, so set the secret for every `bin/rails` command on that machine, `bin/rails routes` and asset builds included.

### Rate limit with rack-attack

Add `gem "rack-attack", "~> 6.8"` to the `Gemfile`. In a Rails app its middleware is added by itself. Then `config/initializers/rack_attack.rb`:

```ruby
# Five contact posts per visitor IP in ten minutes.
Rack::Attack.throttle("contact/ip", limit: 5, period: 10.minutes) do |req|
  req.ip if req.post? && req.path == "/contact"
end

# Answer in the same JSON as the contact app. Other throttles keep a plain answer.
Rack::Attack.throttled_responder = lambda do |request|
  if request.env["rack.attack.matched"] == "contact/ip"
    [429, { "content-type" => "application/json" }, [%({"ok":false,"error":"Too many messages. Please try again later."})]]
  else
    [429, { "content-type" => "text/plain" }, ["Retry later\n"]]
  end
end
```

Rack::Attack keeps its counts in `Rails.cache`, so the cache store must not be `:null_store`. A new Rails 8 app uses `:memory_store` in development. In production use a store shared by every server process, such as Solid Cache or Redis, or each process counts on its own. Behind a proxy, set it up so `req.ip` is the visitor's address and not the proxy's.

This setup was run in a new Rails 8.1 app on Puma with `scripts/live_stack.py` (see [../../docs/LIVE-STACK.md](../../docs/LIVE-STACK.md)): the sixth post in the window got the 429.

To send from your own controller:

```ruby
result = AZ_CLIENT.submit_contact(AliasZero::Contact.from_hash(params.to_unsafe_h))
# {status: "forwarded", message_id: "<...>"}
```

It raises `AliasZero::ValidationError` (with `errors`, one message per field) when the input is wrong and nothing was sent, and `AliasZero::Error` when the call failed. Its `kind` is `:rejected` (413 or 422, don't retry), `:auth` (401), `:bad_request` (400) or `:temporary` (network error, timeout or 5xx, safe to retry).

`AliasZero.start_address` and `AliasZero.subject_start` build start addresses and Subject starts the same way as the other clients.

## Tests

```
cd clients/ruby
ALIASZERO_DEV_URL=http://127.0.0.1:8099 ruby -Ilib -Itest test/test_aliaszero.rb
```

Without `ALIASZERO_DEV_URL` the end to end checks are skipped. `scripts/ci.sh` runs them against `cmd/aliaszero-devserver`.
