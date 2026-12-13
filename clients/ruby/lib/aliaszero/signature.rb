require "openssl"

module AliasZero
  # The HMAC the relay checks: lower-hex HMAC-SHA256, keyed with
  # ALIASZERO_SECRET, over "<ts>\n<envelope from>\n<envelope to>\n<sha256 hex
  # of the body>", with a 5 minute window.
  module Signature
    MAX_SKEW_SECONDS = 300

    module_function

    def sign(secret, ts, from, to, body)
      base = "#{ts}\n#{from}\n#{to}\n#{OpenSSL::Digest::SHA256.hexdigest(body.b)}"
      OpenSSL::HMAC.hexdigest("SHA256", secret, base)
    end

    def verify(secret, ts, from, to, body, signature, now: Time.now.to_i)
      return false unless ts.to_s.match?(/\A\d{1,12}\z/)
      return false if (now - ts.to_i).abs > MAX_SKEW_SECONDS

      want = sign(secret, ts, from, to, body)
      got = signature.to_s.downcase
      want.bytesize == got.bytesize && OpenSSL.fixed_length_secure_compare(want, got)
    end
  end
end
