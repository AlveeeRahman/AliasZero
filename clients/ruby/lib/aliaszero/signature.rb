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
      # 1 to 20 ASCII digits and lower-case hex of the right length, as
      # every client and the server check them.
      return false unless ts.is_a?(String) && ts.match?(/\A[0-9]{1,20}\z/)
      return false unless signature.is_a?(String) && signature.b.match?(/\A[0-9a-f]{64}\z/)
      return false if to.to_s.empty? || (now - ts.to_i).abs > MAX_SKEW_SECONDS

      OpenSSL.fixed_length_secure_compare(sign(secret, ts, from, to, body), signature.b)
    end
  end
end
