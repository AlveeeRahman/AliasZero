module AliasZero
  # Contact form input and the rules every AliasZero client uses to clean and
  # check it. Limits and messages match the other clients.
  Contact = Struct.new(:name, :email, :subject, :message, :fields, :website, keyword_init: true) do
    def self.from_hash(h)
      h = (h || {}).to_h.transform_keys(&:to_s)
      s = ->(k) { v = h[k]; v.is_a?(String) || v.is_a?(Numeric) ? v.to_s : "" }
      fields = {}
      if h["fields"].is_a?(Hash)
        h["fields"].each { |k, v| fields[k.to_s] = v.is_a?(String) || v.is_a?(Numeric) ? v.to_s : "" }
      end
      new(name: s["name"], email: s["email"], subject: s["subject"], message: s["message"], fields: fields, website: s["website"])
    end

    def clean
      Contact.new(
        name: AliasZero.clean_line(name), email: AliasZero.clean_line(email),
        subject: AliasZero.clean_line(subject), message: AliasZero.clean_text(message),
        fields: (fields || {}).each_with_object({}) { |(k, v), o| o[AliasZero.clean_line(k)] = AliasZero.clean_line(v) },
        website: AliasZero.clean_line(website)
      )
    end

    # One message per bad field, or an empty hash when the input is fine.
    def errors
      l = LIMITS
      e = {}
      if name.to_s.empty? then e["name"] = "Please enter your name."
      elsif name.length > l[:name] then e["name"] = "Keep your name under #{l[:name]} characters."
      end
      if email.to_s.empty? then e["email"] = "Please enter your email address."
      elsif email.length > l[:email] || !EMAIL_RE.match?(email) then e["email"] = "Please enter a valid email address."
      end
      e["subject"] = "Keep the subject under #{l[:subject]} characters." if !subject.to_s.empty? && subject.length > l[:subject]
      if message.to_s.empty? then e["message"] = "Please write a message."
      elsif message.length > l[:message] then e["message"] = "Keep the message under #{l[:message]} characters."
      end
      f = fields || {}
      if f.size > l[:fields] || f.any? { |k, v| k.to_s.empty? || k.to_s.length > l[:field_key] || v.to_s.length > l[:field_value] }
        e["fields"] = "Too many or too long extra fields."
      end
      e
    end
  end

  LIMITS = { name: 100, email: 254, subject: 200, message: 20_000, fields: 20, field_value: 500, field_key: 100 }.freeze
  # What no address character may be: ASCII controls and space, DEL, the C1
  # controls, the Unicode spaces and the specials. The domain has no empty
  # label (RFC 5321 section 4.1.2). The same rule as every other client.
  NOT_ADDR = '\u0000-\u0020\u007f-\u009f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff@<>()\[\]",;:\\\\'
  EMAIL_RE = Regexp.new("\\A[^#{NOT_ADDR}]+@[^.#{NOT_ADDR}]+(?:\\.[^.#{NOT_ADDR}]+)+\\z")
  AS_RE = Regexp.new("\\A[^=#{NOT_ADDR}]+\\z")
  # The message for a contact form sender on the support address's own
  # domain. It matches the other clients.
  OWN_ADDRESS_ERROR = "Please enter your own email address."
  CONTROL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/
  EDGE_SPACE = /\A[[:space:]]+|[[:space:]]+\z/

  module_function

  def valid_utf8(v)
    s = v.to_s.dup.force_encoding(Encoding::UTF_8)
    s.valid_encoding? ? s : s.scrub("")
  end

  # Trims a single-line value and removes line breaks and control characters,
  # so it can't start a new mail header.
  def clean_line(v)
    valid_utf8(v).gsub(/[\r\n]+/, " ").gsub(/[\u0085  ]/, " ").gsub(CONTROL_RE, "").gsub(EDGE_SPACE, "")
  end

  def clean_text(v)
    valid_utf8(v).gsub("\r\n", "\n").tr("\r", "\n").gsub(CONTROL_RE, "").gsub(EDGE_SPACE, "")
  end

  # Lowers A to Z and nothing else, as the relay compares addresses: Unicode
  # folding would turn U+0130 into i and U+212A KELVIN SIGN into k.
  def ascii_lower(v)
    v.to_s.tr("A-Z", "a-z")
  end

  # The address when it keeps the limits of RFC 5321 section 4.5.3.1,
  # counted in octets: 64 for the local part and 254 for the address.
  # Otherwise "". Matches fitSMTP in the Go client.
  def fit_smtp(addr)
    at = addr.b.rindex("@")
    at.nil? || at < 1 || at > 64 || addr.bytesize > 254 ? "" : addr
  end

  # The domain of an address ("Name <a@b>" too), A to Z in lower case,
  # without one final dot.
  def domain_of(addr)
    a = addr.to_s.strip
    i = a.rindex("<")
    a = a[(i + 1)...-1] if i && a.end_with?(">")
    at = a.rindex("@")
    return "" unless at

    d = ascii_lower(a[(at + 1)..])
    d.end_with?(".") ? d[0...-1] : d
  end

  def plain_address(customer)
    addr = ascii_lower(clean_line(customer))
    i = addr.rindex("<")
    addr = addr[(i + 1)...-1] if i && addr.end_with?(">")
    addr.length <= LIMITS[:email] && EMAIL_RE.match?(addr) ? addr : ""
  end

  # The address the owner writes to, from the personal mailbox, to start a
  # conversation with a customer from the support address, for example
  # reply+new.jane=example.org@example.com. Pass as: to write as one chosen
  # support address: reply+new.jane=example.org=founder@example.com.
  # It is "" when the customer is not a plain address.
  def start_address(prefix, support_domain, customer, as: "")
    addr = plain_address(customer)
    return "" if addr.empty? || support_domain.to_s.empty? || "#{prefix}#{support_domain}".match?(/[@ ]/)

    local, dom = addr.split("@", 2)
    s = "#{ascii_lower(prefix)}new.#{local}=#{dom}@#{ascii_lower(support_domain)}"
    as = ascii_lower(as.to_s.gsub(/\A[ \t]+|[ \t]+\z/, ""))
    return fit_smtp(s) if as.empty?
    return "" unless AS_RE.match?(as)

    at = s.rindex("@")
    fit_smtp("#{s[0...at]}=#{as}#{s[at..]}")
  end

  # The Subject for a Subject start, for example
  # "jane@example.org: Your listing is live". "" when the customer is not a
  # plain address.
  def subject_start(customer, subject)
    addr = plain_address(customer)
    addr.empty? || fit_smtp(addr).empty? ? "" : "#{addr}: #{clean_line(subject)}"
  end
end
