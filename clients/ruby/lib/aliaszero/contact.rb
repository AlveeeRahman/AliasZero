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
  EMAIL_RE = /\A[^\s@<>()\[\]",;:\\]+@[^\s@<>()\[\]",;:\\]+\.[^\s@<>()\[\]",;:\\]+\z/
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

  def plain_address(customer)
    addr = clean_line(customer).downcase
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
    s = "#{prefix.downcase}new.#{local}=#{dom}@#{support_domain.downcase}"
    as = as.to_s.strip.downcase
    return s if as.empty?
    return "" if as.match?(/[@=<> \t\r\n"]/)

    at = s.rindex("@")
    "#{s[0...at]}=#{as}#{s[at..]}"
  end

  # The Subject for a Subject start, for example
  # "jane@example.org: Your listing is live". "" when the customer is not a
  # plain address.
  def subject_start(customer, subject)
    addr = plain_address(customer)
    addr.empty? ? "" : "#{addr}: #{clean_line(subject)}"
  end
end
