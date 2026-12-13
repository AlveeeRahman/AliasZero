require "securerandom"

module AliasZero
  # A raw RFC 5322 message ready for Client#send_raw.
  Message = Struct.new(:raw, :message_id, :envelope_from, :envelope_to, keyword_init: true) do
    def self.ascii?(s)
      !s.match?(/[^\x20-\x7e]/)
    end

    # RFC 2047 B-encoding on whole characters, at most 75 characters a word.
    def self.encode_word(s)
      return s if ascii?(s)

      words = []
      chunk = +""
      s.each_char do |ch|
        if chunk.bytesize + ch.bytesize > 45
          words << "=?UTF-8?b?#{[chunk].pack('m0')}?="
          chunk = +""
        end
        chunk << ch
      end
      words << "=?UTF-8?b?#{[chunk].pack('m0')}?=" unless chunk.empty?
      words.join(" ")
    end

    def self.format_address(name, addr)
      n = AliasZero.clean_line(name)
      return "<#{addr}>" if n.empty?
      return "#{encode_word(n)} <#{addr}>" unless ascii?(n)

      %("#{n.gsub('\\') { '\\\\' }.gsub('"') { '\\"' }}" <#{addr}>)
    end

    # Turns a checked, cleaned Contact into a plain-text message in the shape
    # AliasZero forwards as customer mail. Extra fields go under the message,
    # sorted by name.
    def self.from_contact(c, to:, default_subject: "", date: Time.now, message_id_domain: "")
      to = AliasZero.clean_line(to)
      domain = message_id_domain.to_s.empty? ? (to.include?("@") ? to[(to.rindex("@") + 1)..] : "localhost") : message_id_domain
      id = "<#{SecureRandom.hex(16)}@#{domain}>"
      subject = AliasZero.clean_line(c.subject)
      subject = default_subject.to_s.empty? ? "Contact form" : default_subject if subject.empty?

      text = c.message.to_s.gsub("\r\n", "\n").tr("\r", "\n")
      unless (c.fields || {}).empty?
        text += "\n\n--"
        c.fields.keys.map(&:to_s).sort.each { |k| text += "\n#{AliasZero.clean_line(k)}: #{AliasZero.clean_line(c.fields[k])}" }
      end
      enc = ["#{text.gsub("\n", "\r\n")}\r\n"].pack("m0")
      body = "#{enc.scan(/.{1,76}/).join("\r\n")}\r\n"

      headers = [
        "From: #{format_address(c.name, c.email)}",
        "To: <#{to}>",
        "Subject: #{encode_word(subject)}",
        "Date: #{date.getutc.strftime('%a, %d %b %Y %H:%M:%S +0000')}",
        "Message-ID: #{id}",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: base64"
      ]
      new(raw: "#{headers.join("\r\n")}\r\n\r\n#{body}", message_id: id, envelope_from: c.email, envelope_to: to)
    end
  end
end
