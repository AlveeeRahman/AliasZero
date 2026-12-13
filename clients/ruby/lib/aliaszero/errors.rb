module AliasZero
  # A relay call that did not go through. kind is :rejected (413 or 422,
  # refused for good), :auth (401, wrong secret or clock), :bad_request (400)
  # or :temporary (anything else, try again later), the same four kinds the
  # Go, JavaScript, Python and PHP clients use.
  class Error < StandardError
    attr_reader :kind, :reason, :http_status

    def initialize(kind, reason, http_status = 0)
      @kind = kind
      @reason = reason
      @http_status = http_status
      super(http_status.zero? ? "aliaszero: #{kind}: #{reason}" : "aliaszero: #{kind} (HTTP #{http_status}): #{reason}")
    end

    def rejected?
      kind == :rejected
    end
  end

  # Contact form input that failed the checks. Nothing was sent.
  class ValidationError < StandardError
    attr_reader :errors

    def initialize(errors)
      @errors = errors
      super("aliaszero: contact input is not valid")
    end
  end
end
