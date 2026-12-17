# AliasZero client for Ruby: sign and send mail to an AliasZero relay's
# POST /inbound, and a Rack endpoint for contact forms. Standard library only.
require_relative "aliaszero/version"
require_relative "aliaszero/errors"
require_relative "aliaszero/signature"
require_relative "aliaszero/contact"
require_relative "aliaszero/message"
require_relative "aliaszero/client"
require_relative "aliaszero/contact_app"
