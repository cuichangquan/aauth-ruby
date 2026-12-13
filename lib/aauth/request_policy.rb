# frozen_string_literal: true

module AAuth
  # Internal fixed profiles. They are not caller-configurable allowlists.
  module RequestPolicy
    CORE = %w[@method @authority @path signature-key].freeze
    QUERY = "@query"
    GET_WITH_QUERY = (CORE + [QUERY]).freeze
    POST_FIELDS = %w[content-digest content-type].freeze
    POST = (CORE + POST_FIELDS).freeze
    POST_WITH_QUERY = (GET_WITH_QUERY + POST_FIELDS).freeze

    HOST_LABEL = /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/
    TARGET = /\A\/(?:[A-Za-z0-9._~!$&'()*+,;=:@\/?-]|%[0-9A-Fa-f]{2})*\z/
    MAX_TARGET = 8192

    module_function

    def get_components(query_present:)
      [query_present ? GET_WITH_QUERY : CORE, GET_WITH_QUERY]
    end

    def post_components(query_present:)
      # Absent and explicit-empty query both serialize as "?" in RFC 9421.
      # POST binds the difference by requiring different signed component lists.
      components = query_present ? POST_WITH_QUERY : POST
      [components, components]
    end

    def resource_components(method:, query_present:, session:, capabilities:)
      required, = method == "GET" ? get_components(query_present:) : post_components(query_present:)
      # Bind presence as well as value; a capability cannot be inserted by ingress.
      extension = []
      extension << "authorization" if session
      extension << "aauth-capabilities" if capabilities
      components = (required + extension).freeze
      [components, components]
    end

    def bodyless_get?(method, body)
      method == "GET" && (body.nil? || body == "")
    end

    def valid_target?(target)
      target.is_a?(String) && target.bytesize <= MAX_TARGET && target.ascii_only? && TARGET.match?(target)
    end

    def canonical_authority(value)
      return unless value.is_a?(String) && value.bytesize <= 260 && value.ascii_only?

      host, colon, port = value.downcase.partition(":")
      labels = host.split(".", -1)
      return unless !labels.empty? && labels.all? { |label| HOST_LABEL.match?(label) }
      return host if colon.empty?
      return unless /\A[1-9][0-9]{0,4}\z/.match?(port) && port.to_i <= 65_535

      port == "443" ? host : "#{host}:#{port}"
    end
  end
  private_constant :RequestPolicy
end
