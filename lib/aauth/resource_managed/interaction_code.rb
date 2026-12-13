# frozen_string_literal: true

require "securerandom"

module AAuth
  module ResourceManaged
    # A correlation code, never a grant. Consumption, expiry, rate limiting and
    # authenticated user consent must all be enforced atomically by the host.
    module InteractionCode
      ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
      MIN_SYMBOLS = 8
      MAX_SYMBOLS = 64
      private_constant :ALPHABET, :MIN_SYMBOLS, :MAX_SYMBOLS

      module_function

      def generate(symbols: 12)
        unless symbols.instance_of?(Integer) && symbols.between?(MIN_SYMBOLS, MAX_SYMBOLS)
          raise ArgumentError, "interaction code length must be 8–64 symbols"
        end

        # 256 is divisible by 32, so each selected symbol has exactly five bits.
        SecureRandom.random_bytes(symbols).bytes.map { |byte| ALPHABET[byte & 31] }.join.freeze
      end

      def normalize(code)
        return unless code.instance_of?(String) && code.bytesize <= MAX_SYMBOLS * 2 && code.ascii_only?

        value = code.delete("-").upcase.tr("ILO", "110")
        return unless value.bytesize.between?(MIN_SYMBOLS, MAX_SYMBOLS) && value.match?(/\A[0-9A-HJKMNP-TV-Z]+\z/)

        value.freeze
      end

      # Agents accept the emitted alphabet only. Case/alias folding is for
      # human code entry at the Resource, not for the wire representation.
      def wire_value(code)
        return unless code.instance_of?(String) && code.bytesize <= MAX_SYMBOLS * 2 && code.ascii_only?
        return unless code.match?(/\A[0-9A-HJKMNP-TV-Z]+(?:-[0-9A-HJKMNP-TV-Z]+)*\z/) && normalize(code)

        code.dup.freeze
      end
    end
  end
end
