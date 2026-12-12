# frozen_string_literal: true

ENV["RAILS_ENV"] = "test"
gem "rack", "3.2.7"
require "action_controller/railtie"
require "stringio"
require "uri"

class QuoteApplication < Rails::Application
  config.root = __dir__
  config.load_defaults 8.1
  config.api_only = true
  config.eager_load = false
  config.enable_reloading = false
  config.hosts = ["shop.example"]
  config.public_file_server.enabled = false
  config.cache_store = :memory_store
  config.secret_key_base = SecureRandom.hex(64)
  config.logger = Logger.new(nil)
  config.action_dispatch.show_exceptions = :none
end

class QuotesController < ActionController::API
  # Rails owns the policy. The verifier only supplies the checked identity.
  BUYER = ["https://provider.example", "aauth:buyer@provider.example"].freeze
  before_action :authorize_quote

  def show
    target = request.env.fetch("quote.target")
    pairs = URI.decode_www_form(target.partition("?").last)
    quantities = pairs.filter_map { |name, value| value if name == "quantity" }
    quantities = ["1"] if quantities.empty?
    return head :bad_request unless quantities.one? && /\A(?:[1-9]|10)\z/.match?(quantities.first)

    render json: { total_jpy: 500 * Integer(quantities.first, 10), target: target }
  end

  private

  def authorize_quote
    head :forbidden unless request.env["quote.principal"] == BUYER
  end
end

Rails.application.initialize!
Rails.application.routes.draw do
  get "/prices/tea", to: "quotes#show", format: false
end
