# frozen_string_literal: true

require_relative "anonsession/version"
require_relative "anonsession/error"
require_relative "anonsession/types"
require_relative "anonsession/policy"
require_relative "anonsession/pow"
require_relative "anonsession/http"
require_relative "anonsession/jwks"
require_relative "anonsession/webhook"
require_relative "anonsession/client"
require_relative "anonsession/server"

# Official Ruby SDK for AnonSession — non-invasive anonymous sessions and progressive
# account upgrades for Ruby backends (Rails, Sinatra, Hanami, Rack), CLIs, and AI agents.
#
# @example Quick server setup
#   anon = AnonSession.create_server(
#     project_id: ENV.fetch("ANONSESSION_PROJECT_ID"),
#     secret_key: ENV.fetch("ANONSESSION_SECRET_KEY"),
#     webhook_secret: ENV["ANONSESSION_WEBHOOK_SECRET"]
#   )
#
# @example Quick client setup
#   client = AnonSession.create_client(publishable_key: ENV.fetch("ANONSESSION_PK"))
#   session = client.ensure_session
module AnonSession
  module_function

  # Factory helper that instantiates a configured {AnonSession::Client}.
  #
  # @param kwargs [Hash] Keyword arguments forwarded to {Client#initialize}.
  # @return [Client]
  def create_client(**kwargs)
    Client.new(**kwargs)
  end

  # Factory helper that instantiates a configured {AnonSession::Server}.
  #
  # @param kwargs [Hash] Keyword arguments forwarded to {Server#initialize}.
  # @return [Server]
  def create_server(**kwargs)
    Server.new(**kwargs)
  end
end
