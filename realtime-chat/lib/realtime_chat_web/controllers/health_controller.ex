defmodule RealtimeChatWeb.HealthController do
  use Phoenix.Controller, formats: [:json]

  def index(conn, _params) do
    json(conn, %{
      status: "ok",
      service: "rovanta_realtime_chat",
      engine: "Elixir / Phoenix Channels",
      uptime_seconds: :erlang.element(1, :erlang.statistics(:wall_clock)) / 1000
    })
  end

  def status(conn, _params) do
    json(conn, %{
      status: "healthy",
      websockets: "active",
      presence: "active",
      active_calls: RealtimeChat.Calls.count(),
      channels: ["room:*", "direct:*", "user:*", "call:*"]
    })
  end
end
