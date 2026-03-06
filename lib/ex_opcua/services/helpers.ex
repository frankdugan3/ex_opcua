defmodule ExOpcua.Services.Helpers do
  @moduledoc """
  Helper functions for building OPC UA service requests.
  """

  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  @doc """
  Build a RequestHeader with sensible defaults.

  Options:
  - `:auth_token` — NodeId for authentication token (default: null NodeId)
  - `:request_handle` — UInt32 request handle (default: 0)
  - `:timeout_hint` — UInt32 timeout in ms (default: 10_000)
  - `:return_diagnostics` — UInt32 diagnostics mask (default: 0)
  """
  def request_header(opts \\ []) do
    %G.RequestHeader{
      authentication_token: Keyword.get(opts, :auth_token, %NodeId{}),
      timestamp: DateTime.utc_now(),
      request_handle: Keyword.get(opts, :request_handle, 0),
      return_diagnostics: Keyword.get(opts, :return_diagnostics, 0),
      audit_entry_id: nil,
      timeout_hint: Keyword.get(opts, :timeout_hint, 10_000),
      additional_header: nil
    }
  end
end
