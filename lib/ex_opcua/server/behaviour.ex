defmodule ExOpcua.Server.Behaviour do
  @moduledoc """
  Behaviour for OPC UA server callbacks.

  Implement this behaviour to customize how the server handles
  read, write, and method call requests.
  """

  alias ExOpcua.Types.NodeId

  @doc "Called when a client reads an attribute from a node not in the address space."
  @callback handle_read(node_id :: NodeId.t(), attribute_id :: integer(), context :: map()) ::
              {:ok, term()} | {:error, non_neg_integer()}

  @doc "Called when a client writes to a node."
  @callback handle_write(
              node_id :: NodeId.t(),
              attribute_id :: integer(),
              value :: term(),
              context :: map()
            ) ::
              :ok | {:error, non_neg_integer()}

  @doc "Called when a client calls a method."
  @callback handle_call(
              object_id :: NodeId.t(),
              method_id :: NodeId.t(),
              input_arguments :: [term()],
              context :: map()
            ) ::
              {:ok, [term()]} | {:error, non_neg_integer()}

  @doc "Called when a client reads historical data from a node."
  @callback handle_history_read(node_id :: NodeId.t(), details :: term(), context :: map()) ::
              {:ok, term()} | {:error, non_neg_integer()}

  @optional_callbacks handle_read: 3, handle_write: 4, handle_call: 4, handle_history_read: 3
end
