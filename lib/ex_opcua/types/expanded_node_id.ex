defmodule ExOpcua.Types.ExpandedNodeId do
  @moduledoc """
  OPC UA ExpandedNodeId — extends NodeId with optional NamespaceUri and ServerIndex.
  Per Part 6, Section 5.2.2.10.
  """

  alias ExOpcua.Types.NodeId

  defstruct node_id: %NodeId{}, namespace_uri: nil, server_index: 0

  @type t :: %__MODULE__{
          node_id: NodeId.t(),
          namespace_uri: String.t() | nil,
          server_index: non_neg_integer()
        }
end
