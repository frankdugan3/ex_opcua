defmodule ExOpcua.Types.NodeId do
  @moduledoc """
  OPC UA NodeId — an identifier for a node in the address space.

  Per Part 6, Section 5.2.2.9, a NodeId has:
  - namespace (UInt16)
  - identifier_type: :numeric | :string | :guid | :opaque
  - value: UInt32 | String | GUID string | ByteString

  The binary encoding uses compact forms (TwoByte, FourByte) when possible.
  """

  defstruct namespace: 0, type: :numeric, value: 0

  @type t :: %__MODULE__{
          namespace: non_neg_integer(),
          type: :numeric | :string | :guid | :opaque,
          value: non_neg_integer() | String.t() | binary()
        }

  def numeric(value, namespace \\ 0), do: %__MODULE__{namespace: namespace, type: :numeric, value: value}

  def string(value, namespace \\ 0), do: %__MODULE__{namespace: namespace, type: :string, value: value}

  def guid(value, namespace \\ 0), do: %__MODULE__{namespace: namespace, type: :guid, value: value}

  def opaque(value, namespace \\ 0), do: %__MODULE__{namespace: namespace, type: :opaque, value: value}
end
