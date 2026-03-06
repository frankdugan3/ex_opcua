defmodule ExOpcua.Types.ExtensionObject do
  @moduledoc """
  OPC UA ExtensionObject — container for Structure and Union DataTypes.
  Per Part 6, Section 5.2.2.15, Table 24.

  Encoding byte: 0x00 = no body, 0x01 = ByteString body, 0x02 = XmlElement body.
  """

  alias ExOpcua.Types.NodeId

  defstruct type_id: %NodeId{}, encoding: :none, body: nil

  @type t :: %__MODULE__{
          type_id: NodeId.t(),
          encoding: :none | :binary | :xml,
          body: binary() | nil
        }
end
