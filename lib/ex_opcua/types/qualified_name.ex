defmodule ExOpcua.Types.QualifiedName do
  @moduledoc """
  OPC UA QualifiedName — UInt16 namespace index + String name.
  Per Part 6, Section 5.2.2.13, Table 22.
  """

  defstruct namespace_index: 0, name: nil

  @type t :: %__MODULE__{
          namespace_index: non_neg_integer(),
          name: String.t() | nil
        }
end
