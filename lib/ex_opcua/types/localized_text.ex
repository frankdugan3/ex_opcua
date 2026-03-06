defmodule ExOpcua.Types.LocalizedText do
  @moduledoc """
  OPC UA LocalizedText — optional locale + optional text, with encoding mask.
  Per Part 6, Section 5.2.2.14, Table 23.
  """

  defstruct locale: nil, text: nil

  @type t :: %__MODULE__{
          locale: String.t() | nil,
          text: String.t() | nil
        }
end
