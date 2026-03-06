defmodule ExOpcua.Types.DataValue do
  @moduledoc """
  OPC UA DataValue — value with associated status code and timestamps.
  Per Part 6, Section 5.2.2.17, Table 26.

  EncodingMask bits:
  - 0x01: Value present
  - 0x02: StatusCode present (not Good)
  - 0x04: SourceTimestamp present
  - 0x08: ServerTimestamp present
  - 0x10: SourcePicoseconds present
  - 0x20: ServerPicoseconds present
  """

  alias ExOpcua.Types.Variant

  defstruct value: nil,
            status: 0,
            source_timestamp: nil,
            source_picoseconds: 0,
            server_timestamp: nil,
            server_picoseconds: 0

  @type t :: %__MODULE__{
          value: Variant.t() | nil,
          status: non_neg_integer(),
          source_timestamp: DateTime.t() | nil,
          source_picoseconds: non_neg_integer(),
          server_timestamp: DateTime.t() | nil,
          server_picoseconds: non_neg_integer()
        }
end
