defmodule ExOpcua.Types.DiagnosticInfo do
  @moduledoc """
  OPC UA DiagnosticInfo — detailed error and diagnostic information.
  Per Part 6, Section 5.2.2.12, Table 21.

  EncodingMask bits:
  - 0x01: SymbolicId present (Int32)
  - 0x02: NamespaceUri present (Int32, string table index)
  - 0x04: LocalizedText present (Int32, string table index)
  - 0x08: Locale present (Int32, string table index)
  - 0x10: AdditionalInfo present (String)
  - 0x20: InnerStatusCode present (StatusCode)
  - 0x40: InnerDiagnosticInfo present (DiagnosticInfo, recursive)
  """

  defstruct symbolic_id: nil,
            namespace_uri: nil,
            localized_text: nil,
            locale: nil,
            additional_info: nil,
            inner_status_code: nil,
            inner_diagnostic_info: nil

  @type t :: %__MODULE__{
          symbolic_id: integer() | nil,
          namespace_uri: integer() | nil,
          localized_text: integer() | nil,
          locale: integer() | nil,
          additional_info: String.t() | nil,
          inner_status_code: non_neg_integer() | nil,
          inner_diagnostic_info: t() | nil
        }
end
