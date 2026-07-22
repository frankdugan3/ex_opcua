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

  @doc """
  Parse the textual NodeId form (Part 6, Annex A.2) into a `NodeId` struct.

  Accepts an optional `ns=<n>;` namespace prefix (namespace 0 when omitted)
  followed by exactly one identifier token:

    - `i=<uint>` — numeric
    - `s=<string>` — string (the value runs to the end of input, so it may
      contain `;`, `=`, `/`, `[` `]`, etc. — e.g. `ns=2;s=/Channel/Parameter/R`)
    - `g=<guid>` — GUID (kept as its textual form)
    - `b=<base64>` — opaque/ByteString (decoded to raw bytes)

  Returns `{:ok, %NodeId{}}` or `{:error, :invalid_node_id}`. The result
  round-trips with `Kernel.to_string/1` for numeric/string/guid ids.

      iex> ExOpcua.Types.NodeId.parse("i=85")
      {:ok, %ExOpcua.Types.NodeId{namespace: 0, type: :numeric, value: 85}}

      iex> ExOpcua.Types.NodeId.parse("ns=2;s=/Channel/Parameter/R")
      {:ok, %ExOpcua.Types.NodeId{namespace: 2, type: :string, value: "/Channel/Parameter/R"}}
  """
  @spec parse(String.t()) :: {:ok, t()} | {:error, :invalid_node_id}
  def parse(string) when is_binary(string) do
    case string do
      "ns=" <> rest ->
        case Integer.parse(rest) do
          {ns, ";" <> id} when ns >= 0 -> parse_identifier(id, ns)
          _ -> {:error, :invalid_node_id}
        end

      id ->
        parse_identifier(id, 0)
    end
  end

  def parse(_), do: {:error, :invalid_node_id}

  defp parse_identifier("i=" <> value, ns) do
    case Integer.parse(value) do
      {int, ""} when int >= 0 -> {:ok, numeric(int, ns)}
      _ -> {:error, :invalid_node_id}
    end
  end

  defp parse_identifier("s=" <> value, ns), do: {:ok, string(value, ns)}

  defp parse_identifier("g=" <> value, ns), do: {:ok, guid(value, ns)}

  defp parse_identifier("b=" <> value, ns) do
    case Base.decode64(value) do
      {:ok, bytes} -> {:ok, opaque(bytes, ns)}
      :error -> {:error, :invalid_node_id}
    end
  end

  defp parse_identifier(_other, _ns), do: {:error, :invalid_node_id}
end

defimpl String.Chars, for: ExOpcua.Types.NodeId do
  def to_string(%ExOpcua.Types.NodeId{namespace: ns, type: type, value: value}) do
    prefix = if ns == 0, do: "", else: "ns=#{ns};"
    prefix <> identifier(type, value)
  end

  defp identifier(:numeric, value), do: "i=#{value}"
  defp identifier(:string, value), do: "s=#{value}"
  defp identifier(:guid, value), do: "g=#{value}"
  defp identifier(:opaque, value), do: "b=#{Base.encode64(value)}"
end
