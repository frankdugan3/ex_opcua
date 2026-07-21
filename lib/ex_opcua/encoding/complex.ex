defmodule ExOpcua.Encoding.Complex do
  @moduledoc """
  Binary encoding/decoding for complex built-in types:
  QualifiedName, LocalizedText, DiagnosticInfo, ExtensionObject.
  Per Part 6, Section 5.2.2.12-15.
  """

  import Bitwise

  alias ExOpcua.Encoding.Binary
  alias ExOpcua.Encoding.NodeId, as: NodeIdEncoding
  alias ExOpcua.Types.{DiagnosticInfo, ExtensionObject, LocalizedText, QualifiedName}

  # --- QualifiedName (Table 22) ---

  def encode_qualified_name(%QualifiedName{namespace_index: ns, name: name}) do
    [Binary.encode_uint16(ns), Binary.encode_string(name)]
  end

  def encode_qualified_name({ns, name}) do
    [Binary.encode_uint16(ns), Binary.encode_string(name)]
  end

  def decode_qualified_name(data) do
    with {:ok, ns, rest} <- Binary.decode_uint16(data),
         {:ok, name, rest} <- Binary.decode_string(rest) do
      {:ok, %QualifiedName{namespace_index: ns, name: name}, rest}
    end
  end

  # --- LocalizedText (Table 23) ---

  def encode_localized_text({locale, text}) do
    encode_localized_text(%LocalizedText{locale: locale, text: text})
  end

  def encode_localized_text(%LocalizedText{locale: locale, text: text}) do
    mask = locale_mask(locale) ||| text_mask(text)
    parts = [<<mask::8>>]
    parts = if locale == nil, do: parts, else: parts ++ [Binary.encode_string(locale)]
    parts = if text == nil, do: parts, else: parts ++ [Binary.encode_string(text)]
    parts
  end

  defp locale_mask(nil), do: 0x00
  defp locale_mask(_), do: 0x01

  defp text_mask(nil), do: 0x00
  defp text_mask(_), do: 0x02

  def decode_localized_text(<<mask::8, rest::binary>>) do
    has_locale = (mask &&& 0x01) != 0
    has_text = (mask &&& 0x02) != 0

    with {:ok, locale, rest} <- maybe_decode_string(rest, has_locale),
         {:ok, text, rest} <- maybe_decode_string(rest, has_text) do
      {:ok, %LocalizedText{locale: locale, text: text}, rest}
    end
  end

  def decode_localized_text(_), do: {:error, :insufficient_data}

  # --- DiagnosticInfo (Table 21) ---
  # Per 5.2.2.12: "Decoders shall support at least 4 recursion levels
  # and are not expected to support more than 10."
  @max_diagnostic_nesting 10

  def encode_diagnostic_info(nil) do
    # Null DiagnosticInfo: encoding mask = 0x00 (no fields present)
    <<0x00>>
  end

  def encode_diagnostic_info(%DiagnosticInfo{} = di) do
    mask =
      0
      |> set_bit(0x01, di.symbolic_id)
      |> set_bit(0x02, di.namespace_uri)
      |> set_bit(0x04, di.localized_text)
      |> set_bit(0x08, di.locale)
      |> set_bit(0x10, di.additional_info)
      |> set_bit(0x20, di.inner_status_code)
      |> set_bit(0x40, di.inner_diagnostic_info)

    parts = [<<mask::8>>]
    parts = maybe_append_int32(parts, di.symbolic_id)
    parts = maybe_append_int32(parts, di.namespace_uri)
    parts = maybe_append_int32(parts, di.localized_text)
    parts = maybe_append_int32(parts, di.locale)
    parts = maybe_append_string(parts, di.additional_info)
    parts = maybe_append_uint32(parts, di.inner_status_code)

    parts =
      if di.inner_diagnostic_info == nil do
        parts
      else
        parts ++ [encode_diagnostic_info(di.inner_diagnostic_info)]
      end

    parts
  end

  def decode_diagnostic_info(data), do: decode_diagnostic_info(data, 0)

  def decode_diagnostic_info(_data, depth) when depth > @max_diagnostic_nesting do
    {:error, :max_nesting_exceeded}
  end

  def decode_diagnostic_info(<<mask::8, rest::binary>>, depth) do
    with {:ok, sym_id, rest} <- maybe_decode_int32(rest, (mask &&& 0x01) != 0),
         {:ok, ns_uri, rest} <- maybe_decode_int32(rest, (mask &&& 0x02) != 0),
         {:ok, loc_text, rest} <- maybe_decode_int32(rest, (mask &&& 0x04) != 0),
         {:ok, locale, rest} <- maybe_decode_int32(rest, (mask &&& 0x08) != 0),
         {:ok, add_info, rest} <- maybe_decode_string(rest, (mask &&& 0x10) != 0),
         {:ok, inner_sc, rest} <- maybe_decode_uint32(rest, (mask &&& 0x20) != 0),
         {:ok, inner_di, rest} <- maybe_decode_diag(rest, (mask &&& 0x40) != 0, depth) do
      {:ok,
       %DiagnosticInfo{
         symbolic_id: sym_id,
         namespace_uri: ns_uri,
         localized_text: loc_text,
         locale: locale,
         additional_info: add_info,
         inner_status_code: inner_sc,
         inner_diagnostic_info: inner_di
       }, rest}
    end
  end

  def decode_diagnostic_info(_, _depth), do: {:error, :insufficient_data}

  # --- ExtensionObject (Table 24) ---

  def encode_extension_object(nil) do
    # Null ExtensionObject: TwoByte NodeId 0 + encoding byte 0x00
    [<<0x00, 0x00, 0x00>>]
  end

  def encode_extension_object(%ExtensionObject{type_id: type_id, encoding: :none}) do
    [NodeIdEncoding.encode(type_id), <<0x00>>]
  end

  def encode_extension_object(%ExtensionObject{type_id: type_id, encoding: :binary, body: body}) do
    len = byte_size(body)
    [NodeIdEncoding.encode(type_id), <<0x01>>, <<len::little-signed-32>>, body]
  end

  def encode_extension_object(%ExtensionObject{type_id: type_id, encoding: :xml, body: body}) do
    len = byte_size(body)
    [NodeIdEncoding.encode(type_id), <<0x02>>, <<len::little-signed-32>>, body]
  end

  def decode_extension_object(data) do
    with {:ok, type_id, rest} <- NodeIdEncoding.decode(data),
         {:ok, encoding, body, rest} <- decode_ext_body(rest) do
      {:ok, %ExtensionObject{type_id: type_id, encoding: encoding, body: body}, rest}
    end
  end

  defp decode_ext_body(<<0x00, rest::binary>>), do: {:ok, :none, nil, rest}

  defp decode_ext_body(<<0x01, len::little-signed-32, rest::binary>>) when len >= 0 do
    case rest do
      <<body::binary-size(^len), remaining::binary>> -> {:ok, :binary, body, remaining}
      _ -> {:error, :insufficient_data}
    end
  end

  defp decode_ext_body(<<0x02, len::little-signed-32, rest::binary>>) when len >= 0 do
    case rest do
      <<body::binary-size(^len), remaining::binary>> -> {:ok, :xml, body, remaining}
      _ -> {:error, :insufficient_data}
    end
  end

  defp decode_ext_body(_), do: {:error, :insufficient_data}

  # --- Private helpers ---

  defp set_bit(mask, _bit, nil), do: mask
  defp set_bit(mask, bit, _val), do: mask ||| bit

  defp maybe_append_int32(parts, nil), do: parts
  defp maybe_append_int32(parts, val), do: parts ++ [Binary.encode_int32(val)]

  defp maybe_append_uint32(parts, nil), do: parts
  defp maybe_append_uint32(parts, val), do: parts ++ [Binary.encode_uint32(val)]

  defp maybe_append_string(parts, nil), do: parts
  defp maybe_append_string(parts, val), do: parts ++ [Binary.encode_string(val)]

  defp maybe_decode_string(rest, false), do: {:ok, nil, rest}
  defp maybe_decode_string(rest, true), do: Binary.decode_string(rest)

  defp maybe_decode_int32(rest, false), do: {:ok, nil, rest}
  defp maybe_decode_int32(rest, true), do: Binary.decode_int32(rest)

  defp maybe_decode_uint32(rest, false), do: {:ok, nil, rest}
  defp maybe_decode_uint32(rest, true), do: Binary.decode_uint32(rest)

  defp maybe_decode_diag(rest, false, _depth), do: {:ok, nil, rest}
  defp maybe_decode_diag(rest, true, depth), do: decode_diagnostic_info(rest, depth + 1)
end
