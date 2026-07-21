defmodule ExOpcua.PubSub.UADP do
  @moduledoc """
  UADP (UA Datagram Protocol) NetworkMessage encoding/decoding per Part 14, §7.2.2.

  Binary format follows the UADP specification exactly:
  - NetworkMessage Header (version+flags nibbles, optional ExtendedFlags1/2, PublisherId, DataSetClassId)
  - GroupHeader (GroupFlags byte + conditional fields)
  - PayloadHeader (Count byte + DataSetWriterIds)
  - Extended NetworkMessage Header (Timestamp, PicoSeconds)
  - Payload (optional Sizes + DataSetMessages)

  Each DataSetMessage has its own header (DataSetFlags1/2) and body
  (KeyFrame, DeltaFrame, Event, or KeepAlive).
  """

  import Bitwise

  alias ExOpcua.Encoding.Variant, as: VariantEncoding
  alias ExOpcua.Types.Variant

  # --- Structs ---

  defmodule NetworkMessage do
    @moduledoc "UADP NetworkMessage per Part 14, Table 154."

    defstruct [
      :publisher_id,
      :dataset_class_id,
      :group_header,
      :payload_header,
      :timestamp,
      :pico_seconds,
      :security,
      version: 1,
      dataset_messages: []
    ]
  end

  defmodule GroupHeader do
    @moduledoc "UADP GroupHeader per Part 14. Each field is optional (nil = not present)."

    defstruct [
      :writer_group_id,
      :group_version,
      :network_message_number,
      :sequence_number
    ]
  end

  defmodule DataSetMessage do
    @moduledoc "UADP DataSetMessage per Part 14, Table 162+."

    defstruct [
      :sequence_number,
      :status,
      :config_major_version,
      :config_minor_version,
      :timestamp,
      :pico_seconds,
      valid: true,
      field_encoding: :variant,
      message_type: :key_frame,
      fields: []
    ]
  end

  # --- Encoding ---

  @doc "Encode a NetworkMessage to binary."
  def encode_network_message(%NetworkMessage{} = msg) do
    flags = compute_msg_flags(msg)

    count =
      if flags.has_payload_header,
        do: length(msg.payload_header),
        else: length(msg.dataset_messages)

    parts =
      [encode_byte0(msg, flags)]
      |> append_if(flags.need_ef1, fn -> encode_ef1(flags) end)
      |> append_if(flags.has_publisher_id, fn -> encode_publisher_id(msg.publisher_id) end)
      |> append_if(flags.has_dataset_class_id, fn -> msg.dataset_class_id end)
      |> append_group_header(msg.group_header, flags.has_group_header)
      |> append_payload_header(msg.payload_header, flags.has_payload_header)
      |> append_if(flags.has_timestamp, fn -> <<msg.timestamp::little-signed-64>> end)
      |> append_if(flags.has_pico_seconds, fn -> <<msg.pico_seconds::little-16>> end)

    parts = parts ++ encode_payload(msg.dataset_messages, flags.has_payload_header, count)

    IO.iodata_to_binary(parts)
  end

  defp compute_msg_flags(%NetworkMessage{} = msg) do
    has_publisher_id = msg.publisher_id != nil
    has_timestamp = msg.timestamp != nil
    has_pico_seconds = has_timestamp and msg.pico_seconds != nil
    has_dataset_class_id = msg.dataset_class_id != nil
    has_security = msg.security != nil
    pub_id_type = if has_publisher_id, do: publisher_id_type_code(msg.publisher_id), else: 0

    %{
      has_publisher_id: has_publisher_id,
      has_group_header: msg.group_header != nil,
      has_payload_header: msg.payload_header != nil,
      has_dataset_class_id: has_dataset_class_id,
      has_timestamp: has_timestamp,
      has_pico_seconds: has_pico_seconds,
      has_security: has_security,
      pub_id_type: pub_id_type,
      need_ef1:
        pub_id_type != 0 or has_dataset_class_id or has_security or
          has_timestamp or has_pico_seconds
    }
  end

  defp encode_byte0(msg, flags) do
    uadp_flags =
      0
      |> set_bit(4, flags.has_publisher_id)
      |> set_bit(5, flags.has_group_header)
      |> set_bit(6, flags.has_payload_header)
      |> set_bit(7, flags.need_ef1)

    <<(uadp_flags &&& 0xF0) ||| (msg.version &&& 0x0F)::8>>
  end

  defp encode_ef1(flags) do
    ef1 =
      (flags.pub_id_type &&& 0x07)
      |> set_bit(3, flags.has_dataset_class_id)
      |> set_bit(4, flags.has_security)
      |> set_bit(5, flags.has_timestamp)
      |> set_bit(6, flags.has_pico_seconds)

    <<ef1::8>>
  end

  defp append_if(parts, false, _fun), do: parts
  defp append_if(parts, true, fun), do: parts ++ [fun.()]

  defp append_group_header(parts, _gh, false), do: parts
  defp append_group_header(parts, gh, true), do: parts ++ encode_group_header(gh)

  defp append_payload_header(parts, _header, false), do: parts

  defp append_payload_header(parts, header, true) do
    count = length(header)
    writer_ids = Enum.map(header, fn id -> <<id::little-16>> end)
    parts ++ [<<count::8>> | writer_ids]
  end

  # --- Decoding ---

  @doc "Decode a NetworkMessage from binary."
  def decode_network_message(<<byte0::8, rest::binary>>) do
    version = byte0 &&& 0x0F
    uadp_flags = byte0 &&& 0xF0

    has_publisher_id = bit?(uadp_flags, 4)
    has_group_header = bit?(uadp_flags, 5)
    has_payload_header = bit?(uadp_flags, 6)
    has_ef1 = bit?(uadp_flags, 7)

    # ExtendedFlags1
    {ef1, rest} =
      if has_ef1 do
        <<ef1::8, rest::binary>> = rest
        {ef1, rest}
      else
        {0, rest}
      end

    pub_id_type_code = ef1 &&& 0x07
    has_dataset_class_id = bit?(ef1, 3)
    _has_security = bit?(ef1, 4)
    has_timestamp = bit?(ef1, 5)
    has_pico_seconds = bit?(ef1, 6)
    has_ef2 = bit?(ef1, 7)

    # ExtendedFlags2
    {_ef2, rest} =
      if has_ef2 do
        <<ef2::8, rest::binary>> = rest
        {ef2, rest}
      else
        {0, rest}
      end

    # PublisherId
    {publisher_id, rest} =
      if has_publisher_id,
        do: decode_publisher_id(pub_id_type_code, rest),
        else: {nil, rest}

    # DataSetClassId
    {dataset_class_id, rest} =
      if has_dataset_class_id do
        <<guid::binary-size(16), rest::binary>> = rest
        {guid, rest}
      else
        {nil, rest}
      end

    # GroupHeader
    {group_header, rest} =
      if has_group_header,
        do: decode_group_header(rest),
        else: {nil, rest}

    # PayloadHeader
    {payload_header, count, rest} =
      if has_payload_header do
        <<cnt::8, rest::binary>> = rest
        {writer_ids, rest} = decode_uint16_list(rest, cnt, [])
        {writer_ids, cnt, rest}
      else
        {nil, 1, rest}
      end

    # Extended NetworkMessage Header
    {timestamp, rest} =
      if has_timestamp do
        <<ts::little-signed-64, rest::binary>> = rest
        {ts, rest}
      else
        {nil, rest}
      end

    {pico_seconds, rest} =
      if has_pico_seconds do
        <<ps::little-16, rest::binary>> = rest
        {ps, rest}
      else
        {nil, rest}
      end

    # SecurityHeader — not implemented yet

    # Payload
    {dataset_messages, rest} = decode_payload(rest, count, has_payload_header)

    {:ok,
     %NetworkMessage{
       version: version,
       publisher_id: publisher_id,
       dataset_class_id: dataset_class_id,
       group_header: group_header,
       payload_header: payload_header,
       timestamp: timestamp,
       pico_seconds: pico_seconds,
       dataset_messages: dataset_messages
     }, rest}
  end

  def decode_network_message(_), do: {:error, :insufficient_data}

  # --- Publisher ID ---

  defp publisher_id_type_code({:byte, _}), do: 0
  defp publisher_id_type_code({:uint16, _}), do: 1
  defp publisher_id_type_code({:uint32, _}), do: 2
  defp publisher_id_type_code({:uint64, _}), do: 3
  defp publisher_id_type_code({:string, _}), do: 4

  defp encode_publisher_id({:byte, v}), do: <<v::8>>
  defp encode_publisher_id({:uint16, v}), do: <<v::little-16>>
  defp encode_publisher_id({:uint32, v}), do: <<v::little-32>>
  defp encode_publisher_id({:uint64, v}), do: <<v::little-64>>

  defp encode_publisher_id({:string, v}) do
    len = byte_size(v)
    <<len::little-signed-32, v::binary>>
  end

  defp decode_publisher_id(0, <<v::8, rest::binary>>), do: {{:byte, v}, rest}
  defp decode_publisher_id(1, <<v::little-16, rest::binary>>), do: {{:uint16, v}, rest}
  defp decode_publisher_id(2, <<v::little-32, rest::binary>>), do: {{:uint32, v}, rest}
  defp decode_publisher_id(3, <<v::little-64, rest::binary>>), do: {{:uint64, v}, rest}

  defp decode_publisher_id(4, <<len::little-signed-32, v::binary-size(len), rest::binary>>), do: {{:string, v}, rest}

  # --- GroupHeader ---

  defp encode_group_header(%GroupHeader{} = gh) do
    group_flags =
      0
      |> set_bit(0, gh.writer_group_id != nil)
      |> set_bit(1, gh.group_version != nil)
      |> set_bit(2, gh.network_message_number != nil)
      |> set_bit(3, gh.sequence_number != nil)

    parts = [<<group_flags::8>>]

    parts =
      if gh.writer_group_id == nil,
        do: parts,
        else: parts ++ [<<gh.writer_group_id::little-16>>]

    parts =
      if gh.group_version == nil,
        do: parts,
        else: parts ++ [<<gh.group_version::little-32>>]

    parts =
      if gh.network_message_number == nil,
        do: parts,
        else: parts ++ [<<gh.network_message_number::little-16>>]

    if gh.sequence_number == nil,
      do: parts,
      else: parts ++ [<<gh.sequence_number::little-16>>]
  end

  defp decode_group_header(<<group_flags::8, rest::binary>>) do
    {writer_group_id, rest} =
      if bit?(group_flags, 0) do
        <<v::little-16, rest::binary>> = rest
        {v, rest}
      else
        {nil, rest}
      end

    {group_version, rest} =
      if bit?(group_flags, 1) do
        <<v::little-32, rest::binary>> = rest
        {v, rest}
      else
        {nil, rest}
      end

    {network_message_number, rest} =
      if bit?(group_flags, 2) do
        <<v::little-16, rest::binary>> = rest
        {v, rest}
      else
        {nil, rest}
      end

    {sequence_number, rest} =
      if bit?(group_flags, 3) do
        <<v::little-16, rest::binary>> = rest
        {v, rest}
      else
        {nil, rest}
      end

    {%GroupHeader{
       writer_group_id: writer_group_id,
       group_version: group_version,
       network_message_number: network_message_number,
       sequence_number: sequence_number
     }, rest}
  end

  # --- Payload ---

  defp encode_payload(dataset_messages, has_payload_header, count) do
    encoded = Enum.map(dataset_messages, &encode_dataset_message/1)

    if has_payload_header and count > 1 do
      sizes = Enum.map(encoded, fn msg_bin -> <<byte_size(msg_bin)::little-16>> end)
      sizes ++ encoded
    else
      encoded
    end
  end

  defp decode_payload(rest, count, has_payload_header) do
    {sizes, rest} =
      if has_payload_header and count > 1,
        do: decode_uint16_list(rest, count, []),
        else: {nil, rest}

    if sizes do
      decode_dataset_messages_with_sizes(rest, sizes, [])
    else
      decode_dataset_messages(rest, count, [])
    end
  end

  defp decode_dataset_messages_with_sizes(rest, [], acc), do: {Enum.reverse(acc), rest}

  defp decode_dataset_messages_with_sizes(rest, [size | sizes], acc) do
    <<msg_bin::binary-size(^size), rest::binary>> = rest
    {:ok, msg, _padding} = decode_dataset_message(msg_bin)
    decode_dataset_messages_with_sizes(rest, sizes, [msg | acc])
  end

  defp decode_dataset_messages(rest, 0, acc), do: {Enum.reverse(acc), rest}

  defp decode_dataset_messages(rest, count, acc) do
    {:ok, msg, rest} = decode_dataset_message(rest)
    decode_dataset_messages(rest, count - 1, [msg | acc])
  end

  # --- DataSetMessage Encoding ---

  defp encode_dataset_message(%DataSetMessage{} = ds) do
    {flags1, flags2} = encode_ds_flags(ds)

    parts =
      [<<flags1::8>>]
      |> append_if(flags2 != nil, fn -> <<flags2::8>> end)

    parts =
      parts
      |> encode_ds_optional_fields(ds)
      |> Kernel.++(encode_dataset_message_body(ds))

    IO.iodata_to_binary(parts)
  end

  defp encode_ds_flags(%DataSetMessage{} = ds) do
    field_enc = field_encoding_bits(ds.field_encoding)
    msg_type = message_type_bits(ds.message_type)
    has_timestamp = ds.timestamp != nil
    has_pico = has_timestamp and ds.pico_seconds != nil
    need_flags2 = msg_type != 0 or has_timestamp or has_pico

    flags1 =
      0
      |> set_bit(0, ds.valid)
      |> bor(field_enc <<< 1)
      |> set_bit(3, ds.sequence_number != nil)
      |> set_bit(4, ds.status != nil)
      |> set_bit(5, ds.config_major_version != nil)
      |> set_bit(6, ds.config_minor_version != nil)
      |> set_bit(7, need_flags2)

    flags2 =
      if need_flags2 do
        (msg_type &&& 0x0F)
        |> set_bit(4, has_timestamp)
        |> set_bit(5, has_pico)
      end

    {flags1, flags2}
  end

  defp encode_ds_optional_fields(parts, %DataSetMessage{} = ds) do
    has_timestamp = ds.timestamp != nil

    parts
    |> append_if(ds.sequence_number != nil, fn -> <<ds.sequence_number::little-16>> end)
    |> append_if(has_timestamp, fn -> <<ds.timestamp::little-signed-64>> end)
    |> append_if(has_timestamp and ds.pico_seconds != nil, fn -> <<ds.pico_seconds::little-16>> end)
    |> append_if(ds.status != nil, fn -> <<ds.status::little-16>> end)
    |> append_if(ds.config_major_version != nil, fn -> <<ds.config_major_version::little-32>> end)
    |> append_if(ds.config_minor_version != nil, fn -> <<ds.config_minor_version::little-32>> end)
  end

  defp encode_dataset_message_body(%DataSetMessage{message_type: :keep_alive}), do: []

  defp encode_dataset_message_body(%DataSetMessage{message_type: type, field_encoding: encoding, fields: fields})
       when type in [:key_frame, :event] do
    field_count = length(fields)
    encoded_fields = Enum.map(fields, &encode_field(&1, encoding))
    [<<field_count::little-16>> | encoded_fields]
  end

  defp encode_dataset_message_body(%DataSetMessage{
         message_type: :delta_frame,
         field_encoding: encoding,
         fields: fields
       }) do
    field_count = length(fields)

    encoded_fields =
      Enum.map(fields, fn {index, value} ->
        [<<index::little-16>>, encode_field(value, encoding)]
      end)

    [<<field_count::little-16>> | encoded_fields]
  end

  defp encode_field(%Variant{} = value, :variant), do: VariantEncoding.encode_variant(value)
  defp encode_field(value, :data_value), do: VariantEncoding.encode_data_value(value)
  defp encode_field(value, :raw_data) when is_binary(value), do: value

  # --- DataSetMessage Decoding ---

  defp decode_dataset_message(<<flags1::8, rest::binary>>) do
    valid = bit?(flags1, 0)
    field_encoding = field_encoding_from_bits(flags1 >>> 1 &&& 0x03)
    has_seq = bit?(flags1, 3)
    has_status = bit?(flags1, 4)
    has_major = bit?(flags1, 5)
    has_minor = bit?(flags1, 6)
    has_flags2 = bit?(flags1, 7)

    {flags2, rest} =
      if has_flags2 do
        <<f2::8, rest::binary>> = rest
        {f2, rest}
      else
        {0, rest}
      end

    msg_type = message_type_from_bits(flags2 &&& 0x0F)
    has_timestamp = bit?(flags2, 4)
    has_pico = bit?(flags2, 5)

    # Per Table 162 field order
    {seq, rest} = maybe_decode_uint16(rest, has_seq)
    {timestamp, rest} = maybe_decode_int64(rest, has_timestamp)
    {pico, rest} = maybe_decode_uint16(rest, has_pico)
    {status, rest} = maybe_decode_uint16(rest, has_status)
    {major, rest} = maybe_decode_uint32(rest, has_major)
    {minor, rest} = maybe_decode_uint32(rest, has_minor)

    {fields, rest} = decode_dataset_message_body(rest, msg_type, field_encoding)

    {:ok,
     %DataSetMessage{
       valid: valid,
       field_encoding: field_encoding,
       sequence_number: seq,
       status: status,
       config_major_version: major,
       config_minor_version: minor,
       timestamp: timestamp,
       pico_seconds: pico,
       message_type: msg_type,
       fields: fields
     }, rest}
  end

  defp decode_dataset_message_body(rest, :keep_alive, _encoding), do: {[], rest}

  defp decode_dataset_message_body(rest, type, encoding) when type in [:key_frame, :event] do
    <<field_count::little-16, rest::binary>> = rest
    decode_fields(rest, field_count, encoding, [])
  end

  defp decode_dataset_message_body(rest, :delta_frame, encoding) do
    <<field_count::little-16, rest::binary>> = rest
    decode_delta_fields(rest, field_count, encoding, [])
  end

  defp decode_fields(rest, 0, _encoding, acc), do: {Enum.reverse(acc), rest}

  defp decode_fields(rest, count, :variant, acc) do
    {:ok, variant, rest} = VariantEncoding.decode_variant(rest)
    decode_fields(rest, count - 1, :variant, [variant | acc])
  end

  defp decode_fields(rest, count, :data_value, acc) do
    {:ok, dv, rest} = VariantEncoding.decode_data_value(rest)
    decode_fields(rest, count - 1, :data_value, [dv | acc])
  end

  defp decode_delta_fields(rest, 0, _encoding, acc), do: {Enum.reverse(acc), rest}

  defp decode_delta_fields(rest, count, encoding, acc) do
    <<index::little-16, rest::binary>> = rest

    {value, rest} =
      case encoding do
        :variant ->
          {:ok, v, rest} = VariantEncoding.decode_variant(rest)
          {v, rest}

        :data_value ->
          {:ok, dv, rest} = VariantEncoding.decode_data_value(rest)
          {dv, rest}
      end

    decode_delta_fields(rest, count - 1, encoding, [{index, value} | acc])
  end

  # --- Helpers ---

  defp set_bit(flags, bit, true), do: flags ||| 1 <<< bit
  defp set_bit(flags, _bit, false), do: flags

  defp bit?(flags, bit), do: (flags &&& 1 <<< bit) != 0

  defp field_encoding_bits(:variant), do: 0
  defp field_encoding_bits(:raw_data), do: 1
  defp field_encoding_bits(:data_value), do: 2

  defp field_encoding_from_bits(0), do: :variant
  defp field_encoding_from_bits(1), do: :raw_data
  defp field_encoding_from_bits(2), do: :data_value

  defp message_type_bits(:key_frame), do: 0
  defp message_type_bits(:delta_frame), do: 1
  defp message_type_bits(:event), do: 2
  defp message_type_bits(:keep_alive), do: 3

  defp message_type_from_bits(0), do: :key_frame
  defp message_type_from_bits(1), do: :delta_frame
  defp message_type_from_bits(2), do: :event
  defp message_type_from_bits(3), do: :keep_alive

  defp maybe_decode_uint16(rest, false), do: {nil, rest}
  defp maybe_decode_uint16(<<v::little-16, rest::binary>>, true), do: {v, rest}

  defp maybe_decode_uint32(rest, false), do: {nil, rest}
  defp maybe_decode_uint32(<<v::little-32, rest::binary>>, true), do: {v, rest}

  defp maybe_decode_int64(rest, false), do: {nil, rest}
  defp maybe_decode_int64(<<v::little-signed-64, rest::binary>>, true), do: {v, rest}

  defp decode_uint16_list(rest, 0, acc), do: {Enum.reverse(acc), rest}

  defp decode_uint16_list(<<v::little-16, rest::binary>>, count, acc),
    do: decode_uint16_list(rest, count - 1, [v | acc])
end
