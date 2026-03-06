defmodule ExOpcua.PubSubTest do
  use ExUnit.Case, async: true

  import Bitwise

  alias ExOpcua.PubSub.{DataSetReader, DataSetWriter, ReaderGroup, UADP, WriterGroup}
  alias ExOpcua.PubSub.MQTTTransport
  alias ExOpcua.PubSub.UDPTransport
  alias ExOpcua.Types.DataValue
  alias ExOpcua.Types.{NodeId, Variant}

  describe "UADP NetworkMessage header encoding (Part 14, §7.2.2)" do
    test "byte 0 encodes version in lower nibble and UADPFlags in upper nibble" do
      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [minimal_key_frame()]}

      binary = UADP.encode_network_message(msg)
      <<byte0::8, _rest::binary>> = binary

      # No publisher_id, no group_header, no payload_header, no EF1
      # UADPFlags = 0x00, version = 1 → byte0 = 0x01
      assert byte0 == 0x01
    end

    test "publisher_id sets UADPFlags bit 4 and ExtendedFlags1 for non-byte types" do
      msg = %UADP.NetworkMessage{
        version: 1,
        publisher_id: {:uint16, 100},
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      <<byte0::8, ef1::8, pub_id::little-16, _rest::binary>> = binary

      # bit 4 = PublisherId, bit 7 = EF1 present (because type != byte)
      assert (byte0 &&& 0x10) != 0
      assert (byte0 &&& 0x80) != 0
      # EF1 bits 0-2 = 001 (UInt16)
      assert (ef1 &&& 0x07) == 1
      assert pub_id == 100
    end

    test "byte publisher_id does not require ExtendedFlags1" do
      msg = %UADP.NetworkMessage{
        version: 1,
        publisher_id: {:byte, 42},
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      <<byte0::8, pub_id::8, _rest::binary>> = binary

      # bit 4 = PublisherId set, bit 7 = EF1 not set (byte type = 0, no other EF1 features)
      assert (byte0 &&& 0x10) != 0
      assert (byte0 &&& 0x80) == 0
      assert pub_id == 42
    end

    test "all publisher_id types round-trip" do
      for {type, value} <- [
            {:byte, 255},
            {:uint16, 12_345},
            {:uint32, 1_000_000},
            {:uint64, 9_999_999_999},
            {:string, "my-publisher"}
          ] do
        msg = %UADP.NetworkMessage{
          version: 1,
          publisher_id: {type, value},
          dataset_messages: [minimal_key_frame()]
        }

        binary = UADP.encode_network_message(msg)
        {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
        assert decoded.publisher_id == {type, value}
      end
    end

    test "group_header sets UADPFlags bit 5" do
      msg = %UADP.NetworkMessage{
        version: 1,
        group_header: %UADP.GroupHeader{writer_group_id: 1},
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      <<byte0::8, _rest::binary>> = binary
      assert (byte0 &&& 0x20) != 0
    end

    test "payload_header sets UADPFlags bit 6" do
      msg = %UADP.NetworkMessage{
        version: 1,
        payload_header: [10],
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      <<byte0::8, _rest::binary>> = binary
      assert (byte0 &&& 0x40) != 0
    end

    test "dataset_class_id sets ExtendedFlags1 bit 3" do
      guid = :crypto.strong_rand_bytes(16)

      msg = %UADP.NetworkMessage{
        version: 1,
        dataset_class_id: guid,
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      <<_byte0::8, ef1::8, _rest::binary>> = binary
      assert (ef1 &&& 0x08) != 0
    end

    test "timestamp sets ExtendedFlags1 bit 5" do
      msg = %UADP.NetworkMessage{
        version: 1,
        timestamp: 132_500_000_000_000_000,
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      <<_byte0::8, ef1::8, _rest::binary>> = binary
      assert (ef1 &&& 0x20) != 0
    end

    test "pico_seconds requires timestamp and sets ExtendedFlags1 bit 6" do
      msg = %UADP.NetworkMessage{
        version: 1,
        timestamp: 132_500_000_000_000_000,
        pico_seconds: 5000,
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      <<_byte0::8, ef1::8, _rest::binary>> = binary
      assert (ef1 &&& 0x40) != 0
    end

    test "pico_seconds without timestamp is ignored" do
      msg = %UADP.NetworkMessage{
        version: 1,
        pico_seconds: 5000,
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
      assert decoded.pico_seconds == nil
    end
  end

  describe "UADP GroupHeader encoding (Part 14, GroupFlags)" do
    test "GroupFlags byte controls which fields are present" do
      gh = %UADP.GroupHeader{writer_group_id: 5}

      msg = %UADP.NetworkMessage{
        version: 1,
        group_header: gh,
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      assert decoded.group_header.writer_group_id == 5
      assert decoded.group_header.group_version == nil
      assert decoded.group_header.network_message_number == nil
      assert decoded.group_header.sequence_number == nil
    end

    test "all GroupHeader fields round-trip when present" do
      gh = %UADP.GroupHeader{
        writer_group_id: 5,
        group_version: 12_345,
        network_message_number: 7,
        sequence_number: 42
      }

      msg = %UADP.NetworkMessage{
        version: 1,
        group_header: gh,
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      assert decoded.group_header.writer_group_id == 5
      assert decoded.group_header.group_version == 12_345
      assert decoded.group_header.network_message_number == 7
      assert decoded.group_header.sequence_number == 42
    end

    test "empty GroupHeader has only GroupFlags byte (all zeros)" do
      gh = %UADP.GroupHeader{}

      msg = %UADP.NetworkMessage{
        version: 1,
        group_header: gh,
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      assert decoded.group_header.writer_group_id == nil
      assert decoded.group_header.group_version == nil
    end
  end

  describe "UADP PayloadHeader encoding (Part 14, Table 160)" do
    test "PayloadHeader contains count (Byte) and DataSetWriterIds (UInt16[])" do
      msg = %UADP.NetworkMessage{
        version: 1,
        payload_header: [10, 20],
        dataset_messages: [minimal_key_frame(), minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      assert decoded.payload_header == [10, 20]
      assert length(decoded.dataset_messages) == 2
    end

    test "single-message PayloadHeader omits sizes array" do
      msg = %UADP.NetworkMessage{
        version: 1,
        payload_header: [10],
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      assert decoded.payload_header == [10]
      assert length(decoded.dataset_messages) == 1
    end

    test "multi-message payload includes sizes array (UInt16[])" do
      ds1 = %UADP.DataSetMessage{
        valid: true,
        field_encoding: :variant,
        message_type: :key_frame,
        fields: [%Variant{type: :double, value: 1.0}]
      }

      ds2 = %UADP.DataSetMessage{
        valid: true,
        field_encoding: :variant,
        message_type: :key_frame,
        sequence_number: 5,
        fields: [%Variant{type: :int32, value: 42}, %Variant{type: :boolean, value: true}]
      }

      msg = %UADP.NetworkMessage{
        version: 1,
        payload_header: [1, 2],
        dataset_messages: [ds1, ds2]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      assert decoded.payload_header == [1, 2]
      [d1, d2] = decoded.dataset_messages
      assert length(d1.fields) == 1
      assert length(d2.fields) == 2
      assert d2.sequence_number == 5
    end

    test "no PayloadHeader defaults to single message" do
      msg = %UADP.NetworkMessage{
        version: 1,
        dataset_messages: [minimal_key_frame()]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      assert decoded.payload_header == nil
      assert length(decoded.dataset_messages) == 1
    end
  end

  describe "UADP DataSetMessage encoding (Part 14, Table 162)" do
    test "DataSetFlags1 bit 0 = valid flag" do
      ds = %UADP.DataSetMessage{valid: false, message_type: :key_frame, fields: []}

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      assert decoded.dataset_messages |> hd() |> Map.get(:valid) == false
    end

    test "field encoding bits 1-2: variant=00, raw_data=01, data_value=10" do
      for encoding <- [:variant, :data_value] do
        fields =
          case encoding do
            :variant -> [%Variant{type: :int32, value: 1}]
            :data_value -> [%DataValue{value: %Variant{type: :int32, value: 1}}]
          end

        ds = %UADP.DataSetMessage{
          valid: true,
          field_encoding: encoding,
          message_type: :key_frame,
          fields: fields
        }

        msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
        binary = UADP.encode_network_message(msg)
        {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
        assert hd(decoded.dataset_messages).field_encoding == encoding
      end
    end

    test "sequence_number sets DataSetFlags1 bit 3" do
      ds = %UADP.DataSetMessage{
        valid: true,
        sequence_number: 42,
        message_type: :key_frame,
        fields: []
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
      assert hd(decoded.dataset_messages).sequence_number == 42
    end

    test "status sets DataSetFlags1 bit 4" do
      ds = %UADP.DataSetMessage{
        valid: true,
        status: 0x0080,
        message_type: :key_frame,
        fields: []
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
      assert hd(decoded.dataset_messages).status == 0x0080
    end

    test "config versions set DataSetFlags1 bits 5-6" do
      ds = %UADP.DataSetMessage{
        valid: true,
        config_major_version: 100,
        config_minor_version: 200,
        message_type: :key_frame,
        fields: []
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
      assert hd(decoded.dataset_messages).config_major_version == 100
      assert hd(decoded.dataset_messages).config_minor_version == 200
    end

    test "DataSetFlags2 present when message_type != key_frame or has timestamp" do
      ds = %UADP.DataSetMessage{
        valid: true,
        message_type: :keep_alive,
        fields: []
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
      assert hd(decoded.dataset_messages).message_type == :keep_alive
    end

    test "DataSetMessage timestamp and pico_seconds in DataSetFlags2" do
      ds = %UADP.DataSetMessage{
        valid: true,
        message_type: :key_frame,
        timestamp: 132_500_000_000_000_000,
        pico_seconds: 1234,
        fields: []
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
      assert hd(decoded.dataset_messages).timestamp == 132_500_000_000_000_000
      assert hd(decoded.dataset_messages).pico_seconds == 1234
    end
  end

  describe "UADP DataSetMessage body types (Part 14, Tables 163-165)" do
    test "KeyFrame: FieldCount + Variant[] fields" do
      ds = %UADP.DataSetMessage{
        valid: true,
        message_type: :key_frame,
        field_encoding: :variant,
        fields: [
          %Variant{type: :double, value: 42.0},
          %Variant{type: :boolean, value: true},
          %Variant{type: :string, value: "hello"}
        ]
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      [decoded_ds] = decoded.dataset_messages
      assert decoded_ds.message_type == :key_frame
      assert length(decoded_ds.fields) == 3
      [f1, f2, f3] = decoded_ds.fields
      assert f1.type == :double and f1.value == 42.0
      assert f2.type == :boolean and f2.value == true
      assert f3.type == :string and f3.value == "hello"
    end

    test "DeltaFrame: FieldCount + (FieldIndex UInt16 + Variant)[] fields" do
      ds = %UADP.DataSetMessage{
        valid: true,
        message_type: :delta_frame,
        field_encoding: :variant,
        fields: [
          {0, %Variant{type: :int32, value: 99}},
          {5, %Variant{type: :double, value: 3.14}}
        ]
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      [decoded_ds] = decoded.dataset_messages
      assert decoded_ds.message_type == :delta_frame
      assert length(decoded_ds.fields) == 2
      [{idx1, v1}, {idx2, v2}] = decoded_ds.fields
      assert idx1 == 0 and v1.value == 99
      assert idx2 == 5 and v2.value == 3.14
    end

    test "Event: FieldCount + Variant[] fields (always variant encoding)" do
      ds = %UADP.DataSetMessage{
        valid: true,
        message_type: :event,
        field_encoding: :variant,
        fields: [
          %Variant{type: :string, value: "EventType"},
          %Variant{type: :uint32, value: 1000}
        ]
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      [decoded_ds] = decoded.dataset_messages
      assert decoded_ds.message_type == :event
      assert length(decoded_ds.fields) == 2
    end

    test "KeepAlive: header only, no body fields" do
      ds = %UADP.DataSetMessage{
        valid: true,
        message_type: :keep_alive,
        fields: []
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      [decoded_ds] = decoded.dataset_messages
      assert decoded_ds.message_type == :keep_alive
      assert decoded_ds.fields == []
    end

    test "DataValue field encoding round-trips" do
      dv = %DataValue{
        value: %Variant{type: :double, value: 25.5},
        status: 0,
        source_timestamp: nil,
        server_timestamp: nil,
        source_picoseconds: 0,
        server_picoseconds: 0
      }

      ds = %UADP.DataSetMessage{
        valid: true,
        message_type: :key_frame,
        field_encoding: :data_value,
        fields: [dv]
      }

      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [ds]}
      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      [decoded_ds] = decoded.dataset_messages
      assert decoded_ds.field_encoding == :data_value
      [decoded_dv] = decoded_ds.fields
      assert decoded_dv.value.type == :double
      assert decoded_dv.value.value == 25.5
    end
  end

  describe "UADP full NetworkMessage round-trip" do
    test "complete message with all optional sections" do
      guid = :crypto.strong_rand_bytes(16)

      msg = %UADP.NetworkMessage{
        version: 1,
        publisher_id: {:uint32, 999},
        dataset_class_id: guid,
        group_header: %UADP.GroupHeader{
          writer_group_id: 5,
          group_version: 12_345,
          network_message_number: 1,
          sequence_number: 42
        },
        payload_header: [10],
        timestamp: 132_500_000_000_000_000,
        pico_seconds: 5000,
        dataset_messages: [
          %UADP.DataSetMessage{
            valid: true,
            sequence_number: 7,
            message_type: :key_frame,
            field_encoding: :variant,
            fields: [
              %Variant{type: :double, value: 99.9},
              %Variant{type: :int32, value: -42}
            ]
          }
        ]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      assert decoded.version == 1
      assert decoded.publisher_id == {:uint32, 999}
      assert decoded.dataset_class_id == guid
      assert decoded.group_header.writer_group_id == 5
      assert decoded.group_header.sequence_number == 42
      assert decoded.payload_header == [10]
      assert decoded.timestamp == 132_500_000_000_000_000
      assert decoded.pico_seconds == 5000

      [ds] = decoded.dataset_messages
      assert ds.sequence_number == 7
      assert [f1, f2] = ds.fields
      assert f1.value == 99.9
      assert f2.value == -42
    end

    test "minimal message with no optional features" do
      msg = %UADP.NetworkMessage{version: 1, dataset_messages: [minimal_key_frame()]}

      binary = UADP.encode_network_message(msg)
      assert byte_size(binary) > 0
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
      assert decoded.version == 1
      assert decoded.publisher_id == nil
      assert decoded.group_header == nil
      assert decoded.payload_header == nil
    end

    test "empty payload (zero fields)" do
      msg = %UADP.NetworkMessage{
        version: 1,
        publisher_id: {:uint16, 1},
        dataset_messages: [
          %UADP.DataSetMessage{valid: true, message_type: :key_frame, fields: []}
        ]
      }

      binary = UADP.encode_network_message(msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
      assert hd(decoded.dataset_messages).fields == []
    end
  end

  describe "DataSetWriter" do
    test "creates writer from field definitions" do
      writer =
        DataSetWriter.new(
          id: 1,
          name: "Writer1",
          fields: [
            %{name: "Temperature", node_id: %NodeId{namespace: 1, type: :numeric, value: 100}},
            %{name: "Pressure", node_id: %NodeId{namespace: 1, type: :numeric, value: 101}}
          ]
        )

      assert writer.id == 1
      assert writer.name == "Writer1"
      assert length(writer.fields) == 2
    end

    test "produces KeyFrame DataSetMessage with Variant fields" do
      writer =
        DataSetWriter.new(
          id: 1,
          name: "Writer1",
          fields: [
            %{name: "Temp", node_id: %NodeId{namespace: 1, type: :numeric, value: 100}}
          ]
        )

      values = %{
        %NodeId{namespace: 1, type: :numeric, value: 100} => %Variant{type: :double, value: 25.0}
      }

      {writer, ds_msg} = DataSetWriter.publish(writer, values)
      assert ds_msg.message_type == :key_frame
      assert ds_msg.field_encoding == :variant
      assert [%Variant{type: :double, value: 25.0}] = ds_msg.fields
      assert writer.sequence_number == 2
    end

    test "missing value produces null Variant" do
      writer =
        DataSetWriter.new(
          id: 1,
          name: "W1",
          fields: [
            %{name: "Val", node_id: %NodeId{namespace: 1, type: :numeric, value: 999}}
          ]
        )

      {_writer, ds_msg} = DataSetWriter.publish(writer, %{})
      assert [%Variant{type: :null, value: nil}] = ds_msg.fields
    end
  end

  describe "DataSetReader" do
    test "creates reader with field mapping" do
      reader =
        DataSetReader.new(
          name: "Reader1",
          publisher_id: {:uint16, 1},
          writer_group_id: 1,
          data_set_writer_id: 1,
          fields: [
            %{name: "Temp", target_node_id: %NodeId{namespace: 2, type: :numeric, value: 100}},
            %{name: "Pressure", target_node_id: %NodeId{namespace: 2, type: :numeric, value: 101}}
          ]
        )

      assert reader.name == "Reader1"
      assert length(reader.fields) == 2
    end

    test "processes KeyFrame DataSetMessage by position" do
      reader =
        DataSetReader.new(
          name: "Reader1",
          publisher_id: {:uint16, 1},
          writer_group_id: 1,
          data_set_writer_id: 1,
          fields: [
            %{name: "Temp", target_node_id: %NodeId{namespace: 2, type: :numeric, value: 100}}
          ]
        )

      ds_msg = %UADP.DataSetMessage{
        valid: true,
        message_type: :key_frame,
        fields: [%Variant{type: :double, value: 25.0}]
      }

      {:ok, updates} = DataSetReader.process(reader, 1, ds_msg)
      assert [{%NodeId{namespace: 2, type: :numeric, value: 100}, %Variant{type: :double, value: 25.0}}] = updates
    end

    test "rejects message from wrong writer_id" do
      reader =
        DataSetReader.new(
          name: "Reader1",
          publisher_id: {:uint16, 1},
          writer_group_id: 1,
          data_set_writer_id: 1,
          fields: []
        )

      ds_msg = %UADP.DataSetMessage{valid: true, message_type: :key_frame, fields: []}
      assert {:error, :writer_mismatch} = DataSetReader.process(reader, 99, ds_msg)
    end
  end

  describe "WriterGroup" do
    test "creates writer group with writers" do
      group =
        WriterGroup.new(
          id: 1,
          name: "Group1",
          publishing_interval: 1000.0,
          writers: [
            DataSetWriter.new(id: 1, name: "W1", fields: []),
            DataSetWriter.new(id: 2, name: "W2", fields: [])
          ]
        )

      assert group.id == 1
      assert length(group.writers) == 2
    end

    test "produces NetworkMessage with PayloadHeader containing writer IDs" do
      writer =
        DataSetWriter.new(
          id: 7,
          name: "W1",
          fields: [
            %{name: "Val", node_id: %NodeId{namespace: 1, type: :numeric, value: 1}}
          ]
        )

      group =
        WriterGroup.new(
          id: 1,
          name: "Group1",
          publisher_id: {:uint16, 1},
          writers: [writer]
        )

      values = %{
        %NodeId{namespace: 1, type: :numeric, value: 1} => %Variant{type: :int32, value: 42}
      }

      {group, net_msg} = WriterGroup.publish(group, values)
      assert %UADP.NetworkMessage{} = net_msg
      assert net_msg.publisher_id == {:uint16, 1}
      assert net_msg.payload_header == [7]
      assert length(net_msg.dataset_messages) == 1
      assert group.sequence_number == 2

      # Verify it encodes/decodes correctly
      binary = UADP.encode_network_message(net_msg)
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)
      assert decoded.payload_header == [7]
    end
  end

  describe "UDPTransport" do
    test "creates transport config" do
      config =
        UDPTransport.new(
          multicast_address: {239, 0, 0, 1},
          port: 4840,
          interface: {0, 0, 0, 0}
        )

      assert config.multicast_address == {239, 0, 0, 1}
      assert config.port == 4840
      assert config.interface == {0, 0, 0, 0}
    end

    test "opens and closes a socket" do
      config =
        UDPTransport.new(
          multicast_address: {239, 0, 0, 1},
          port: 0,
          interface: {0, 0, 0, 0}
        )

      {:ok, transport} = UDPTransport.open(config)
      assert transport.socket != nil
      :ok = UDPTransport.close(transport)
    end

    test "send and receive via multicast" do
      config =
        UDPTransport.new(
          multicast_address: {239, 0, 0, 1},
          port: 0,
          interface: {0, 0, 0, 0}
        )

      {:ok, transport} = UDPTransport.open(config)
      {:ok, port} = :inet.port(transport.socket)

      net_msg = %UADP.NetworkMessage{
        version: 1,
        publisher_id: {:uint16, 1},
        payload_header: [10],
        dataset_messages: [minimal_key_frame()]
      }

      :ok = UDPTransport.send(transport, net_msg, {{127, 0, 0, 1}, port})

      assert {:ok, received_msg} = UDPTransport.receive(transport, 1000)
      assert received_msg.version == 1
      assert received_msg.publisher_id == {:uint16, 1}
      :ok = UDPTransport.close(transport)
    end
  end

  describe "MQTTTransport" do
    test "defines transport config" do
      config =
        MQTTTransport.new(
          broker_url: "mqtt://localhost:1883",
          topic_prefix: "opcua/data",
          client_id: "test_client"
        )

      assert config.broker_url == "mqtt://localhost:1883"
      assert config.topic_prefix == "opcua/data"
      assert config.client_id == "test_client"
    end

    test "builds topic from writer group" do
      config =
        MQTTTransport.new(
          broker_url: "mqtt://localhost:1883",
          topic_prefix: "opcua/data",
          client_id: "test_client"
        )

      topic = MQTTTransport.build_topic(config, {:uint16, 1}, 5)
      assert topic == "opcua/data/1/5"
    end

    test "encodes message for MQTT publish" do
      net_msg = %UADP.NetworkMessage{
        version: 1,
        publisher_id: {:uint16, 1},
        payload_header: [1],
        dataset_messages: [minimal_key_frame()]
      }

      {:ok, payload} = MQTTTransport.encode_payload(net_msg)
      assert is_binary(payload)

      {:ok, decoded, _rest} = UADP.decode_network_message(payload)
      assert decoded.publisher_id == {:uint16, 1}
    end

    test "uses adapter behaviour for publish/subscribe" do
      defmodule TestAdapter do
        @behaviour MQTTTransport.Adapter

        @impl true
        def connect(_opts), do: {:ok, :test_conn}

        @impl true
        def publish(:test_conn, topic, payload) do
          send(self(), {:mqtt_published, topic, payload})
          :ok
        end

        @impl true
        def subscribe(:test_conn, topic, callback) do
          send(self(), {:mqtt_subscribed, topic, callback})
          :ok
        end

        @impl true
        def disconnect(:test_conn), do: :ok
      end

      config =
        MQTTTransport.new(
          broker_url: "mqtt://localhost:1883",
          topic_prefix: "opcua",
          client_id: "test",
          adapter: TestAdapter
        )

      {:ok, conn} = MQTTTransport.connect(config)
      assert conn.connection == :test_conn

      net_msg = %UADP.NetworkMessage{
        version: 1,
        publisher_id: {:uint16, 1},
        payload_header: [1],
        dataset_messages: [minimal_key_frame()]
      }

      :ok = MQTTTransport.publish_message(conn, net_msg, 1)
      assert_receive {:mqtt_published, "opcua/1/1", _payload}

      :ok = MQTTTransport.subscribe_topic(conn, {:uint16, 1}, 1, fn _msg -> :ok end)
      assert_receive {:mqtt_subscribed, "opcua/1/1", _}

      :ok = MQTTTransport.disconnect(conn)
    end
  end

  describe "ReaderGroup" do
    test "creates reader group with readers" do
      group =
        ReaderGroup.new(
          name: "RG1",
          readers: [
            DataSetReader.new(
              name: "R1",
              publisher_id: {:uint16, 1},
              writer_group_id: 1,
              data_set_writer_id: 1,
              fields: []
            )
          ]
        )

      assert group.name == "RG1"
      assert length(group.readers) == 1
    end

    test "dispatches NetworkMessage to matching readers using PayloadHeader writer IDs" do
      reader =
        DataSetReader.new(
          name: "R1",
          publisher_id: {:uint16, 1},
          writer_group_id: 1,
          data_set_writer_id: 1,
          fields: [
            %{name: "Val", target_node_id: %NodeId{namespace: 2, type: :numeric, value: 1}}
          ]
        )

      group = ReaderGroup.new(name: "RG1", readers: [reader])

      net_msg = %UADP.NetworkMessage{
        version: 1,
        publisher_id: {:uint16, 1},
        payload_header: [1],
        dataset_messages: [
          %UADP.DataSetMessage{
            valid: true,
            message_type: :key_frame,
            fields: [%Variant{type: :int32, value: 99}]
          }
        ]
      }

      {:ok, all_updates} = ReaderGroup.process_network_message(group, net_msg)

      assert [{%NodeId{namespace: 2, type: :numeric, value: 1}, %Variant{type: :int32, value: 99}}] =
               all_updates
    end

    test "no match when writer_id differs" do
      reader =
        DataSetReader.new(
          name: "R1",
          publisher_id: {:uint16, 1},
          writer_group_id: 1,
          data_set_writer_id: 99,
          fields: [
            %{name: "Val", target_node_id: %NodeId{namespace: 2, type: :numeric, value: 1}}
          ]
        )

      group = ReaderGroup.new(name: "RG1", readers: [reader])

      net_msg = %UADP.NetworkMessage{
        version: 1,
        publisher_id: {:uint16, 1},
        payload_header: [1],
        dataset_messages: [
          %UADP.DataSetMessage{
            valid: true,
            message_type: :key_frame,
            fields: [%Variant{type: :int32, value: 99}]
          }
        ]
      }

      {:ok, all_updates} = ReaderGroup.process_network_message(group, net_msg)
      assert all_updates == []
    end
  end

  describe "end-to-end: writer -> encode -> decode -> reader" do
    test "full publish/subscribe pipeline" do
      # Writer side
      writer =
        DataSetWriter.new(
          id: 10,
          name: "TempWriter",
          fields: [
            %{name: "Temperature", node_id: %NodeId{namespace: 1, type: :numeric, value: 100}},
            %{name: "Pressure", node_id: %NodeId{namespace: 1, type: :numeric, value: 101}}
          ]
        )

      group =
        WriterGroup.new(
          id: 1,
          name: "G1",
          publisher_id: {:uint16, 5},
          writers: [writer]
        )

      values = %{
        %NodeId{namespace: 1, type: :numeric, value: 100} => %Variant{type: :double, value: 25.0},
        %NodeId{namespace: 1, type: :numeric, value: 101} => %Variant{type: :double, value: 101.3}
      }

      {_group, net_msg} = WriterGroup.publish(group, values)

      # Encode to wire
      binary = UADP.encode_network_message(net_msg)

      # Decode from wire
      {:ok, decoded, <<>>} = UADP.decode_network_message(binary)

      # Reader side
      reader =
        DataSetReader.new(
          name: "TempReader",
          publisher_id: {:uint16, 5},
          writer_group_id: 1,
          data_set_writer_id: 10,
          fields: [
            %{name: "Temperature", target_node_id: %NodeId{namespace: 2, type: :numeric, value: 200}},
            %{name: "Pressure", target_node_id: %NodeId{namespace: 2, type: :numeric, value: 201}}
          ]
        )

      reader_group = ReaderGroup.new(name: "RG1", readers: [reader])
      {:ok, updates} = ReaderGroup.process_network_message(reader_group, decoded)

      assert length(updates) == 2

      temp_update = Enum.find(updates, fn {nid, _} -> nid.value == 200 end)
      assert {_, %Variant{type: :double, value: 25.0}} = temp_update

      pressure_update = Enum.find(updates, fn {nid, _} -> nid.value == 201 end)
      assert {_, %Variant{type: :double, value: 101.3}} = pressure_update
    end
  end

  # --- Helpers ---

  defp minimal_key_frame do
    %UADP.DataSetMessage{valid: true, message_type: :key_frame, fields: []}
  end
end
