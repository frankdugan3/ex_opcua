defmodule ExOpcua.Protocol.TransportTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias ExOpcua.Protocol.Transport

  # --- Hello Message (Table 71 + 72) ---
  # Header: MessageType[3] + Reserved[1] + MessageSize[4]
  # Body: ProtocolVersion[4] + ReceiveBufferSize[4] + SendBufferSize[4]
  #       + MaxMessageSize[4] + MaxChunkCount[4] + EndpointUrl[4+len]

  describe "Hello message" do
    test "encode produces correct binary" do
      hello = %Transport.Hello{
        protocol_version: 0,
        receive_buffer_size: 65_535,
        send_buffer_size: 65_535,
        max_message_size: 0,
        max_chunk_count: 0,
        endpoint_url: "opc.tcp://localhost:4840"
      }

      binary = IO.iodata_to_binary(Transport.encode(hello))
      url_bytes = "opc.tcp://localhost:4840"
      url_len = byte_size(url_bytes)

      # Header: "HEL" + "F" + message_size (28 + 4 + url_len)
      expected_size = 28 + 4 + url_len

      assert <<"HEL", ?F, ^expected_size::little-32, 0::little-32, 65_535::little-32, 65_535::little-32, 0::little-32,
               0::little-32, ^url_len::little-signed-32, rest::binary>> = binary

      assert rest == url_bytes
    end

    test "decode parses a hello message" do
      url = "opc.tcp://localhost:4840"
      url_len = byte_size(url)
      body_size = 20 + 4 + url_len
      msg_size = 8 + body_size

      binary =
        <<"HEL", ?F, msg_size::little-32, 0::little-32, 8192::little-32, 8192::little-32, 0::little-32, 0::little-32,
          url_len::little-signed-32, url::binary>>

      assert {:ok, %Transport.Hello{} = hello, ""} = Transport.decode(binary)
      assert hello.protocol_version == 0
      assert hello.receive_buffer_size == 8192
      assert hello.send_buffer_size == 8192
      assert hello.max_message_size == 0
      assert hello.max_chunk_count == 0
      assert hello.endpoint_url == url
    end

    test "round-trip" do
      hello = %Transport.Hello{
        protocol_version: 0,
        receive_buffer_size: 65_535,
        send_buffer_size: 65_535,
        max_message_size: 4_194_304,
        max_chunk_count: 64,
        endpoint_url: "opc.tcp://192.168.1.100:4840/UA/Server"
      }

      binary = IO.iodata_to_binary(Transport.encode(hello))
      assert {:ok, decoded, ""} = Transport.decode(binary)
      assert decoded == hello
    end

    property "round-trip with random parameters" do
      check all(
              recv_buf <- integer(8192..1_048_576),
              send_buf <- integer(8192..1_048_576),
              max_msg <- integer(0..16_777_216),
              max_chunk <- integer(0..4096),
              url <- string(:ascii, min_length: 1, max_length: 200)
            ) do
        hello = %Transport.Hello{
          protocol_version: 0,
          receive_buffer_size: recv_buf,
          send_buffer_size: send_buf,
          max_message_size: max_msg,
          max_chunk_count: max_chunk,
          endpoint_url: url
        }

        binary = IO.iodata_to_binary(Transport.encode(hello))
        assert {:ok, ^hello, ""} = Transport.decode(binary)
      end
    end
  end

  # --- Acknowledge Message (Table 71 + 73) ---

  describe "Acknowledge message" do
    test "encode produces correct binary" do
      ack = %Transport.Acknowledge{
        protocol_version: 0,
        receive_buffer_size: 65_535,
        send_buffer_size: 65_535,
        max_message_size: 16_777_216,
        max_chunk_count: 64
      }

      binary = IO.iodata_to_binary(Transport.encode(ack))
      # Header(8) + 5 * UInt32(20) = 28 bytes
      assert byte_size(binary) == 28

      assert <<"ACK", ?F, 28::little-32, 0::little-32, 65_535::little-32, 65_535::little-32, 16_777_216::little-32,
               64::little-32>> = binary
    end

    test "decode parses an acknowledge message" do
      binary =
        <<"ACK", ?F, 28::little-32, 0::little-32, 8192::little-32, 8192::little-32, 0::little-32, 0::little-32>>

      assert {:ok, %Transport.Acknowledge{} = ack, ""} = Transport.decode(binary)
      assert ack.protocol_version == 0
      assert ack.receive_buffer_size == 8192
      assert ack.send_buffer_size == 8192
    end

    test "round-trip" do
      ack = %Transport.Acknowledge{
        protocol_version: 0,
        receive_buffer_size: 65_535,
        send_buffer_size: 65_535,
        max_message_size: 0,
        max_chunk_count: 0
      }

      binary = IO.iodata_to_binary(Transport.encode(ack))
      assert {:ok, ^ack, ""} = Transport.decode(binary)
    end
  end

  # --- Error Message (Table 71 + 74) ---

  describe "Error message" do
    test "encode produces correct binary" do
      error = %Transport.Error{
        error: 0x80830000,
        reason: "Bad_TcpEndpointUrlInvalid"
      }

      binary = IO.iodata_to_binary(Transport.encode(error))
      reason_bytes = "Bad_TcpEndpointUrlInvalid"
      reason_len = byte_size(reason_bytes)
      expected_size = 8 + 4 + 4 + reason_len

      assert <<"ERR", ?F, ^expected_size::little-32, 0x80830000::little-32, ^reason_len::little-signed-32,
               rest::binary>> = binary

      assert rest == reason_bytes
    end

    test "decode parses an error message" do
      reason = "Bad_TcpInternalError"
      reason_len = byte_size(reason)
      msg_size = 8 + 4 + 4 + reason_len

      binary =
        <<"ERR", ?F, msg_size::little-32, 0x80820000::little-32, reason_len::little-signed-32, reason::binary>>

      assert {:ok, %Transport.Error{} = err, ""} = Transport.decode(binary)
      assert err.error == 0x80820000
      assert err.reason == reason
    end

    test "encode/decode with nil reason" do
      error = %Transport.Error{error: 0x80010000, reason: nil}
      binary = IO.iodata_to_binary(Transport.encode(error))
      # nil string encodes as -1 (4 bytes)
      assert {:ok, decoded, ""} = Transport.decode(binary)
      assert decoded.error == 0x80010000
      assert decoded.reason == nil
    end
  end

  # --- ReverseHello Message (Table 71 + 75) ---

  describe "ReverseHello message" do
    test "encode produces correct binary" do
      rhe = %Transport.ReverseHello{
        server_uri: "urn:example:server",
        endpoint_url: "opc.tcp://localhost:4840"
      }

      binary = IO.iodata_to_binary(Transport.encode(rhe))
      assert <<"RHE", ?F, _size::little-32, rest::binary>> = binary
      # Should have two length-prefixed strings
      assert is_binary(rest)
    end

    test "round-trip" do
      rhe = %Transport.ReverseHello{
        server_uri: "urn:example:server",
        endpoint_url: "opc.tcp://192.168.1.100:4840"
      }

      binary = IO.iodata_to_binary(Transport.encode(rhe))
      assert {:ok, ^rhe, ""} = Transport.decode(binary)
    end
  end

  # --- Incomplete / trailing data ---

  describe "partial messages and trailing data" do
    test "decode with trailing data returns remainder" do
      ack_binary =
        <<"ACK", ?F, 28::little-32, 0::little-32, 8192::little-32, 8192::little-32, 0::little-32, 0::little-32>>

      trailing = <<1, 2, 3>>
      assert {:ok, %Transport.Acknowledge{}, ^trailing} = Transport.decode(ack_binary <> trailing)
    end

    test "decode with insufficient header returns error" do
      assert {:error, :insufficient_data} = Transport.decode(<<"HEL", ?F, 28::little-32>>)
    end

    test "decode with unknown message type returns error" do
      binary = <<"FOO", ?F, 8::little-32>>
      assert {:error, :unknown_message_type} = Transport.decode(binary)
    end
  end

  describe "T4: reserved byte is ignored on decode" do
    test "decode accepts non-F reserved byte" do
      # Build an ACK message but with reserved byte = 0x00 instead of 'F'
      binary =
        <<
          "ACK",
          0x00,
          28::little-32,
          0::little-32,
          8192::little-32,
          8192::little-32,
          0::little-32,
          0::little-32
        >>

      assert {:ok, %Transport.Acknowledge{}, ""} = Transport.decode(binary)
    end
  end

  describe "T6: EndpointUrl length limit" do
    test "encode rejects EndpointUrl > 4096 bytes" do
      long_url = String.duplicate("a", 4097)

      hello = %Transport.Hello{
        endpoint_url: long_url
      }

      assert_raise ArgumentError, fn ->
        IO.iodata_to_binary(Transport.encode(hello))
      end
    end

    test "decode rejects EndpointUrl > 4096 bytes" do
      long_url = String.duplicate("a", 4097)
      url_len = byte_size(long_url)
      body_size = 20 + 4 + url_len
      msg_size = 8 + body_size

      binary =
        <<
          "HEL",
          ?F,
          msg_size::little-32,
          0::little-32,
          8192::little-32,
          8192::little-32,
          0::little-32,
          0::little-32,
          url_len::little-signed-32,
          long_url::binary
        >>

      assert {:error, :endpoint_url_too_long} = Transport.decode(binary)
    end
  end

  describe "T7: ACK negotiation cross-checks against Hello" do
    test "validate_ack_against_hello rejects ACK receive_buffer > Hello send_buffer when non-zero" do
      hello = %Transport.Hello{
        receive_buffer_size: 65_535,
        send_buffer_size: 8192,
        max_message_size: 0,
        max_chunk_count: 0
      }

      ack = %Transport.Acknowledge{
        receive_buffer_size: 65_535,
        send_buffer_size: 65_535,
        max_message_size: 0,
        max_chunk_count: 0
      }

      # ACK send_buffer_size should not exceed Hello receive_buffer_size
      # ACK receive_buffer_size should not exceed Hello send_buffer_size
      # Here ACK.receive_buffer_size (65535) > Hello.send_buffer_size (8192) — this violates the negotiation
      result = Transport.negotiate_ack(hello, ack)
      # The negotiated values should be clamped to the minimum of Hello/ACK
      assert result.send_buffer_size <= hello.receive_buffer_size
      assert result.receive_buffer_size <= hello.send_buffer_size
    end

    test "negotiate_ack picks minimum of hello and ack buffer sizes" do
      hello = %Transport.Hello{
        receive_buffer_size: 32_768,
        send_buffer_size: 16_384,
        max_message_size: 1_000_000,
        max_chunk_count: 10
      }

      ack = %Transport.Acknowledge{
        receive_buffer_size: 65_535,
        send_buffer_size: 65_535,
        max_message_size: 500_000,
        max_chunk_count: 5
      }

      result = Transport.negotiate_ack(hello, ack)
      # Part 6, §7.1.3: negotiated = min of each side
      assert result.send_buffer_size == min(ack.send_buffer_size, hello.receive_buffer_size)
      assert result.receive_buffer_size == min(ack.receive_buffer_size, hello.send_buffer_size)
    end

    test "negotiate_ack handles zero (unlimited) max_message_size" do
      hello = %Transport.Hello{
        receive_buffer_size: 65_535,
        send_buffer_size: 65_535,
        max_message_size: 0,
        max_chunk_count: 0
      }

      ack = %Transport.Acknowledge{
        receive_buffer_size: 65_535,
        send_buffer_size: 65_535,
        max_message_size: 1_000_000,
        max_chunk_count: 10
      }

      result = Transport.negotiate_ack(hello, ack)
      # 0 means unlimited, so negotiated should be the non-zero value
      assert result.max_message_size == 1_000_000
      assert result.max_chunk_count == 10
    end
  end

  describe "T5: ACK buffer size validation" do
    test "validates minimum receive buffer size of 8192" do
      result =
        Transport.validate_ack(%Transport.Acknowledge{
          receive_buffer_size: 4096,
          send_buffer_size: 8192
        })

      assert {:error, _} = result
    end

    test "validates minimum send buffer size of 8192" do
      result =
        Transport.validate_ack(%Transport.Acknowledge{
          receive_buffer_size: 8192,
          send_buffer_size: 1024
        })

      assert {:error, _} = result
    end

    test "accepts valid buffer sizes" do
      result =
        Transport.validate_ack(%Transport.Acknowledge{
          receive_buffer_size: 65_535,
          send_buffer_size: 65_535
        })

      assert :ok = result
    end
  end
end
