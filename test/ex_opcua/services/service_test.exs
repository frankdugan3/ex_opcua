defmodule ExOpcua.Services.ServiceTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Services.Helpers
  alias ExOpcua.Services.Service
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  describe "encode_request" do
    test "encodes GetEndpointsRequest with correct NodeId prefix" do
      request = %G.GetEndpointsRequest{
        request_header: Helpers.request_header(request_handle: 1),
        endpoint_url: "opc.tcp://localhost:4840",
        locale_ids: nil,
        profile_uris: nil
      }

      {:ok, encoded} = Service.encode_request(request)
      binary = IO.iodata_to_binary(encoded)

      # Should start with FourByte NodeId encoding: 01 00 <id:uint16-le>
      # GetEndpointsRequest encoding ID = 428
      <<0x01, 0x00, id::little-16, _rest::binary>> = binary
      assert id == 428
    end

    test "encodes BrowseRequest with correct NodeId prefix" do
      request = %G.BrowseRequest{
        request_header: Helpers.request_header(),
        view: %G.ViewDescription{
          view_id: %NodeId{},
          timestamp: nil,
          view_version: 0
        },
        requested_max_references_per_node: 0,
        nodes_to_browse: []
      }

      {:ok, encoded} = Service.encode_request(request)
      binary = IO.iodata_to_binary(encoded)

      <<0x01, 0x00, id::little-16, _rest::binary>> = binary
      assert id == 527
    end

    test "returns error for unknown service type" do
      assert {:error, {:unknown_service, _}} = Service.encode_request(%{__struct__: FakeModule})
    end
  end

  describe "encode/decode round-trip" do
    test "GetEndpointsRequest encodes and body decodes correctly" do
      request = %G.GetEndpointsRequest{
        request_header: Helpers.request_header(request_handle: 42),
        endpoint_url: "opc.tcp://test:4840",
        locale_ids: nil,
        profile_uris: nil
      }

      {:ok, encoded} = Service.encode_request(request)
      binary = IO.iodata_to_binary(encoded)

      # Strip the 4-byte NodeId prefix (FourByte format)
      <<0x01, 0x00, 428::little-16, body::binary>> = binary

      {:ok, decoded, ""} = G.GetEndpointsRequest.decode(body)
      assert decoded.request_header.request_handle == 42
      assert decoded.endpoint_url == "opc.tcp://test:4840"
    end

    test "ReadRequest round-trip" do
      request = %G.ReadRequest{
        request_header: Helpers.request_header(),
        max_age: 0.0,
        timestamps_to_return: 0,
        nodes_to_read: []
      }

      {:ok, encoded} = Service.encode_request(request)
      binary = IO.iodata_to_binary(encoded)

      <<0x01, 0x00, 631::little-16, body::binary>> = binary
      {:ok, decoded, ""} = G.ReadRequest.decode(body)
      assert decoded.max_age == 0.0
    end
  end

  describe "encoding_id_for" do
    test "returns correct IDs for known services" do
      assert Service.encoding_id_for(G.GetEndpointsRequest) == 428
      assert Service.encoding_id_for(G.CreateSessionRequest) == 461
      assert Service.encoding_id_for(G.ReadRequest) == 631
      assert Service.encoding_id_for(G.BrowseRequest) == 527
    end
  end

  describe "response_module_for" do
    test "returns correct modules for known encoding IDs" do
      assert Service.response_module_for(431) == G.GetEndpointsResponse
      assert Service.response_module_for(464) == G.CreateSessionResponse
      assert Service.response_module_for(634) == G.ReadResponse
      assert Service.response_module_for(530) == G.BrowseResponse
    end
  end
end
