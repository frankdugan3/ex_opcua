defmodule ExOpcua.Services.Service do
  @moduledoc """
  OPC UA service request/response encoding and dispatch.

  Maps service types to their binary encoding NodeIds (namespace 0)
  and handles wrapping/unwrapping service bodies for message chunks.

  Per Part 4, each service request is sent as a binary-encoded body
  preceded by its binary encoding NodeId (as a NodeId, typically
  the FourByte encoding format for ns=0 numeric IDs).
  """

  alias ExOpcua.Types.Generated, as: G

  # Binary encoding NodeIds for service types (namespace 0)
  # These are standardized in the OPC UA specification.
  # Pattern: TypeNodeId + 2 = BinaryEncodingNodeId

  # Request binary encoding NodeIds (type_id + 2)
  @request_encoding_ids %{
    G.FindServersRequest => 422,
    G.GetEndpointsRequest => 428,
    G.OpenSecureChannelRequest => 446,
    G.CloseSecureChannelRequest => 452,
    G.CreateSessionRequest => 461,
    G.ActivateSessionRequest => 467,
    G.CloseSessionRequest => 473,
    G.BrowseRequest => 527,
    G.BrowseNextRequest => 533,
    G.TranslateBrowsePathsToNodeIdsRequest => 554,
    G.ReadRequest => 631,
    G.WriteRequest => 673,
    G.HistoryReadRequest => 664,
    G.CallRequest => 712,
    G.RegisterNodesRequest => 560,
    G.UnregisterNodesRequest => 566,
    # Subscription services
    G.CreateSubscriptionRequest => 787,
    G.ModifySubscriptionRequest => 793,
    G.SetPublishingModeRequest => 799,
    G.DeleteSubscriptionsRequest => 847,
    G.TransferSubscriptionsRequest => 841,
    # SetTriggering
    G.SetTriggeringRequest => 775,
    # Monitored item services
    G.CreateMonitoredItemsRequest => 751,
    G.ModifyMonitoredItemsRequest => 763,
    G.DeleteMonitoredItemsRequest => 781,
    G.SetMonitoringModeRequest => 769,
    # Publish services
    G.PublishRequest => 826,
    G.RepublishRequest => 832
  }

  # Response binary encoding NodeIds (type_id + 2 for binary encoding)
  @response_encoding_ids %{
    425 => G.FindServersResponse,
    431 => G.GetEndpointsResponse,
    449 => G.OpenSecureChannelResponse,
    455 => G.CloseSecureChannelResponse,
    464 => G.CreateSessionResponse,
    470 => G.ActivateSessionResponse,
    476 => G.CloseSessionResponse,
    530 => G.BrowseResponse,
    536 => G.BrowseNextResponse,
    557 => G.TranslateBrowsePathsToNodeIdsResponse,
    634 => G.ReadResponse,
    676 => G.WriteResponse,
    667 => G.HistoryReadResponse,
    715 => G.CallResponse,
    563 => G.RegisterNodesResponse,
    569 => G.UnregisterNodesResponse,
    # Subscription services
    790 => G.CreateSubscriptionResponse,
    796 => G.ModifySubscriptionResponse,
    802 => G.SetPublishingModeResponse,
    850 => G.DeleteSubscriptionsResponse,
    844 => G.TransferSubscriptionsResponse,
    # SetTriggering
    778 => G.SetTriggeringResponse,
    # Monitored item services
    754 => G.CreateMonitoredItemsResponse,
    766 => G.ModifyMonitoredItemsResponse,
    784 => G.DeleteMonitoredItemsResponse,
    772 => G.SetMonitoringModeResponse,
    # Publish services
    829 => G.PublishResponse,
    835 => G.RepublishResponse,
    # ServiceFault (Part 4)
    397 => G.ServiceFault
  }

  @doc """
  Encode a service request struct into binary.
  Returns iodata: [encoded_node_id, encoded_body]
  """
  def encode_request(%{__struct__: mod} = request) do
    case Map.fetch(@request_encoding_ids, mod) do
      {:ok, encoding_id} ->
        node_id_binary = encode_node_id(encoding_id)
        body = mod.encode(request)
        {:ok, [node_id_binary, body]}

      :error ->
        {:error, {:unknown_service, mod}}
    end
  end

  @doc """
  Decode a service response from binary.
  Reads the encoding NodeId first, then decodes the response body.
  """
  def decode_response(data) do
    with {:ok, encoding_id, rest} <- decode_node_id(data) do
      case Map.fetch(@response_encoding_ids, encoding_id) do
        {:ok, mod} ->
          mod.decode(rest)

        :error ->
          {:error, {:unknown_response_type, encoding_id}}
      end
    end
  end

  # Server-side: request encoding ID -> request module (reverse of @request_encoding_ids)
  @request_decoding_ids Map.new(@request_encoding_ids, fn {mod, id} -> {id, mod} end)

  # Server-side: response module -> response encoding ID (reverse of @response_encoding_ids)
  @response_encoding_by_mod Map.new(@response_encoding_ids, fn {id, mod} -> {mod, id} end)

  @doc """
  Decode a service request from binary (server-side).
  Returns `{:ok, request_struct, rest}` or `{:error, reason}`.
  """
  def decode_request(data) do
    with {:ok, encoding_id, rest} <- decode_node_id(data) do
      case Map.fetch(@request_decoding_ids, encoding_id) do
        {:ok, mod} -> decode_request_body(mod, encoding_id, rest)
        :error -> {:error, {:unknown_request_type, encoding_id}}
      end
    end
  end

  defp decode_request_body(mod, encoding_id, rest) do
    case mod.decode(rest) do
      {:ok, request, remainder} -> {:ok, encoding_id, request, remainder}
      {:error, _} = err -> err
    end
  end

  @doc """
  Encode a service response struct into binary (server-side).
  Returns `{:ok, iodata}` or `{:error, reason}`.
  """
  def encode_response(%{__struct__: mod} = response) do
    case Map.fetch(@response_encoding_by_mod, mod) do
      {:ok, encoding_id} ->
        node_id_binary = encode_node_id(encoding_id)
        body = mod.encode(response)
        {:ok, [node_id_binary, body]}

      :error ->
        {:error, {:unknown_response, mod}}
    end
  end

  @doc """
  Get the encoding NodeId for a request module.
  """
  def encoding_id_for(mod) do
    Map.get(@request_encoding_ids, mod)
  end

  @doc """
  Get the response module for a given encoding NodeId.
  """
  def response_module_for(encoding_id) do
    Map.get(@response_encoding_ids, encoding_id)
  end

  # NodeId encoding for namespace 0 numeric IDs
  # Uses FourByte format (encoding byte 0x01): 01 ns:byte id:uint16
  # For IDs > 65535, use Numeric format (encoding byte 0x02): 02 ns:uint16 id:uint32
  defp encode_node_id(id) when id <= 255 do
    # TwoByte format: 00 id:byte
    <<0x00, id::8>>
  end

  defp encode_node_id(id) when id <= 65_535 do
    # FourByte format: 01 ns:byte id:uint16
    <<0x01, 0x00, id::little-16>>
  end

  defp encode_node_id(id) do
    # Numeric format: 02 ns:uint16 id:uint32
    <<0x02, 0x00, 0x00, id::little-32>>
  end

  defp decode_node_id(<<0x00, id::8, rest::binary>>) do
    {:ok, id, rest}
  end

  defp decode_node_id(<<0x01, _ns::8, id::little-16, rest::binary>>) do
    {:ok, id, rest}
  end

  defp decode_node_id(<<0x02, _ns::little-16, id::little-32, rest::binary>>) do
    {:ok, id, rest}
  end

  defp decode_node_id(_), do: {:error, :invalid_node_id}
end
