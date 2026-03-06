defmodule ExOpcua.Client.SubscriptionManager do
  @moduledoc """
  Manages OPC UA subscriptions and the publish loop for a client.

  Each SubscriptionManager is linked to a client gen_statem process and
  maintains outstanding publish requests, tracks active subscriptions,
  and dispatches notifications to subscriber processes.

  ## Architecture

  The SubscriptionManager runs as a GenServer that:
  1. Maintains a table of active subscriptions (id -> metadata)
  2. Maintains a table of monitored items per subscription
  3. Runs a publish loop that keeps N outstanding Publish requests
  4. Dispatches notifications to subscriber callback processes
  5. Tracks sequence numbers for acknowledgment

  Subscribers receive messages in the form:
  - `{:data_change, subscription_id, monitored_item_id, client_handle, data_value}`
  - `{:event, subscription_id, event_fields}`
  - `{:status_change, subscription_id, status_code}`
  - `{:subscription_deleted, subscription_id}`
  """

  use GenServer

  alias ExOpcua.Services.Helpers
  alias ExOpcua.Types.Generated, as: G

  @max_outstanding_publishes 5

  defstruct [
    :client,
    subscriptions: %{},
    monitored_items: %{},
    pending_acks: [],
    outstanding_publishes: 0,
    next_client_handle: 1,
    subscribers: %{}
  ]

  # Subscription record
  defmodule Subscription do
    @moduledoc false
    defstruct [
      :id,
      :publishing_interval,
      :lifetime_count,
      :max_keep_alive_count,
      :max_notifications_per_publish,
      :publishing_enabled,
      :priority,
      :subscriber
    ]
  end

  # Monitored item record
  defmodule MonitoredItem do
    @moduledoc false
    defstruct [
      :monitored_item_id,
      :client_handle,
      :subscription_id,
      :node_id,
      :attribute_id,
      :sampling_interval,
      :queue_size
    ]
  end

  # --- Public API ---

  def start_link(client) do
    GenServer.start_link(__MODULE__, client)
  end

  @doc """
  Create a subscription.

  Options:
  - `:publishing_interval` — requested interval in ms (default: 1000)
  - `:lifetime_count` — number of publishing intervals before timeout (default: 300)
  - `:max_keep_alive_count` — keepalive interval in publishing intervals (default: 10)
  - `:max_notifications_per_publish` — max notifications per publish (default: 0 = unlimited)
  - `:publishing_enabled` — start publishing immediately (default: true)
  - `:priority` — subscription priority (default: 0)
  - `:subscriber` — pid to receive notifications (default: caller)
  """
  def create_subscription(manager, opts \\ []) do
    GenServer.call(manager, {:create_subscription, opts}, 30_000)
  end

  @doc """
  Modify a subscription's parameters.

  Options same as `create_subscription/2` except `:subscriber`.
  """
  def modify_subscription(manager, subscription_id, opts \\ []) do
    GenServer.call(manager, {:modify_subscription, subscription_id, opts}, 30_000)
  end

  @doc """
  Delete one or more subscriptions.
  """
  def delete_subscriptions(manager, subscription_ids) when is_list(subscription_ids) do
    GenServer.call(manager, {:delete_subscriptions, subscription_ids}, 30_000)
  end

  @doc """
  Enable or disable publishing for subscriptions.
  """
  def set_publishing_mode(manager, enabled, subscription_ids) when is_list(subscription_ids) do
    GenServer.call(manager, {:set_publishing_mode, enabled, subscription_ids}, 30_000)
  end

  @doc """
  Create monitored items on a subscription.

  `items` is a list of keyword lists or maps with:
  - `:node_id` — NodeId to monitor (required)
  - `:attribute_id` — attribute to monitor (default: 13 = Value)
  - `:sampling_interval` — sampling interval in ms (default: -1 = use publishing interval)
  - `:queue_size` — notification queue size (default: 1)
  - `:discard_oldest` — discard oldest on overflow (default: true)
  - `:filter` — monitoring filter (default: nil)
  - `:monitoring_mode` — 0=Disabled, 1=Sampling, 2=Reporting (default: 2)
  """
  def create_monitored_items(manager, subscription_id, items, opts \\ []) do
    GenServer.call(manager, {:create_monitored_items, subscription_id, items, opts}, 30_000)
  end

  @doc """
  Delete monitored items from a subscription.
  """
  def delete_monitored_items(manager, subscription_id, monitored_item_ids) do
    GenServer.call(
      manager,
      {:delete_monitored_items, subscription_id, monitored_item_ids},
      30_000
    )
  end

  @doc """
  Set the monitoring mode for monitored items.

  `mode` is 0 (Disabled), 1 (Sampling), or 2 (Reporting).
  """
  def set_monitoring_mode(manager, subscription_id, mode, monitored_item_ids) do
    GenServer.call(
      manager,
      {:set_monitoring_mode, subscription_id, mode, monitored_item_ids},
      30_000
    )
  end

  @doc """
  Modify monitored items on a subscription.

  `items` is a list of `{monitored_item_id, opts}` tuples where opts include:
  - `:sampling_interval` — new sampling interval (default: keep current)
  - `:queue_size` — new queue size
  - `:discard_oldest` — discard oldest on overflow
  - `:filter` — new monitoring filter
  """
  def modify_monitored_items(manager, subscription_id, items, opts \\ []) do
    GenServer.call(manager, {:modify_monitored_items, subscription_id, items, opts}, 30_000)
  end

  @doc """
  Transfer subscriptions from another session.
  """
  def transfer_subscriptions(manager, subscription_ids, opts \\ []) do
    GenServer.call(manager, {:transfer_subscriptions, subscription_ids, opts}, 30_000)
  end

  @doc """
  Republish a notification message by sequence number.
  """
  def republish(manager, subscription_id, sequence_number) do
    GenServer.call(manager, {:republish, subscription_id, sequence_number}, 30_000)
  end

  @doc """
  Get the list of active subscription IDs.
  """
  def subscriptions(manager) do
    GenServer.call(manager, :list_subscriptions)
  end

  @doc """
  Stop the subscription manager.
  """
  def stop(manager) do
    GenServer.stop(manager, :normal)
  end

  # --- GenServer callbacks ---

  @impl true
  def init(client) do
    Process.monitor(client)
    {:ok, %__MODULE__{client: client}}
  end

  @impl true
  def handle_call({:create_subscription, opts}, {caller, _}, state) do
    request = %G.CreateSubscriptionRequest{
      request_header: Helpers.request_header(),
      requested_publishing_interval: Keyword.get(opts, :publishing_interval, 1000) |> to_float(),
      requested_lifetime_count: Keyword.get(opts, :lifetime_count, 300),
      requested_max_keep_alive_count: Keyword.get(opts, :max_keep_alive_count, 10),
      max_notifications_per_publish: Keyword.get(opts, :max_notifications_per_publish, 0),
      publishing_enabled: Keyword.get(opts, :publishing_enabled, true),
      priority: Keyword.get(opts, :priority, 0)
    }

    case send_request(state.client, request) do
      {:ok, %G.CreateSubscriptionResponse{} = resp} ->
        sub = %Subscription{
          id: resp.subscription_id,
          publishing_interval: resp.revised_publishing_interval,
          lifetime_count: resp.revised_lifetime_count,
          max_keep_alive_count: resp.revised_max_keep_alive_count,
          max_notifications_per_publish: Keyword.get(opts, :max_notifications_per_publish, 0),
          publishing_enabled: Keyword.get(opts, :publishing_enabled, true),
          priority: Keyword.get(opts, :priority, 0),
          subscriber: Keyword.get(opts, :subscriber, caller)
        }

        state = %{
          state
          | subscriptions: Map.put(state.subscriptions, resp.subscription_id, sub),
            subscribers: Map.put(state.subscribers, resp.subscription_id, sub.subscriber)
        }

        # Start the publish loop if this is the first subscription
        state = ensure_publish_loop(state)

        {:reply, {:ok, resp.subscription_id}, state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:modify_subscription, subscription_id, opts}, _from, state) do
    sub = Map.get(state.subscriptions, subscription_id)

    if sub == nil do
      {:reply, {:error, :unknown_subscription}, state}
    else
      request = %G.ModifySubscriptionRequest{
        request_header: Helpers.request_header(),
        subscription_id: subscription_id,
        requested_publishing_interval: Keyword.get(opts, :publishing_interval, sub.publishing_interval) |> to_float(),
        requested_lifetime_count: Keyword.get(opts, :lifetime_count, sub.lifetime_count),
        requested_max_keep_alive_count: Keyword.get(opts, :max_keep_alive_count, sub.max_keep_alive_count),
        max_notifications_per_publish:
          Keyword.get(opts, :max_notifications_per_publish, sub.max_notifications_per_publish),
        priority: Keyword.get(opts, :priority, sub.priority)
      }

      case send_request(state.client, request) do
        {:ok, %G.ModifySubscriptionResponse{} = resp} ->
          sub = %{
            sub
            | publishing_interval: resp.revised_publishing_interval,
              lifetime_count: resp.revised_lifetime_count,
              max_keep_alive_count: resp.revised_max_keep_alive_count
          }

          state = %{state | subscriptions: Map.put(state.subscriptions, subscription_id, sub)}
          {:reply, :ok, state}

        {:error, _} = err ->
          {:reply, err, state}
      end
    end
  end

  def handle_call({:delete_subscriptions, subscription_ids}, _from, state) do
    request = %G.DeleteSubscriptionsRequest{
      request_header: Helpers.request_header(),
      subscription_ids: subscription_ids
    }

    case send_request(state.client, request) do
      {:ok, %G.DeleteSubscriptionsResponse{results: results}} ->
        state =
          Enum.zip(subscription_ids, results || [])
          |> Enum.reduce(state, &remove_deleted_subscription/2)

        {:reply, {:ok, results || []}, state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:set_publishing_mode, enabled, subscription_ids}, _from, state) do
    request = %G.SetPublishingModeRequest{
      request_header: Helpers.request_header(),
      publishing_enabled: enabled,
      subscription_ids: subscription_ids
    }

    case send_request(state.client, request) do
      {:ok, %G.SetPublishingModeResponse{results: results}} ->
        {:reply, {:ok, results || []}, state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:create_monitored_items, subscription_id, items, opts}, _from, state) do
    {items_to_create, handle_map, next_handle} =
      build_monitored_item_requests(items, state.next_client_handle, opts)

    request = %G.CreateMonitoredItemsRequest{
      request_header: Helpers.request_header(),
      subscription_id: subscription_id,
      timestamps_to_return: Keyword.get(opts, :timestamps_to_return, 2),
      items_to_create: items_to_create
    }

    case send_request(state.client, request) do
      {:ok, %G.CreateMonitoredItemsResponse{results: results}} ->
        mi_records =
          Enum.zip(results || [], handle_map)
          |> Enum.flat_map(&build_monitored_item_record(subscription_id, &1))

        existing = Map.get(state.monitored_items, subscription_id, %{})

        new_items =
          Enum.reduce(mi_records, existing, fn mi, acc ->
            Map.put(acc, mi.monitored_item_id, mi)
          end)

        state = %{
          state
          | monitored_items: Map.put(state.monitored_items, subscription_id, new_items),
            next_client_handle: next_handle
        }

        {:reply, {:ok, results || []}, state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:delete_monitored_items, subscription_id, monitored_item_ids}, _from, state) do
    request = %G.DeleteMonitoredItemsRequest{
      request_header: Helpers.request_header(),
      subscription_id: subscription_id,
      monitored_item_ids: monitored_item_ids
    }

    case send_request(state.client, request) do
      {:ok, %G.DeleteMonitoredItemsResponse{results: results}} ->
        existing = Map.get(state.monitored_items, subscription_id, %{})

        deleted_ids =
          Enum.zip(monitored_item_ids, results || [])
          |> Enum.flat_map(&select_deleted_item/1)

        new_items = Map.drop(existing, deleted_ids)

        state = %{
          state
          | monitored_items: Map.put(state.monitored_items, subscription_id, new_items)
        }

        {:reply, {:ok, results || []}, state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:set_monitoring_mode, subscription_id, mode, monitored_item_ids}, _from, state) do
    request = %G.SetMonitoringModeRequest{
      request_header: Helpers.request_header(),
      subscription_id: subscription_id,
      monitoring_mode: mode,
      monitored_item_ids: monitored_item_ids
    }

    case send_request(state.client, request) do
      {:ok, %G.SetMonitoringModeResponse{results: results}} ->
        {:reply, {:ok, results || []}, state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:modify_monitored_items, subscription_id, items, _opts}, _from, state) do
    items_to_modify =
      Enum.map(items, fn {mi_id, item_opts} ->
        item_opts = if is_list(item_opts), do: Map.new(item_opts), else: item_opts

        %G.MonitoredItemModifyRequest{
          monitored_item_id: mi_id,
          requested_parameters: %G.MonitoringParameters{
            client_handle: Map.get(item_opts, :client_handle, 0),
            sampling_interval: Map.get(item_opts, :sampling_interval, -1) |> to_float(),
            filter: Map.get(item_opts, :filter),
            queue_size: Map.get(item_opts, :queue_size, 0),
            discard_oldest: Map.get(item_opts, :discard_oldest, true)
          }
        }
      end)

    request = %G.ModifyMonitoredItemsRequest{
      request_header: Helpers.request_header(),
      subscription_id: subscription_id,
      timestamps_to_return: 2,
      items_to_modify: items_to_modify
    }

    case send_request(state.client, request) do
      {:ok, %G.ModifyMonitoredItemsResponse{results: results}} ->
        {:reply, {:ok, results || []}, state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:transfer_subscriptions, subscription_ids, opts}, _from, state) do
    request = %G.TransferSubscriptionsRequest{
      request_header: Helpers.request_header(),
      subscription_ids: subscription_ids,
      send_initial_values: Keyword.get(opts, :send_initial_values, false)
    }

    case send_request(state.client, request) do
      {:ok, %G.TransferSubscriptionsResponse{results: results}} ->
        {:reply, {:ok, results || []}, state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:republish, subscription_id, sequence_number}, _from, state) do
    request = %G.RepublishRequest{
      request_header: Helpers.request_header(),
      subscription_id: subscription_id,
      retransmit_sequence_number: sequence_number
    }

    case send_request(state.client, request) do
      {:ok, %G.RepublishResponse{notification_message: msg}} ->
        {:reply, {:ok, msg}, state}

      {:ok, %G.ServiceFault{response_header: %{service_result: sc}}} ->
        {:reply, {:error, sc}, state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call(:list_subscriptions, _from, state) do
    {:reply, Map.keys(state.subscriptions), state}
  end

  defp remove_deleted_subscription({_sub_id, status}, acc) when status != 0, do: acc

  defp remove_deleted_subscription({sub_id, _status}, acc) do
    subscriber = Map.get(acc.subscribers, sub_id)
    if subscriber, do: send(subscriber, {:subscription_deleted, sub_id})

    %{
      acc
      | subscriptions: Map.delete(acc.subscriptions, sub_id),
        subscribers: Map.delete(acc.subscribers, sub_id),
        monitored_items: Map.delete(acc.monitored_items, sub_id)
    }
  end

  defp build_monitored_item_record(_subscription_id, {%{status_code: status}, _}) when status != 0, do: []

  defp build_monitored_item_record(subscription_id, {result, {client_handle, node_id, attr_id}}) do
    [
      %MonitoredItem{
        monitored_item_id: result.monitored_item_id,
        client_handle: client_handle,
        subscription_id: subscription_id,
        node_id: node_id,
        attribute_id: attr_id,
        sampling_interval: result.revised_sampling_interval,
        queue_size: result.revised_queue_size
      }
    ]
  end

  defp select_deleted_item({mi_id, 0}), do: [mi_id]
  defp select_deleted_item(_), do: []

  @impl true
  def handle_info(:send_publish, state) do
    state = send_publish_requests(state)
    {:noreply, state}
  end

  def handle_info({:publish_response, result}, state) do
    state = %{state | outstanding_publishes: max(state.outstanding_publishes - 1, 0)}

    state =
      case result do
        {:ok, %G.PublishResponse{} = resp} ->
          handle_publish_response(resp, state)

        {:ok, %G.ServiceFault{}} ->
          state

        {:error, _reason} ->
          state
      end

    # Keep the publish pipeline full
    state = ensure_publish_loop(state)
    {:noreply, state}
  end

  def handle_info({:DOWN, _ref, :process, pid, _reason}, %{client: pid} = state) do
    {:stop, :normal, state}
  end

  def handle_info(_msg, state) do
    {:noreply, state}
  end

  # --- Private helpers ---

  defp send_request(client, request) do
    :gen_statem.call(client, {:send_request, request}, 30_000)
  catch
    :exit, _ -> {:error, :client_unavailable}
  end

  defp ensure_publish_loop(state) do
    if map_size(state.subscriptions) > 0 do
      send(self(), :send_publish)
    end

    state
  end

  defp send_publish_requests(state) do
    needed = @max_outstanding_publishes - state.outstanding_publishes

    if needed > 0 and map_size(state.subscriptions) > 0 do
      Enum.reduce(1..needed, state, fn _, acc ->
        send_single_publish(acc)
      end)
    else
      state
    end
  end

  defp send_single_publish(state) do
    acks =
      case state.pending_acks do
        [] -> nil
        acks -> acks
      end

    request = %G.PublishRequest{
      request_header: Helpers.request_header(),
      subscription_acknowledgements: acks
    }

    manager = self()

    # Send publish asynchronously — we don't block waiting for the response.
    # Instead, we use a spawned process to wait for it and send it back.
    spawn(fn ->
      result = send_request(state.client, request)
      send(manager, {:publish_response, result})
    end)

    %{state | outstanding_publishes: state.outstanding_publishes + 1, pending_acks: []}
  end

  defp handle_publish_response(%G.PublishResponse{} = resp, state) do
    # Add acknowledgment for this notification
    ack = %G.SubscriptionAcknowledgement{
      subscription_id: resp.subscription_id,
      sequence_number: resp.notification_message.sequence_number
    }

    state = %{state | pending_acks: [ack | state.pending_acks]}

    # Dispatch notifications
    dispatch_notifications(resp.subscription_id, resp.notification_message, state)
  end

  defp dispatch_notifications(subscription_id, %G.NotificationMessage{} = msg, state) do
    subscriber = Map.get(state.subscribers, subscription_id)

    if subscriber && Process.alive?(subscriber) do
      dispatch_notification_data(subscription_id, msg.notification_data, subscriber, state)
    end

    state
  end

  defp dispatch_notification_data(_sub_id, nil, _subscriber, _state), do: :ok
  defp dispatch_notification_data(_sub_id, [], _subscriber, _state), do: :ok

  defp dispatch_notification_data(sub_id, notifications, subscriber, state) when is_list(notifications) do
    Enum.each(notifications, fn notification ->
      dispatch_single_notification(sub_id, notification, subscriber, state)
    end)
  end

  defp dispatch_single_notification(sub_id, %{type_id: %{value: 811}, body: body}, subscriber, state)
       when is_binary(body) do
    case G.DataChangeNotification.decode(body) do
      {:ok, dcn, _} -> dispatch_data_change(sub_id, dcn, subscriber, state)
      _ -> :ok
    end
  end

  defp dispatch_single_notification(sub_id, %{type_id: %{value: 820}, body: body}, subscriber, _state)
       when is_binary(body) do
    case G.StatusChangeNotification.decode(body) do
      {:ok, scn, _} -> send(subscriber, {:status_change, sub_id, scn.status})
      _ -> :ok
    end
  end

  defp dispatch_single_notification(sub_id, %{type_id: %{value: 916}, body: body}, subscriber, _state)
       when is_binary(body) do
    case G.EventNotificationList.decode(body) do
      {:ok, enl, _} -> dispatch_events(sub_id, enl, subscriber)
      _ -> :ok
    end
  end

  defp dispatch_single_notification(_sub_id, %{type_id: _, body: body}, _subscriber, _state) when is_binary(body) do
    :ok
  end

  defp dispatch_single_notification(sub_id, %G.DataChangeNotification{} = dcn, subscriber, state) do
    dispatch_data_change(sub_id, dcn, subscriber, state)
  end

  defp dispatch_single_notification(sub_id, %G.StatusChangeNotification{} = scn, subscriber, _state) do
    send(subscriber, {:status_change, sub_id, scn.status})
  end

  defp dispatch_single_notification(sub_id, %G.EventNotificationList{} = enl, subscriber, _state) do
    dispatch_events(sub_id, enl, subscriber)
  end

  defp dispatch_single_notification(_sub_id, _notification, _subscriber, _state), do: :ok

  defp dispatch_data_change(sub_id, %G.DataChangeNotification{monitored_items: items}, subscriber, _state) do
    Enum.each(items || [], fn
      %G.MonitoredItemNotification{client_handle: handle, value: value} ->
        send(subscriber, {:data_change, sub_id, handle, value})

      _ ->
        :ok
    end)
  end

  defp dispatch_events(sub_id, %G.EventNotificationList{events: events}, subscriber) do
    Enum.each(events || [], fn event ->
      send(subscriber, {:event, sub_id, event})
    end)
  end

  defp build_monitored_item_requests(items, start_handle, opts) do
    {requests, handle_map, next_handle} =
      Enum.reduce(items, {[], [], start_handle}, fn item, {reqs, handles, handle} ->
        item = if is_list(item), do: Map.new(item), else: item
        node_id = Map.fetch!(item, :node_id)
        attr_id = Map.get(item, :attribute_id, 13)

        req = %G.MonitoredItemCreateRequest{
          item_to_monitor: %G.ReadValueId{
            node_id: node_id,
            attribute_id: attr_id,
            index_range: Map.get(item, :index_range),
            data_encoding: {0, nil}
          },
          monitoring_mode: Map.get(item, :monitoring_mode, 2),
          requested_parameters: %G.MonitoringParameters{
            client_handle: handle,
            sampling_interval: Map.get(item, :sampling_interval, -1) |> to_float(),
            filter: Map.get(item, :filter) || build_filter(opts),
            queue_size: Map.get(item, :queue_size, 1),
            discard_oldest: Map.get(item, :discard_oldest, true)
          }
        }

        {[req | reqs], [{handle, node_id, attr_id} | handles], handle + 1}
      end)

    {Enum.reverse(requests), Enum.reverse(handle_map), next_handle}
  end

  defp build_filter(_opts), do: nil

  defp to_float(v) when is_float(v), do: v
  defp to_float(v) when is_integer(v), do: v * 1.0
end
