defmodule ExOpcua.Server.SubscriptionEngine do
  @moduledoc """
  Server-side subscription engine implementing the OPC UA publish state machine
  per Part 4, §5.14.1, Table 79.

  Each subscription has three states: `:normal`, `:late`, `:keep_alive`.
  Publish requests are queued at the session level and dequeued by subscriptions
  when their publishing timer fires or when transitioning from Late state.

  This is a pure data structure (no GenServer) so it can be tested in isolation
  and embedded in the connection handler's state.
  """

  alias ExOpcua.AddressSpace
  alias ExOpcua.Server.MonitoredItem
  alias ExOpcua.Server.ServiceDispatcher
  alias ExOpcua.Types.DataValue
  alias ExOpcua.Types.{ExtensionObject, LocalizedText, NodeId, QualifiedName, Variant}
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.QualifiedName

  @min_publishing_interval 100.0
  @min_sampling_interval 50.0
  @max_retransmit_queue 10

  # Status codes
  @good 0
  @bad_subscription_id_invalid 0x80280000
  @bad_monitored_item_id_invalid 0x80A10000
  @bad_no_subscription 0x80790000
  @bad_message_not_available 0x80750000
  @bad_node_id_unknown 0x80340000
  @bad_timeout 0x800A0000

  defstruct [
    :address_space,
    subscriptions: %{},
    monitored_items: %{},
    next_subscription_id: 1,
    next_monitored_item_id: 1,
    retransmit_queue: %{},
    sequence_numbers: %{},
    triggering_links: %{},
    # FIFO queue of {request, request_id} awaiting dispatch
    publish_queue: :queue.new()
  ]

  @doc "Create a new subscription engine."
  def new(address_space) do
    %__MODULE__{address_space: address_space}
  end

  @doc "Number of active subscriptions."
  def subscription_count(%__MODULE__{subscriptions: subs}), do: map_size(subs)

  # --- CreateSubscription ---

  def create_subscription(%__MODULE__{} = engine, request) do
    sub_id = engine.next_subscription_id

    revised_interval = max(request.requested_publishing_interval || 0.0, @min_publishing_interval)
    revised_keep_alive = max(request.requested_max_keep_alive_count || 1, 1)
    revised_lifetime = max(request.requested_lifetime_count || 3, revised_keep_alive * 3)

    sub = %{
      id: sub_id,
      publishing_interval: revised_interval,
      lifetime_count: revised_lifetime,
      max_keep_alive_count: revised_keep_alive,
      max_notifications_per_publish: request.max_notifications_per_publish || 0,
      publishing_enabled: request.publishing_enabled,
      priority: request.priority || 0,
      keep_alive_counter: 0,
      lifetime_counter: revised_lifetime,
      # Part 4, Table 79: subscription starts in :normal after creation
      state: :normal,
      # Part 4, Table 80: MessageSent — set FALSE on creation
      message_sent: false,
      # Part 4, Table 80: MoreNotifications
      more_notifications: false
    }

    engine = %{
      engine
      | subscriptions: Map.put(engine.subscriptions, sub_id, sub),
        next_subscription_id: sub_id + 1,
        sequence_numbers: Map.put(engine.sequence_numbers, sub_id, 1),
        retransmit_queue: Map.put(engine.retransmit_queue, sub_id, [])
    }

    response = %G.CreateSubscriptionResponse{
      response_header: ServiceDispatcher.response_header(request),
      subscription_id: sub_id,
      revised_publishing_interval: revised_interval,
      revised_lifetime_count: revised_lifetime,
      revised_max_keep_alive_count: revised_keep_alive
    }

    {engine, response}
  end

  # --- ModifySubscription ---

  def modify_subscription(%__MODULE__{} = engine, request) do
    sub_id = request.subscription_id

    case Map.fetch(engine.subscriptions, sub_id) do
      {:ok, sub} ->
        revised_interval =
          max(request.requested_publishing_interval || 0.0, @min_publishing_interval)

        revised_keep_alive = max(request.requested_max_keep_alive_count || 1, 1)
        revised_lifetime = max(request.requested_lifetime_count || 3, revised_keep_alive * 3)

        # Part 4, Table 79 row 18: ResetLifetimeCounter
        sub = %{
          sub
          | publishing_interval: revised_interval,
            lifetime_count: revised_lifetime,
            max_keep_alive_count: revised_keep_alive,
            max_notifications_per_publish: request.max_notifications_per_publish || 0,
            priority: request.priority || 0,
            lifetime_counter: revised_lifetime
        }

        engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}

        response = %G.ModifySubscriptionResponse{
          response_header: ServiceDispatcher.response_header(request),
          revised_publishing_interval: revised_interval,
          revised_lifetime_count: revised_lifetime,
          revised_max_keep_alive_count: revised_keep_alive
        }

        {engine, response}

      :error ->
        response = %G.ModifySubscriptionResponse{
          response_header: ServiceDispatcher.response_header(request, @bad_subscription_id_invalid),
          revised_publishing_interval: 0.0,
          revised_lifetime_count: 0,
          revised_max_keep_alive_count: 0
        }

        {engine, response}
    end
  end

  # --- DeleteSubscriptions ---

  def delete_subscriptions(%__MODULE__{} = engine, request) do
    {engine, results} =
      Enum.reduce(request.subscription_ids || [], {engine, []}, fn sub_id, {eng, results} ->
        if Map.has_key?(eng.subscriptions, sub_id) do
          eng = %{
            eng
            | subscriptions: Map.delete(eng.subscriptions, sub_id),
              monitored_items: Map.delete(eng.monitored_items, sub_id),
              sequence_numbers: Map.delete(eng.sequence_numbers, sub_id),
              retransmit_queue: Map.delete(eng.retransmit_queue, sub_id)
          }

          {eng, [@good | results]}
        else
          {eng, [@bad_subscription_id_invalid | results]}
        end
      end)

    response = %G.DeleteSubscriptionsResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: Enum.reverse(results),
      diagnostic_infos: nil
    }

    {engine, response}
  end

  # --- SetPublishingMode ---

  def set_publishing_mode(%__MODULE__{} = engine, request) do
    enabled = request.publishing_enabled

    {engine, results} =
      Enum.reduce(request.subscription_ids || [], {engine, []}, fn sub_id, {eng, results} ->
        case Map.fetch(eng.subscriptions, sub_id) do
          {:ok, sub} ->
            # Part 4, Table 79 row 19: ResetLifetimeCounter, MoreNotifications = FALSE
            sub = %{sub | publishing_enabled: enabled, more_notifications: false, lifetime_counter: sub.lifetime_count}
            eng = %{eng | subscriptions: Map.put(eng.subscriptions, sub_id, sub)}
            {eng, [@good | results]}

          :error ->
            {eng, [@bad_subscription_id_invalid | results]}
        end
      end)

    response = %G.SetPublishingModeResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: Enum.reverse(results),
      diagnostic_infos: nil
    }

    {engine, response}
  end

  # --- CreateMonitoredItems ---

  def create_monitored_items(%__MODULE__{} = engine, request) do
    sub_id = request.subscription_id

    if Map.has_key?(engine.subscriptions, sub_id) do
      {engine, results} =
        Enum.reduce(request.items_to_create || [], {engine, []}, fn item_req, {eng, results} ->
          create_single_monitored_item(eng, results, item_req, sub_id, request.timestamps_to_return)
        end)

      response = %G.CreateMonitoredItemsResponse{
        response_header: ServiceDispatcher.response_header(request),
        results: Enum.reverse(results),
        diagnostic_infos: nil
      }

      {engine, response}
    else
      results =
        Enum.map(request.items_to_create || [], fn _ ->
          %G.MonitoredItemCreateResult{
            status_code: @bad_subscription_id_invalid,
            monitored_item_id: 0,
            revised_sampling_interval: 0.0,
            revised_queue_size: 0,
            filter_result: nil
          }
        end)

      response = %G.CreateMonitoredItemsResponse{
        response_header: ServiceDispatcher.response_header(request),
        results: results,
        diagnostic_infos: nil
      }

      {engine, response}
    end
  end

  defp create_single_monitored_item(eng, results, item_req, sub_id, timestamps_to_return) do
    params = item_req.requested_parameters
    read_value_id = item_req.item_to_monitor

    case AddressSpace.get_node(eng.address_space, read_value_id.node_id) do
      {:ok, _node} ->
        mi_id = eng.next_monitored_item_id

        {revised_sampling, revised_queue_size, mi} =
          build_monitored_item(eng, item_req, params, read_value_id, sub_id, mi_id, timestamps_to_return)

        mi = sample_initial_value(mi, eng.address_space, read_value_id)
        sub_items = Map.get(eng.monitored_items, sub_id, %{})

        eng = %{
          eng
          | monitored_items: Map.put(eng.monitored_items, sub_id, Map.put(sub_items, mi_id, mi)),
            next_monitored_item_id: mi_id + 1
        }

        result = %G.MonitoredItemCreateResult{
          status_code: @good,
          monitored_item_id: mi_id,
          revised_sampling_interval: revised_sampling,
          revised_queue_size: revised_queue_size,
          filter_result: nil
        }

        {eng, [result | results]}

      {:error, :node_not_found} ->
        result = %G.MonitoredItemCreateResult{
          status_code: @bad_node_id_unknown,
          monitored_item_id: 0,
          revised_sampling_interval: 0.0,
          revised_queue_size: 0,
          filter_result: nil
        }

        {eng, [result | results]}
    end
  end

  defp build_monitored_item(eng, item_req, params, read_value_id, sub_id, mi_id, timestamps_to_return) do
    requested_sampling = (params.sampling_interval || 0.0) + 0.0
    sub = Map.get(eng.subscriptions, sub_id)

    revised_sampling = revise_sampling_interval(requested_sampling, sub)
    revised_queue_size = max(params.queue_size || 1, 1)

    mi =
      MonitoredItem.new(
        id: mi_id,
        subscription_id: sub_id,
        node_id: read_value_id.node_id,
        attribute_id: read_value_id.attribute_id,
        client_handle: params.client_handle,
        sampling_interval: revised_sampling,
        queue_size: revised_queue_size,
        discard_oldest: params.discard_oldest != false,
        monitoring_mode: monitoring_mode_from_int(item_req.monitoring_mode),
        timestamps_to_return: timestamps_to_return || 2
      )

    {revised_sampling, revised_queue_size, mi}
  end

  defp revise_sampling_interval(requested, sub) do
    cond do
      requested == -1.0 -> sub.publishing_interval
      requested == 0.0 -> 0.0
      true -> max(requested, @min_sampling_interval)
    end
  end

  defp sample_initial_value(mi, address_space, read_value_id) do
    case read_value(address_space, read_value_id.node_id, read_value_id.attribute_id) do
      {:ok, dv} ->
        {updated_mi, _changed?} = MonitoredItem.sample(mi, dv)
        updated_mi

      {:error, _} ->
        mi
    end
  end

  # --- DeleteMonitoredItems ---

  def delete_monitored_items(%__MODULE__{} = engine, request) do
    sub_id = request.subscription_id
    sub_items = Map.get(engine.monitored_items, sub_id, %{})

    {sub_items, results} =
      Enum.reduce(request.monitored_item_ids || [], {sub_items, []}, fn mi_id, {items, results} ->
        if Map.has_key?(items, mi_id) do
          {Map.delete(items, mi_id), [@good | results]}
        else
          {items, [@bad_monitored_item_id_invalid | results]}
        end
      end)

    engine = %{engine | monitored_items: Map.put(engine.monitored_items, sub_id, sub_items)}

    response = %G.DeleteMonitoredItemsResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: Enum.reverse(results),
      diagnostic_infos: nil
    }

    {engine, response}
  end

  # --- ModifyMonitoredItems ---

  def modify_monitored_items(%__MODULE__{} = engine, request) do
    sub_id = request.subscription_id
    sub_items = Map.get(engine.monitored_items, sub_id, %{})

    {sub_items, results} =
      Enum.reduce(request.items_to_modify || [], {sub_items, []}, fn mod_req, {items, results} ->
        mi_id = mod_req.monitored_item_id
        params = mod_req.requested_parameters

        case Map.fetch(items, mi_id) do
          {:ok, mi} ->
            revised_sampling =
              max((params.sampling_interval || 0.0) + 0.0, @min_sampling_interval)

            revised_queue_size = max(params.queue_size || 1, 1)

            mi = %{
              mi
              | client_handle: params.client_handle,
                sampling_interval: revised_sampling,
                queue_size: revised_queue_size,
                discard_oldest: params.discard_oldest != false
            }

            result = %G.MonitoredItemModifyResult{
              status_code: @good,
              revised_sampling_interval: revised_sampling,
              revised_queue_size: revised_queue_size,
              filter_result: nil
            }

            {Map.put(items, mi_id, mi), [result | results]}

          :error ->
            result = %G.MonitoredItemModifyResult{
              status_code: @bad_monitored_item_id_invalid,
              revised_sampling_interval: 0.0,
              revised_queue_size: 0,
              filter_result: nil
            }

            {items, [result | results]}
        end
      end)

    engine = %{engine | monitored_items: Map.put(engine.monitored_items, sub_id, sub_items)}

    response = %G.ModifyMonitoredItemsResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: Enum.reverse(results),
      diagnostic_infos: nil
    }

    {engine, response}
  end

  # --- SetMonitoringMode ---

  def set_monitoring_mode(%__MODULE__{} = engine, request) do
    sub_id = request.subscription_id
    mode = monitoring_mode_from_int(request.monitoring_mode)
    sub_items = Map.get(engine.monitored_items, sub_id, %{})

    {sub_items, results} =
      Enum.reduce(request.monitored_item_ids || [], {sub_items, []}, fn mi_id, {items, results} ->
        apply_monitoring_mode(items, results, mi_id, mode)
      end)

    engine = %{engine | monitored_items: Map.put(engine.monitored_items, sub_id, sub_items)}

    response = %G.SetMonitoringModeResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: Enum.reverse(results),
      diagnostic_infos: nil
    }

    {engine, response}
  end

  defp apply_monitoring_mode(items, results, mi_id, mode) do
    case Map.fetch(items, mi_id) do
      {:ok, mi} ->
        mi = %{mi | monitoring_mode: mode}
        mi = if mode == :disabled, do: MonitoredItem.clear_queue(mi), else: mi
        {Map.put(items, mi_id, mi), [@good | results]}

      :error ->
        {items, [@bad_monitored_item_id_invalid | results]}
    end
  end

  # --- Publish (State Machine) ---
  # Part 4, §5.14.1, Table 79

  @doc """
  Enqueue a Publish request. Per the spec, Publish requests are queued and
  consumed by subscriptions when their publishing timer fires.

  Returns `{engine, responses}` where `responses` is a list of
  `{request_id, response}` tuples to send back to the client.

  Immediate responses occur when:
  - No subscriptions exist (Bad_NoSubscription)
  - A subscription is in :late state (transitions to :normal or :keep_alive)
  - MoreNotifications is true on a :normal subscription
  """
  def enqueue_publish(%__MODULE__{} = engine, request, request_id) do
    # Process acknowledgements first
    {engine, ack_results} = process_acks(engine, request.subscription_acknowledgements)

    if map_size(engine.subscriptions) == 0 do
      response = %G.PublishResponse{
        response_header: ServiceDispatcher.response_header(request, @bad_no_subscription),
        subscription_id: 0,
        available_sequence_numbers: nil,
        more_notifications: false,
        notification_message: empty_notification_message(),
        results: ack_results,
        diagnostic_infos: nil
      }

      {engine, [{request_id, response}]}
    else
      # Queue the publish request
      queued = %{request: request, request_id: request_id, ack_results: ack_results}
      engine = %{engine | publish_queue: :queue.in(queued, engine.publish_queue)}

      # Check if any subscription can consume immediately
      process_queued_publishes(engine)
    end
  end

  @doc """
  Called when the publishing timer fires. Implements the state machine transitions
  for timer expiry (Part 4, Table 79, rows 6-9, 12, 15-17).

  Returns `{engine, responses, expired_sub_ids}` where:
  - `responses` is a list of `{request_id, response}` to send
  - `expired_sub_ids` is a list of subscription IDs that timed out
  """
  def tick(%__MODULE__{} = engine) do
    # Sample all monitored items
    engine = sample_all(engine)

    # Process each subscription's timer expiry
    {engine, expired_ids, tick_responses} =
      Enum.reduce(engine.subscriptions, {engine, [], []}, fn {sub_id, sub}, {eng, expired, resps} ->
        tick_subscription(eng, sub_id, sub, expired, resps)
      end)

    # Clean up expired subscriptions
    engine =
      Enum.reduce(expired_ids, engine, fn sub_id, eng ->
        %{
          eng
          | subscriptions: Map.delete(eng.subscriptions, sub_id),
            monitored_items: Map.delete(eng.monitored_items, sub_id),
            sequence_numbers: Map.delete(eng.sequence_numbers, sub_id),
            retransmit_queue: Map.delete(eng.retransmit_queue, sub_id)
        }
      end)

    # Try to consume any queued publishes (subscriptions may have transitioned to :late)
    {engine, queued_responses} = process_queued_publishes(engine)

    {engine, tick_responses ++ queued_responses, expired_ids}
  end

  # Per-subscription timer expiry logic (Table 79)
  defp tick_subscription(engine, sub_id, sub, expired, responses) do
    publish_req_queued = not :queue.is_empty(engine.publish_queue)
    notifications_available = has_notifications?(engine, sub_id)

    case sub.state do
      :normal ->
        tick_normal(engine, sub_id, sub, publish_req_queued, notifications_available, expired, responses)

      :late ->
        # Row 12: PublishingTimer expires in Late → stay Late, decrement lifetime
        sub = decrement_lifetime(sub)

        if sub.lifetime_counter <= 0 do
          {engine, [sub_id | expired], responses}
        else
          engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}
          {engine, expired, responses}
        end

      :keep_alive ->
        tick_keep_alive(engine, sub_id, sub, publish_req_queued, notifications_available, expired, responses)
    end
  end

  # Normal state timer expiry (Table 79, rows 6-9)
  # Determine which row applies, then dispatch to the action helper.
  defp tick_normal(engine, sub_id, sub, pub_queued, notifs, expired, responses) do
    row = normal_row(pub_queued, sub.publishing_enabled, notifs, sub.message_sent)
    apply_normal_row(row, engine, sub_id, sub, expired, responses)
  end

  defp normal_row(true, true, true, _), do: :row6
  defp normal_row(true, _, _, false), do: :row7
  defp normal_row(true, false, _, true), do: :row7
  defp normal_row(false, true, true, _), do: :row8
  defp normal_row(false, _, _, false), do: :row8
  defp normal_row(_, _, _, _), do: :row9

  defp apply_normal_row(:row6, engine, sub_id, _sub, expired, responses) do
    dequeue_and_send_notifications(engine, sub_id, expired, responses)
  end

  defp apply_normal_row(:row7, engine, sub_id, _sub, expired, responses) do
    dequeue_and_send_keepalive(engine, sub_id, %{message_sent: true}, expired, responses)
  end

  defp apply_normal_row(:row8, engine, sub_id, sub, expired, responses) do
    transition_or_expire(engine, sub_id, sub, %{state: :late}, expired, responses)
  end

  defp apply_normal_row(:row9, engine, sub_id, sub, expired, responses) do
    transition_or_expire(
      engine,
      sub_id,
      sub,
      %{state: :keep_alive, keep_alive_counter: sub.max_keep_alive_count, message_sent: false},
      expired,
      responses
    )
  end

  # KeepAlive state timer expiry (Table 79, rows 14-17)
  defp tick_keep_alive(engine, sub_id, sub, pub_queued, notifs, expired, responses) do
    row = keepalive_row(pub_queued, sub.publishing_enabled, notifs, sub.keep_alive_counter)
    apply_keepalive_row(row, engine, sub_id, sub, expired, responses)
  end

  defp keepalive_row(true, true, true, _), do: :row14
  defp keepalive_row(true, _, _, c) when c <= 1, do: :row15
  defp keepalive_row(_, false, _, c) when c > 1, do: :row16
  defp keepalive_row(_, _, false, c) when c > 1, do: :row16
  defp keepalive_row(false, _, _, _), do: :row17
  defp keepalive_row(_, _, _, _), do: :row_default

  defp apply_keepalive_row(:row14, engine, sub_id, _sub, expired, responses) do
    dequeue_and_send_notifications(engine, sub_id, expired, responses, %{state: :normal})
  end

  defp apply_keepalive_row(:row15, engine, sub_id, sub, expired, responses) do
    dequeue_and_send_keepalive(
      engine,
      sub_id,
      %{keep_alive_counter: sub.max_keep_alive_count},
      expired,
      responses
    )
  end

  defp apply_keepalive_row(:row16, engine, sub_id, sub, expired, responses) do
    sub = %{sub | keep_alive_counter: sub.keep_alive_counter - 1}
    transition_or_expire(engine, sub_id, sub, %{}, expired, responses)
  end

  defp apply_keepalive_row(:row17, engine, sub_id, sub, expired, responses) do
    transition_or_expire(engine, sub_id, sub, %{state: :late}, expired, responses)
  end

  defp apply_keepalive_row(:row_default, engine, sub_id, sub, expired, responses) do
    transition_or_expire(engine, sub_id, sub, %{}, expired, responses)
  end

  # Dequeue a publish request, build and return notifications
  defp dequeue_and_send_notifications(engine, sub_id, expired, responses, extra_fields \\ %{}) do
    {engine, queued} = dequeue_publish(engine)
    engine = reset_lifetime_counter(engine, sub_id)
    {engine, response, more} = build_and_send_notifications(engine, sub_id, queued)

    updates = Map.merge(%{message_sent: true, more_notifications: more}, extra_fields)
    engine = update_subscription(engine, sub_id, updates)
    {engine, expired, [{queued.request_id, response} | responses]}
  end

  # Dequeue a publish request, build and return a keep-alive
  defp dequeue_and_send_keepalive(engine, sub_id, updates, expired, responses) do
    {engine, queued} = dequeue_publish(engine)
    engine = reset_lifetime_counter(engine, sub_id)
    {engine, response} = build_keep_alive_response(engine, sub_id, queued)
    engine = update_subscription(engine, sub_id, updates)
    {engine, expired, [{queued.request_id, response} | responses]}
  end

  # Apply updates to subscription, decrementing lifetime; expire if counter reaches 0
  defp transition_or_expire(engine, sub_id, sub, updates, expired, responses) do
    sub = decrement_lifetime(sub)

    if sub.lifetime_counter <= 0 do
      {engine, [sub_id | expired], responses}
    else
      sub = Map.merge(sub, updates)
      engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}
      {engine, expired, responses}
    end
  end

  defp update_subscription(engine, sub_id, updates) do
    sub = Map.merge(Map.fetch!(engine.subscriptions, sub_id), updates)
    %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}
  end

  # Process queued Publish requests against subscriptions in :late state
  # or subscriptions with MoreNotifications in :normal state.
  # Returns {engine, responses_list}
  defp process_queued_publishes(engine) do
    process_queued_publishes(engine, [])
  end

  defp process_queued_publishes(engine, responses) do
    if :queue.is_empty(engine.publish_queue) do
      {engine, responses}
    else
      case find_immediate_subscription(engine) do
        nil ->
          {engine, responses}

        {sub_id, reason} ->
          {{:value, queued}, queue} = :queue.out(engine.publish_queue)
          engine = %{engine | publish_queue: queue}
          {engine, response} = handle_immediate_publish(engine, sub_id, reason, queued)
          process_queued_publishes(engine, [{queued.request_id, response} | responses])
      end
    end
  end

  # Find a subscription that needs immediate Publish response
  defp find_immediate_subscription(engine) do
    # First check for MoreNotifications in Normal state (Row 5)
    more =
      Enum.find(engine.subscriptions, fn {_id, sub} ->
        sub.state == :normal and sub.more_notifications and sub.publishing_enabled
      end)

    case more do
      {sub_id, _sub} ->
        {sub_id, :more_notifications}

      nil ->
        # Then check for Late state subscriptions (Rows 10-11)
        late =
          engine.subscriptions
          |> Enum.filter(fn {_id, sub} -> sub.state == :late end)
          |> Enum.sort_by(fn {_id, sub} -> -sub.priority end)

        case late do
          [{sub_id, _sub} | _] -> {sub_id, :late}
          [] -> nil
        end
    end
  end

  # Handle immediate publish for a subscription
  defp handle_immediate_publish(engine, sub_id, :more_notifications, queued) do
    # Row 5: Normal, MoreNotifications, PublishingEnabled
    engine = reset_lifetime_counter(engine, sub_id)
    {engine, response, more} = build_and_send_notifications(engine, sub_id, queued)
    sub = %{Map.fetch!(engine.subscriptions, sub_id) | message_sent: true, more_notifications: more}
    engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}
    {engine, response}
  end

  defp handle_immediate_publish(engine, sub_id, :late, queued) do
    sub = Map.fetch!(engine.subscriptions, sub_id)
    notifications_available = has_notifications?(engine, sub_id)

    if sub.publishing_enabled and (notifications_available or sub.more_notifications) do
      # Row 10: Late, PublishReq received, notifications available → Normal
      engine = reset_lifetime_counter(engine, sub_id)
      {engine, response, more} = build_and_send_notifications(engine, sub_id, queued)
      sub = %{Map.fetch!(engine.subscriptions, sub_id) | state: :normal, message_sent: true, more_notifications: more}
      engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}
      {engine, response}
    else
      # Row 11: Late, PublishReq received, no notifications → KeepAlive
      engine = reset_lifetime_counter(engine, sub_id)
      {engine, response} = build_keep_alive_response(engine, sub_id, queued)

      sub = %{
        Map.fetch!(engine.subscriptions, sub_id)
        | state: :keep_alive,
          message_sent: true,
          keep_alive_counter: sub.max_keep_alive_count
      }

      engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}
      {engine, response}
    end
  end

  @doc """
  Legacy synchronous publish for backwards compatibility with tests.
  Enqueues and immediately ticks to produce a response.
  """
  def publish(%__MODULE__{} = engine, request) do
    # Sample first
    engine = sample_all(engine)

    {engine, ack_results} = process_acks(engine, request.subscription_acknowledgements)

    if map_size(engine.subscriptions) == 0 do
      response = %G.PublishResponse{
        response_header: ServiceDispatcher.response_header(request, @bad_no_subscription),
        subscription_id: 0,
        available_sequence_numbers: nil,
        more_notifications: false,
        notification_message: empty_notification_message(),
        results: ack_results,
        diagnostic_infos: nil
      }

      {engine, response}
    else
      {sub_id, engine} = find_publishable_subscription(engine)
      engine = reset_lifetime_counter(engine, sub_id)
      {engine, notification_msg, more_notifications} = build_notification_message(engine, sub_id)
      engine = store_for_retransmit(engine, sub_id, notification_msg)
      available_seqs = get_available_sequence_numbers(engine, sub_id)

      response = %G.PublishResponse{
        response_header: ServiceDispatcher.response_header(request),
        subscription_id: sub_id,
        available_sequence_numbers: available_seqs,
        more_notifications: more_notifications,
        notification_message: notification_msg,
        results: ack_results,
        diagnostic_infos: nil
      }

      {engine, response}
    end
  end

  # --- Republish ---

  def republish(%__MODULE__{} = engine, request) do
    sub_id = request.subscription_id
    seq = request.retransmit_sequence_number
    retransmit_list = Map.get(engine.retransmit_queue, sub_id, [])

    case Enum.find(retransmit_list, fn msg -> msg.sequence_number == seq end) do
      nil ->
        response = %G.RepublishResponse{
          response_header: ServiceDispatcher.response_header(request, @bad_message_not_available),
          notification_message: empty_notification_message()
        }

        {engine, response}

      msg ->
        response = %G.RepublishResponse{
          response_header: ServiceDispatcher.response_header(request),
          notification_message: msg
        }

        {engine, response}
    end
  end

  # --- Lifecycle ---

  @doc """
  Tick all subscriptions' lifetime counters. Call once per publishing interval.

  Returns `{engine, expired_subscription_ids, status_notifications}`.
  Expired subscriptions and their monitored items are automatically cleaned up.
  Per Part 4, §5.13.1.1(h): produces StatusChangeNotification with Bad_Timeout
  for each expired subscription.

  DEPRECATED: Use tick/1 instead, which implements the full state machine.
  """
  def tick_subscriptions(%__MODULE__{} = engine) do
    {remaining, expired_ids} =
      Enum.reduce(engine.subscriptions, {%{}, []}, fn {sub_id, sub}, {kept, expired} ->
        new_counter = sub.lifetime_counter - 1

        if new_counter <= 0 do
          {kept, [sub_id | expired]}
        else
          {Map.put(kept, sub_id, %{sub | lifetime_counter: new_counter}), expired}
        end
      end)

    engine = %{engine | subscriptions: remaining}

    status_notifications = Enum.map(expired_ids, fn sub_id -> {sub_id, @bad_timeout} end)

    engine =
      Enum.reduce(expired_ids, engine, fn sub_id, eng ->
        %{
          eng
          | monitored_items: Map.delete(eng.monitored_items, sub_id),
            sequence_numbers: Map.delete(eng.sequence_numbers, sub_id),
            retransmit_queue: Map.delete(eng.retransmit_queue, sub_id)
        }
      end)

    {engine, expired_ids, status_notifications}
  end

  # --- Event injection ---

  @doc """
  Inject an event notification into a monitored item's queue.
  Used for server-generated events.
  """
  def inject_event(%__MODULE__{} = engine, sub_id, mi_id, event_fields) do
    sub_items = Map.get(engine.monitored_items, sub_id, %{})

    case Map.fetch(sub_items, mi_id) do
      {:ok, mi} ->
        {mi, _enqueued?} = MonitoredItem.sample_event(mi, event_fields)
        sub_items = Map.put(sub_items, mi_id, mi)
        %{engine | monitored_items: Map.put(engine.monitored_items, sub_id, sub_items)}

      :error ->
        engine
    end
  end

  # --- SetTriggering (Part 4, §5.12.5) ---

  def set_triggering(%__MODULE__{} = engine, request) do
    sub_id = request.subscription_id
    sub_items = Map.get(engine.monitored_items, sub_id, %{})

    cond do
      not Map.has_key?(engine.subscriptions, sub_id) ->
        {engine, set_triggering_error(request, @bad_subscription_id_invalid)}

      not Map.has_key?(sub_items, request.triggering_item_id) ->
        {engine, set_triggering_error(request, @bad_monitored_item_id_invalid)}

      true ->
        apply_triggering(engine, request, sub_id, sub_items)
    end
  end

  defp set_triggering_error(request, status_code) do
    %G.SetTriggeringResponse{
      response_header: ServiceDispatcher.response_header(request, status_code),
      add_results: nil,
      add_diagnostic_infos: nil,
      remove_results: nil,
      remove_diagnostic_infos: nil
    }
  end

  defp apply_triggering(engine, request, sub_id, sub_items) do
    triggering_id = request.triggering_item_id
    links_to_add = request.links_to_add || []
    links_to_remove = request.links_to_remove || []

    add_results = validate_triggering_links(sub_items, links_to_add)
    remove_results = validate_triggering_links(sub_items, links_to_remove)

    link_key = {sub_id, triggering_id}
    current_links = Map.get(engine.triggering_links, link_key, MapSet.new())

    current_links =
      Enum.zip(links_to_add, add_results)
      |> Enum.reduce(current_links, fn
        {id, 0}, acc -> MapSet.put(acc, id)
        _, acc -> acc
      end)

    current_links =
      Enum.zip(links_to_remove, remove_results)
      |> Enum.reduce(current_links, fn
        {id, 0}, acc -> MapSet.delete(acc, id)
        _, acc -> acc
      end)

    engine = %{engine | triggering_links: Map.put(engine.triggering_links, link_key, current_links)}

    response = %G.SetTriggeringResponse{
      response_header: ServiceDispatcher.response_header(request),
      add_results: if(add_results != [], do: add_results),
      add_diagnostic_infos: nil,
      remove_results: if(remove_results != [], do: remove_results),
      remove_diagnostic_infos: nil
    }

    {engine, response}
  end

  defp validate_triggering_links(sub_items, link_ids) do
    Enum.map(link_ids, fn triggered_id ->
      if Map.has_key?(sub_items, triggered_id), do: @good, else: @bad_monitored_item_id_invalid
    end)
  end

  # --- Sampling ---

  @doc """
  Sample all monitored items from the address space.
  Call this periodically from the connection handler timer.
  """
  def sample_all(%__MODULE__{} = engine) do
    updated_items =
      Map.new(engine.monitored_items, fn {sub_id, items_map} ->
        {sub_id, sample_subscription_items(engine.address_space, items_map)}
      end)

    %{engine | monitored_items: updated_items}
  end

  defp sample_subscription_items(address_space, items_map) do
    Map.new(items_map, fn {mi_id, mi} ->
      {mi_id, sample_single_item(address_space, mi)}
    end)
  end

  defp sample_single_item(address_space, mi) do
    case read_value(address_space, mi.node_id, mi.attribute_id) do
      {:ok, dv} ->
        {updated_mi, _changed?} = MonitoredItem.sample(mi, dv)
        updated_mi

      {:error, _} ->
        mi
    end
  end

  # --- Private helpers ---

  defp has_notifications?(engine, sub_id) do
    items = Map.get(engine.monitored_items, sub_id, %{})

    Enum.any?(items, fn {_id, mi} ->
      mi.monitoring_mode == :reporting and :queue.len(mi.queue) > 0
    end)
  end

  defp decrement_lifetime(sub) do
    %{sub | lifetime_counter: sub.lifetime_counter - 1}
  end

  defp dequeue_publish(engine) do
    {{:value, queued}, queue} = :queue.out(engine.publish_queue)
    {%{engine | publish_queue: queue}, queued}
  end

  defp build_and_send_notifications(engine, sub_id, queued) do
    {engine, notification_msg, more_notifications} = build_notification_message(engine, sub_id)
    engine = store_for_retransmit(engine, sub_id, notification_msg)
    available_seqs = get_available_sequence_numbers(engine, sub_id)

    response = %G.PublishResponse{
      response_header: ServiceDispatcher.response_header(queued.request),
      subscription_id: sub_id,
      available_sequence_numbers: available_seqs,
      more_notifications: more_notifications,
      notification_message: notification_msg,
      results: queued.ack_results,
      diagnostic_infos: nil
    }

    {engine, response, more_notifications}
  end

  defp build_keep_alive_response(engine, sub_id, queued) do
    seq = Map.get(engine.sequence_numbers, sub_id, 1)
    available_seqs = get_available_sequence_numbers(engine, sub_id)

    response = %G.PublishResponse{
      response_header: ServiceDispatcher.response_header(queued.request),
      subscription_id: sub_id,
      available_sequence_numbers: available_seqs,
      more_notifications: false,
      notification_message: %G.NotificationMessage{
        sequence_number: seq,
        publish_time: DateTime.utc_now(),
        notification_data: nil
      },
      results: queued.ack_results,
      diagnostic_infos: nil
    }

    # Keep-alive does NOT increment sequence number (Part 4, §5.14.2.2)
    {engine, response}
  end

  defp empty_notification_message do
    %G.NotificationMessage{
      sequence_number: 0,
      publish_time: DateTime.utc_now(),
      notification_data: nil
    }
  end

  defp process_acks(engine, nil), do: {engine, nil}
  defp process_acks(engine, []), do: {engine, nil}

  defp process_acks(engine, acks) do
    {engine, results} =
      Enum.reduce(acks, {engine, []}, fn ack, {eng, results} ->
        process_single_ack(eng, results, ack)
      end)

    {engine, Enum.reverse(results)}
  end

  defp process_single_ack(eng, results, ack) do
    sub_id = ack.subscription_id
    seq = ack.sequence_number
    retransmit_list = Map.get(eng.retransmit_queue, sub_id, [])

    if Enum.any?(retransmit_list, fn msg -> msg.sequence_number == seq end) do
      updated = Enum.reject(retransmit_list, fn msg -> msg.sequence_number == seq end)
      eng = %{eng | retransmit_queue: Map.put(eng.retransmit_queue, sub_id, updated)}
      {eng, [@good | results]}
    else
      {eng, [@bad_message_not_available | results]}
    end
  end

  defp find_publishable_subscription(engine) do
    subs_with_notifications =
      engine.subscriptions
      |> Enum.filter(fn {sub_id, sub} ->
        sub.publishing_enabled &&
          (
            items = Map.get(engine.monitored_items, sub_id, %{})
            Enum.any?(items, fn {_id, mi} -> :queue.len(mi.queue) > 0 end)
          )
      end)
      |> Enum.sort_by(fn {_id, sub} -> -sub.priority end)

    case subs_with_notifications do
      [{sub_id, _sub} | _] ->
        {sub_id, engine}

      [] ->
        sub_id = engine.subscriptions |> Map.keys() |> List.first()
        {sub_id, engine}
    end
  end

  defp build_notification_message(engine, sub_id) do
    seq = Map.get(engine.sequence_numbers, sub_id, 1)
    sub = Map.get(engine.subscriptions, sub_id)
    items = Map.get(engine.monitored_items, sub_id, %{})

    publishing_enabled = sub != nil and sub.publishing_enabled
    max_notifs = if sub, do: sub.max_notifications_per_publish, else: 0

    {updated_items, all_notifications} =
      Enum.reduce(items, {%{}, []}, fn {mi_id, mi}, {item_acc, notifs} ->
        if publishing_enabled and mi.monitoring_mode == :reporting do
          item_notifs =
            mi
            |> MonitoredItem.drain_queue()
            |> Enum.map(&apply_timestamps_to_return(&1, mi.timestamps_to_return))

          cleared_mi = MonitoredItem.clear_queue(mi)
          {Map.put(item_acc, mi_id, cleared_mi), notifs ++ item_notifs}
        else
          {Map.put(item_acc, mi_id, mi), notifs}
        end
      end)

    total_count = length(all_notifications)

    {all_notifications, more_notifications} =
      if max_notifs > 0 and total_count > max_notifs do
        {Enum.take(all_notifications, max_notifs), true}
      else
        {all_notifications, false}
      end

    engine = %{
      engine
      | monitored_items: Map.put(engine.monitored_items, sub_id, updated_items),
        sequence_numbers: Map.put(engine.sequence_numbers, sub_id, seq + 1)
    }

    {data_changes, events} =
      Enum.split_with(all_notifications, fn notif -> Map.has_key?(notif, :value) end)

    notification_data = build_notification_data(data_changes, events)

    msg = %G.NotificationMessage{
      sequence_number: seq,
      publish_time: DateTime.utc_now(),
      notification_data: notification_data
    }

    {engine, msg, more_notifications}
  end

  defp build_notification_data([], []), do: nil

  defp build_notification_data(data_changes, events) do
    build_data_change_part(data_changes) ++ build_event_part(events)
  end

  defp build_data_change_part([]), do: []

  defp build_data_change_part(data_changes) do
    mi_notifications =
      Enum.map(data_changes, fn notif ->
        %G.MonitoredItemNotification{
          client_handle: notif.client_handle,
          value: notif.value
        }
      end)

    dcn = %G.DataChangeNotification{
      monitored_items: mi_notifications,
      diagnostic_infos: nil
    }

    [wrap_in_extension_object(dcn, 811)]
  end

  defp build_event_part([]), do: []

  defp build_event_part(events) do
    event_fields =
      Enum.map(events, fn notif ->
        %G.EventFieldList{
          client_handle: notif.client_handle,
          event_fields: notif.event_fields
        }
      end)

    enl = %G.EventNotificationList{events: event_fields}
    [wrap_in_extension_object(enl, 916)]
  end

  defp store_for_retransmit(engine, sub_id, msg) do
    retransmit_list = Map.get(engine.retransmit_queue, sub_id, [])
    retransmit_list = [msg | retransmit_list]

    retransmit_list =
      if length(retransmit_list) > @max_retransmit_queue do
        Enum.take(retransmit_list, @max_retransmit_queue)
      else
        retransmit_list
      end

    %{engine | retransmit_queue: Map.put(engine.retransmit_queue, sub_id, retransmit_list)}
  end

  defp get_available_sequence_numbers(engine, sub_id) do
    retransmit_list = Map.get(engine.retransmit_queue, sub_id, [])

    case Enum.map(retransmit_list, & &1.sequence_number) do
      [] -> nil
      seqs -> seqs
    end
  end

  defp read_value(address_space, node_id, attribute_id) do
    case AddressSpace.get_node(address_space, node_id) do
      {:ok, node} ->
        read_attribute(node, attribute_id)

      {:error, _} = err ->
        err
    end
  end

  defp read_attribute(node, 13) do
    case node.attrs do
      %{value: val} when not is_nil(val) ->
        {:ok, %DataValue{value: val, status: 0}}

      _ ->
        {:error, :no_value}
    end
  end

  defp read_attribute(node, 1) do
    {:ok, %DataValue{value: %Variant{type: :node_id, value: node.node_id}, status: 0}}
  end

  defp read_attribute(node, 2) do
    class_int = node_class_to_int(node.node_class)
    {:ok, %DataValue{value: %Variant{type: :int32, value: class_int}, status: 0}}
  end

  defp read_attribute(node, 3) do
    {ns, name} = node.browse_name
    qn = %QualifiedName{namespace_index: ns, name: name}
    {:ok, %DataValue{value: %Variant{type: :qualified_name, value: qn}, status: 0}}
  end

  defp read_attribute(node, 4) do
    {locale, text} = node.display_name || {nil, ""}
    lt = %LocalizedText{locale: locale, text: text}
    {:ok, %DataValue{value: %Variant{type: :localized_text, value: lt}, status: 0}}
  end

  defp read_attribute(_node, _attr_id) do
    {:error, :unsupported_attribute_for_sampling}
  end

  defp node_class_to_int(:object), do: 1
  defp node_class_to_int(:variable), do: 2
  defp node_class_to_int(:method), do: 4
  defp node_class_to_int(:object_type), do: 8
  defp node_class_to_int(:variable_type), do: 16
  defp node_class_to_int(:reference_type), do: 32
  defp node_class_to_int(:data_type), do: 64
  defp node_class_to_int(:view), do: 128
  defp node_class_to_int(_), do: 0

  defp reset_lifetime_counter(engine, sub_id) do
    case Map.fetch(engine.subscriptions, sub_id) do
      {:ok, sub} ->
        sub = %{sub | lifetime_counter: sub.lifetime_count}
        %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}

      :error ->
        engine
    end
  end

  defp apply_timestamps_to_return(%{value: %DataValue{} = dv} = notif, 0) do
    %{notif | value: %{dv | server_timestamp: nil, server_picoseconds: nil}}
  end

  defp apply_timestamps_to_return(%{value: %DataValue{} = dv} = notif, 1) do
    %{notif | value: %{dv | source_timestamp: nil, source_picoseconds: nil}}
  end

  defp apply_timestamps_to_return(%{value: %DataValue{} = dv} = notif, 3) do
    %{
      notif
      | value: %{dv | source_timestamp: nil, source_picoseconds: nil, server_timestamp: nil, server_picoseconds: nil}
    }
  end

  defp apply_timestamps_to_return(notif, _), do: notif

  defp monitoring_mode_from_int(0), do: :disabled
  defp monitoring_mode_from_int(1), do: :sampling
  defp monitoring_mode_from_int(2), do: :reporting
  defp monitoring_mode_from_int(_), do: :reporting

  defp wrap_in_extension_object(struct, encoding_id) do
    body = IO.iodata_to_binary(struct.__struct__.encode(struct))

    %ExtensionObject{
      type_id: %NodeId{namespace: 0, type: :numeric, value: encoding_id},
      encoding: :binary,
      body: body
    }
  end
end
