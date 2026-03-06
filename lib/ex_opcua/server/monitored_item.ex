defmodule ExOpcua.Server.MonitoredItem do
  @moduledoc """
  Server-side monitored item with sampling, data change detection,
  deadband filtering, and queue management.
  """

  alias ExOpcua.Types.DataValue

  defstruct [
    :id,
    :subscription_id,
    :node_id,
    :attribute_id,
    :client_handle,
    :filter,
    :last_value,
    sampling_interval: 1000.0,
    queue_size: 1,
    discard_oldest: true,
    monitoring_mode: :reporting,
    timestamps_to_return: 2,
    queue: :queue.new()
  ]

  @doc """
  Create a new monitored item from keyword options.
  """
  def new(opts) do
    %__MODULE__{
      id: Keyword.fetch!(opts, :id),
      subscription_id: Keyword.fetch!(opts, :subscription_id),
      node_id: Keyword.fetch!(opts, :node_id),
      attribute_id: Keyword.fetch!(opts, :attribute_id),
      client_handle: Keyword.fetch!(opts, :client_handle),
      sampling_interval: Keyword.get(opts, :sampling_interval, 1000.0),
      queue_size: Keyword.get(opts, :queue_size, 1),
      discard_oldest: Keyword.get(opts, :discard_oldest, true),
      monitoring_mode: Keyword.get(opts, :monitoring_mode, :reporting),
      timestamps_to_return: Keyword.get(opts, :timestamps_to_return, 2),
      filter: Keyword.get(opts, :filter),
      last_value: nil,
      queue: :queue.new()
    }
  end

  @doc """
  Sample a new data value. Returns `{updated_item, changed?}`.

  If the monitoring mode is `:disabled`, sampling is skipped.
  If the value passes the data change filter (or is the first sample),
  it's enqueued as a notification.
  """
  def sample(%__MODULE__{monitoring_mode: :disabled} = mi, _data_value) do
    {mi, false}
  end

  def sample(%__MODULE__{} = mi, %DataValue{} = dv) do
    if value_changed?(mi, dv) do
      notification = %{client_handle: mi.client_handle, value: dv}
      mi = enqueue(mi, notification)
      mi = %{mi | last_value: dv}
      {mi, true}
    else
      {mi, false}
    end
  end

  @doc """
  Sample an event. Returns `{updated_item, enqueued?}`.

  Events are not compared against last_value — each event that passes
  the filter is enqueued.
  """
  def sample_event(%__MODULE__{monitoring_mode: :disabled} = mi, _event_fields) do
    {mi, false}
  end

  def sample_event(%__MODULE__{} = mi, event_fields) do
    if passes_event_filter?(mi.filter, event_fields) do
      notification = %{client_handle: mi.client_handle, event_fields: event_fields}
      mi = enqueue(mi, notification)
      {mi, true}
    else
      {mi, false}
    end
  end

  @doc """
  Drain all notifications from the queue, returning them in order.
  """
  def drain_queue(%__MODULE__{queue: queue}) do
    :queue.to_list(queue)
  end

  @doc """
  Clear the notification queue.
  """
  def clear_queue(%__MODULE__{} = mi) do
    %{mi | queue: :queue.new()}
  end

  # --- Private ---

  defp value_changed?(%{last_value: nil}, _dv), do: true

  defp value_changed?(%{last_value: last, filter: filter}, dv) do
    check_trigger(data_change_trigger(filter), filter, last, dv)
  end

  defp check_trigger(0, _filter, last, dv), do: last.status != dv.status

  defp check_trigger(1, filter, last, dv) do
    cond do
      last.status != dv.status -> true
      last.value == dv.value -> false
      true -> passes_deadband?(filter, last.value, dv.value)
    end
  end

  defp check_trigger(2, filter, last, dv) do
    cond do
      last.status != dv.status -> true
      last.source_timestamp != dv.source_timestamp -> true
      last.value == dv.value -> false
      true -> passes_deadband?(filter, last.value, dv.value)
    end
  end

  defp data_change_trigger({:data_change_trigger, t}), do: t
  defp data_change_trigger(_), do: 1

  defp passes_deadband?(nil, _old, _new), do: true

  defp passes_deadband?({:absolute_deadband, deadband}, old, new) when is_number(old) and is_number(new) do
    abs(new - old) > deadband
  end

  defp passes_deadband?({:percent_deadband, percent, {low, high}}, old, new) when is_number(old) and is_number(new) do
    range = high - low
    threshold = range * percent / 100.0
    abs(new - old) > threshold
  end

  defp passes_deadband?(_filter, _old, _new), do: true

  defp passes_event_filter?(:event, _event_fields), do: true
  defp passes_event_filter?(nil, _event_fields), do: true

  defp passes_event_filter?({:event_filter, select_fn}, event_fields) when is_function(select_fn, 1) do
    select_fn.(event_fields)
  end

  defp passes_event_filter?({:event_filter, %{where_clause: nil}}, _event_fields), do: true
  defp passes_event_filter?({:event_filter, %{where_clause: %{elements: nil}}}, _event_fields), do: true
  defp passes_event_filter?({:event_filter, %{where_clause: %{elements: []}}}, _event_fields), do: true

  defp passes_event_filter?({:event_filter, %{where_clause: %{elements: elements}}}, event_fields) do
    evaluate_content_filter(elements, event_fields)
  end

  defp passes_event_filter?(_filter, _event_fields), do: true

  # ContentFilter evaluation (Part 4, §7.7.3)
  # Evaluates the first element (root) of the content filter tree
  defp evaluate_content_filter([root | _rest] = elements, event_fields) do
    evaluate_filter_element(root, elements, event_fields)
  end

  defp evaluate_filter_element(%{filter_operator: op, filter_operands: operands}, elements, event_fields) do
    resolved = Enum.map(operands || [], &resolve_operand(&1, elements, event_fields))
    apply_filter_operator(op, resolved)
  end

  defp apply_filter_operator(:equals, resolved), do: binary_compare(resolved, &==/2)
  defp apply_filter_operator(:greater_than, resolved), do: binary_compare(resolved, &>/2)
  defp apply_filter_operator(:less_than, resolved), do: binary_compare(resolved, &</2)
  defp apply_filter_operator(:greater_than_or_equal, resolved), do: binary_compare(resolved, &>=/2)
  defp apply_filter_operator(:less_than_or_equal, resolved), do: binary_compare(resolved, &<=/2)
  defp apply_filter_operator(:not, [first | _]), do: not truthy?(first)
  defp apply_filter_operator(:and, [a, b | _]), do: truthy?(a) and truthy?(b)
  defp apply_filter_operator(:or, [a, b | _]), do: truthy?(a) or truthy?(b)
  defp apply_filter_operator(:is_null, [first | _]), do: is_nil(first)
  defp apply_filter_operator(:not, _), do: false
  defp apply_filter_operator(:and, _), do: false
  defp apply_filter_operator(:or, _), do: false
  defp apply_filter_operator(:is_null, _), do: false
  defp apply_filter_operator(_, _), do: true

  defp resolve_operand({:literal, value}, _elements, _event_fields), do: value

  defp resolve_operand({:simple_operand, %{browse_path: browse_path}}, _elements, event_fields) do
    # Extract field from event by browse_path (last segment name)
    field_name =
      case List.last(browse_path || []) do
        {_ns, name} -> name
        name when is_binary(name) -> name
        _ -> nil
      end

    Map.get(event_fields, field_name)
  end

  defp resolve_operand({:element, index}, elements, event_fields) when is_integer(index) do
    case Enum.at(elements, index) do
      nil -> nil
      elem -> evaluate_filter_element(elem, elements, event_fields)
    end
  end

  defp resolve_operand(_, _elements, _event_fields), do: nil

  defp binary_compare([a, b | _], op) when is_number(a) and is_number(b), do: op.(a, b)
  defp binary_compare([a, b | _], op), do: op.(a, b)
  defp binary_compare(_, _op), do: false

  defp truthy?(nil), do: false
  defp truthy?(false), do: false
  defp truthy?(_), do: true

  # Part 4, §5.12.1.5: Overflow bit (0x0480) set on StatusCode when queue overflows
  @overflow_bit 0x0480

  defp enqueue(%{queue_size: max_size, discard_oldest: discard_oldest, queue: queue} = mi, notification) do
    if :queue.len(queue) >= max_size do
      if discard_oldest do
        # Drop oldest, add newest with overflow bit
        {_, queue} = :queue.out(queue)
        notification = set_overflow_bit(notification)
        %{mi | queue: :queue.in(notification, queue)}
      else
        # Drop newest (don't add), set overflow on last item in queue
        mi
      end
    else
      %{mi | queue: :queue.in(notification, queue)}
    end
  end

  defp set_overflow_bit(%{value: %DataValue{} = dv} = notification) do
    %{notification | value: %{dv | status: Bitwise.bor(dv.status || 0, @overflow_bit)}}
  end

  defp set_overflow_bit(notification), do: notification
end
