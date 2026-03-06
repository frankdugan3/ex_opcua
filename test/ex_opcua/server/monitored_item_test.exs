defmodule ExOpcua.Server.MonitoredItemTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Server.MonitoredItem
  alias ExOpcua.Types.DataValue
  alias ExOpcua.Types.NodeId

  @node_id %NodeId{namespace: 0, type: :numeric, value: 1000}

  describe "new/1" do
    test "creates monitored item with defaults" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42
        )

      assert mi.id == 1
      assert mi.subscription_id == 10
      assert mi.node_id == @node_id
      assert mi.attribute_id == 13
      assert mi.client_handle == 42
      assert mi.sampling_interval == 1000.0
      assert mi.queue_size == 1
      assert mi.discard_oldest == true
      assert mi.monitoring_mode == :reporting
      assert mi.queue == :queue.new()
      assert mi.last_value == nil
    end

    test "creates with custom parameters" do
      mi =
        MonitoredItem.new(
          id: 2,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 5,
          sampling_interval: 500.0,
          queue_size: 10,
          discard_oldest: false,
          monitoring_mode: :sampling
        )

      assert mi.sampling_interval == 500.0
      assert mi.queue_size == 10
      assert mi.discard_oldest == false
      assert mi.monitoring_mode == :sampling
    end
  end

  describe "sample/2" do
    test "detects value change and enqueues notification" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          queue_size: 5
        )

      dv = %DataValue{value: 100, status: 0}
      {mi, changed?} = MonitoredItem.sample(mi, dv)

      assert changed?
      assert mi.last_value == dv
      assert :queue.len(mi.queue) == 1
    end

    test "no change when value is the same" do
      dv = %DataValue{value: 100, status: 0}

      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          queue_size: 5
        )

      mi = %{mi | last_value: dv}

      {mi, changed?} = MonitoredItem.sample(mi, dv)

      refute changed?
      assert :queue.len(mi.queue) == 0
    end

    test "detects status change" do
      dv1 = %DataValue{value: 100, status: 0}
      dv2 = %DataValue{value: 100, status: 0x80000000}

      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          queue_size: 5
        )

      mi = %{mi | last_value: dv1}

      {_mi, changed?} = MonitoredItem.sample(mi, dv2)
      assert changed?
    end

    test "discard_oldest drops oldest when queue is full" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          queue_size: 2,
          discard_oldest: true
        )

      dv1 = %DataValue{value: 1, status: 0}
      dv2 = %DataValue{value: 2, status: 0}
      dv3 = %DataValue{value: 3, status: 0}

      {mi, _} = MonitoredItem.sample(mi, dv1)
      {mi, _} = MonitoredItem.sample(mi, dv2)
      {mi, _} = MonitoredItem.sample(mi, dv3)

      assert :queue.len(mi.queue) == 2
      # Oldest (dv1) was discarded, should have dv2 and dv3
      notifications = MonitoredItem.drain_queue(mi)
      values = Enum.map(notifications, & &1.value.value)
      assert values == [2, 3]
    end

    test "discard_oldest=false drops newest when queue is full" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          queue_size: 2,
          discard_oldest: false
        )

      dv1 = %DataValue{value: 1, status: 0}
      dv2 = %DataValue{value: 2, status: 0}
      dv3 = %DataValue{value: 3, status: 0}

      {mi, _} = MonitoredItem.sample(mi, dv1)
      {mi, _} = MonitoredItem.sample(mi, dv2)
      {mi, _} = MonitoredItem.sample(mi, dv3)

      assert :queue.len(mi.queue) == 2
      # Newest (dv3) was discarded, should have dv1 and dv2
      notifications = MonitoredItem.drain_queue(mi)
      values = Enum.map(notifications, & &1.value.value)
      assert values == [1, 2]
    end

    test "disabled monitoring mode does not sample" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          monitoring_mode: :disabled
        )

      dv = %DataValue{value: 100, status: 0}
      {mi, changed?} = MonitoredItem.sample(mi, dv)

      refute changed?
      assert :queue.len(mi.queue) == 0
    end
  end

  describe "deadband filtering" do
    test "absolute deadband filters small changes" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          filter: {:absolute_deadband, 5.0}
        )

      dv1 = %DataValue{value: 100.0, status: 0}
      {mi, true} = MonitoredItem.sample(mi, dv1)

      # Change within deadband - should not trigger
      dv2 = %DataValue{value: 103.0, status: 0}
      {mi, changed?} = MonitoredItem.sample(mi, dv2)
      refute changed?

      # Change exceeding deadband - should trigger
      dv3 = %DataValue{value: 106.0, status: 0}
      {_mi, changed?} = MonitoredItem.sample(mi, dv3)
      assert changed?
    end

    test "percent deadband filters small changes" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          filter: {:percent_deadband, 10.0, {0.0, 200.0}}
        )

      dv1 = %DataValue{value: 100.0, status: 0}
      {mi, true} = MonitoredItem.sample(mi, dv1)

      # 10% of range 200 = 20. Change of 15 is within deadband.
      dv2 = %DataValue{value: 115.0, status: 0}
      {mi, changed?} = MonitoredItem.sample(mi, dv2)
      refute changed?

      # Change of 25 exceeds deadband
      dv3 = %DataValue{value: 125.0, status: 0}
      {_mi, changed?} = MonitoredItem.sample(mi, dv3)
      assert changed?
    end
  end

  describe "drain_queue/1" do
    test "returns notifications in order and clears queue" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          queue_size: 10
        )

      dv1 = %DataValue{value: 1, status: 0}
      dv2 = %DataValue{value: 2, status: 0}

      {mi, _} = MonitoredItem.sample(mi, dv1)
      {mi, _} = MonitoredItem.sample(mi, dv2)

      notifications = MonitoredItem.drain_queue(mi)
      assert length(notifications) == 2
      assert Enum.at(notifications, 0).client_handle == 42
      assert Enum.at(notifications, 0).value == dv1
      assert Enum.at(notifications, 1).value == dv2
    end

    test "returns empty list for empty queue" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42
        )

      assert MonitoredItem.drain_queue(mi) == []
    end
  end

  describe "event monitoring" do
    test "enqueues event notification" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 0,
          client_handle: 42,
          queue_size: 10,
          monitoring_mode: :reporting,
          filter: :event
        )

      event_fields = [%{value: "EventType1"}, %{value: 42}]
      {mi, enqueued?} = MonitoredItem.sample_event(mi, event_fields)

      assert enqueued?
      assert :queue.len(mi.queue) == 1
      [notif] = MonitoredItem.drain_queue(mi)
      assert notif.client_handle == 42
      assert notif.event_fields == event_fields
    end

    test "event respects disabled monitoring mode" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 0,
          client_handle: 42,
          queue_size: 10,
          monitoring_mode: :disabled,
          filter: :event
        )

      {mi, enqueued?} = MonitoredItem.sample_event(mi, [%{value: "test"}])
      refute enqueued?
      assert :queue.len(mi.queue) == 0
    end

    test "event queue overflow with discard_oldest" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 0,
          client_handle: 42,
          queue_size: 2,
          discard_oldest: true,
          filter: :event
        )

      {mi, _} = MonitoredItem.sample_event(mi, [%{value: "e1"}])
      {mi, _} = MonitoredItem.sample_event(mi, [%{value: "e2"}])
      {mi, _} = MonitoredItem.sample_event(mi, [%{value: "e3"}])

      assert :queue.len(mi.queue) == 2
      notifications = MonitoredItem.drain_queue(mi)
      fields = Enum.map(notifications, & &1.event_fields)
      assert fields == [[%{value: "e2"}], [%{value: "e3"}]]
    end

    test "event with select clause filtering" do
      # Filter that selects only events matching a predicate
      select_fn = fn fields -> Enum.any?(fields, &(&1.value == "important")) end

      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 0,
          client_handle: 42,
          queue_size: 10,
          filter: {:event_filter, select_fn}
        )

      # Non-matching event
      {mi, enqueued?} = MonitoredItem.sample_event(mi, [%{value: "boring"}])
      refute enqueued?

      # Matching event
      {_mi, enqueued?} = MonitoredItem.sample_event(mi, [%{value: "important"}])
      assert enqueued?
    end
  end

  describe "clear_queue/1" do
    test "empties the queue" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 10,
          node_id: @node_id,
          attribute_id: 13,
          client_handle: 42,
          queue_size: 10
        )

      dv = %DataValue{value: 1, status: 0}
      {mi, _} = MonitoredItem.sample(mi, dv)
      assert :queue.len(mi.queue) == 1

      mi = MonitoredItem.clear_queue(mi)
      assert :queue.len(mi.queue) == 0
    end
  end
end
