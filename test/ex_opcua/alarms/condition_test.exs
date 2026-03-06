defmodule ExOpcua.Alarms.ConditionTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Alarms.Condition
  alias ExOpcua.Types.NodeId

  setup do
    condition =
      Condition.new(
        node_id: %NodeId{namespace: 0, type: :numeric, value: 5000},
        condition_name: "TestAlarm",
        source_node: %NodeId{namespace: 0, type: :numeric, value: 1000}
      )

    %{condition: condition}
  end

  describe "AL4: EventId generation" do
    test "to_event_fields includes event_id as a non-nil ByteString", %{condition: condition} do
      condition = Condition.activate(condition, "Test activation")
      fields = Condition.to_event_fields(condition)

      assert Map.has_key?(fields, :event_id),
             "Event fields must include :event_id per Part 5, §6.4.2"

      assert is_binary(fields.event_id) and byte_size(fields.event_id) > 0,
             "EventId must be a non-empty ByteString"
    end

    test "successive events produce unique event_ids", %{condition: condition} do
      c1 = Condition.activate(condition, "First")
      c2 = Condition.deactivate(c1)
      c3 = Condition.activate(c2, "Second")

      fields1 = Condition.to_event_fields(c1)
      fields2 = Condition.to_event_fields(c2)
      fields3 = Condition.to_event_fields(c3)

      assert fields1.event_id != fields2.event_id,
             "Each state transition must produce a unique EventId"

      assert fields2.event_id != fields3.event_id
    end
  end

  describe "AL5: timestamps on state transitions" do
    test "activate sets last_transition_time", %{condition: condition} do
      before = DateTime.utc_now()
      condition = Condition.activate(condition, "test")

      assert %DateTime{} = condition.last_transition_time
      assert DateTime.compare(condition.last_transition_time, before) in [:gt, :eq]
    end

    test "to_event_fields includes time from last_transition_time", %{condition: condition} do
      condition = Condition.activate(condition, "test")
      fields = Condition.to_event_fields(condition)

      assert Map.has_key?(fields, :time)
      assert %DateTime{} = fields.time

      assert fields.time == condition.last_transition_time,
             "Event time must match last_transition_time"
    end

    test "deactivate updates last_transition_time", %{condition: condition} do
      condition = Condition.activate(condition, "test")
      t1 = condition.last_transition_time

      # Small delay to ensure different timestamp
      Process.sleep(1)
      condition = Condition.deactivate(condition)

      assert %DateTime{} = condition.last_transition_time
      assert DateTime.compare(condition.last_transition_time, t1) in [:gt, :eq]
    end
  end

  describe "AL6: timed shelve expiry" do
    test "check_shelve_expiry transitions back to unshelved after expiry", %{condition: condition} do
      # Shelve with a 0ms duration (already expired)
      condition = Condition.shelve(condition, :timed, duration: 0)
      assert condition.shelving_state == :timed_shelved

      # Small delay to ensure expiry time has passed
      Process.sleep(1)

      # check_shelve_expiry should transition back to unshelved
      condition = Condition.check_shelve_expiry(condition)
      assert condition.shelving_state == :unshelved
      assert condition.shelve_expiry == nil
    end

    test "check_shelve_expiry does NOT transition before expiry", %{condition: condition} do
      # Shelve with a long duration
      condition = Condition.shelve(condition, :timed, duration: 60_000)
      assert condition.shelving_state == :timed_shelved

      # check_shelve_expiry should NOT transition — still within duration
      condition = Condition.check_shelve_expiry(condition)
      assert condition.shelving_state == :timed_shelved
    end

    test "check_shelve_expiry is no-op for non-timed-shelved conditions", %{condition: condition} do
      assert condition.shelving_state == :unshelved

      # Should be a no-op
      condition = Condition.check_shelve_expiry(condition)
      assert condition.shelving_state == :unshelved
    end
  end
end
