defmodule ExOpcua.AlarmsTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace
  alias ExOpcua.Alarms
  alias ExOpcua.Alarms.Condition
  alias ExOpcua.Types.NodeId

  setup do
    as = AddressSpace.new()
    %{as: as}
  end

  describe "Condition model" do
    test "creates a condition instance" do
      cond_id = %NodeId{namespace: 1, type: :numeric, value: 5000}

      condition =
        Condition.new(
          node_id: cond_id,
          condition_name: "HighTemp",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          severity: 500,
          message: {nil, "Temperature too high"}
        )

      assert condition.node_id == cond_id
      assert condition.enabled == true
      assert condition.active == false
      assert condition.acked == true
      assert condition.confirmed == true
      assert condition.severity == 500
      assert condition.retain == false
    end

    test "activates and deactivates condition" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "HighTemp",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )

      condition = Condition.activate(condition, {nil, "Temp exceeded 80°C"})
      assert condition.active == true
      assert condition.retain == true
      assert condition.acked == false

      condition = Condition.deactivate(condition)
      assert condition.active == false
      # Still retain until acked
      assert condition.retain == true
    end

    test "acknowledge clears retain when inactive" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "HighTemp",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )
        |> Condition.activate({nil, "High"})
        |> Condition.deactivate()
        |> Condition.acknowledge({nil, "Operator acknowledged"})

      assert condition.acked == true
      assert condition.retain == false
    end

    test "acknowledge while active keeps retain" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "HighTemp",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )
        |> Condition.activate({nil, "High"})
        |> Condition.acknowledge({nil, "Acked"})

      assert condition.acked == true
      # Still active, so retain
      assert condition.retain == true
    end

    test "confirm transitions" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "HighTemp",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          requires_confirm: true
        )
        |> Condition.activate({nil, "High"})

      assert condition.confirmed == false

      condition = Condition.confirm(condition, {nil, "Operator confirmed"})
      assert condition.confirmed == true
    end

    test "enable and disable" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "Test",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )

      condition = Condition.disable(condition)
      assert condition.enabled == false

      condition = Condition.enable(condition)
      assert condition.enabled == true
    end

    test "generates event fields" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "HighTemp",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          severity: 800,
          message: {nil, "High temperature"}
        )
        |> Condition.activate({nil, "High temperature"})

      fields = Condition.to_event_fields(condition)
      assert is_map(fields)
      assert fields.condition_name == "HighTemp"
      assert fields.severity == 800
      assert fields.active_state == true
      assert fields.acked_state == false
      assert fields.retain == true
    end
  end

  describe "Alarm types" do
    test "exclusive level alarm evaluates thresholds" do
      alarm =
        Alarms.ExclusiveLevelAlarm.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 6000},
          condition_name: "TempAlarm",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          high_high_limit: 100.0,
          high_limit: 80.0,
          low_limit: 10.0,
          low_low_limit: 0.0
        )

      {alarm, state} = Alarms.ExclusiveLevelAlarm.evaluate(alarm, 50.0)
      assert state == :normal
      assert alarm.condition.active == false

      {alarm, state} = Alarms.ExclusiveLevelAlarm.evaluate(alarm, 85.0)
      assert state == :high
      assert alarm.condition.active == true

      {alarm, state} = Alarms.ExclusiveLevelAlarm.evaluate(alarm, 105.0)
      assert state == :high_high
      assert alarm.condition.active == true

      {alarm, state} = Alarms.ExclusiveLevelAlarm.evaluate(alarm, 5.0)
      assert state == :low
      assert alarm.condition.active == true

      {alarm, state} = Alarms.ExclusiveLevelAlarm.evaluate(alarm, -1.0)
      assert state == :low_low
      assert alarm.condition.active == true

      {alarm, state} = Alarms.ExclusiveLevelAlarm.evaluate(alarm, 50.0)
      assert state == :normal
      assert alarm.condition.active == false
    end

    test "non-exclusive level alarm can have multiple active states" do
      alarm =
        Alarms.NonExclusiveLevelAlarm.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 6100},
          condition_name: "MultiAlarm",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          high_high_limit: 100.0,
          high_limit: 80.0,
          low_limit: 10.0,
          low_low_limit: 0.0
        )

      {alarm, states} = Alarms.NonExclusiveLevelAlarm.evaluate(alarm, 105.0)
      assert :high_high in states
      assert :high in states
      assert alarm.condition.active == true

      {alarm, states} = Alarms.NonExclusiveLevelAlarm.evaluate(alarm, 50.0)
      assert states == [:normal]
      assert alarm.condition.active == false
    end

    test "rate of change alarm" do
      alarm =
        Alarms.RateOfChangeAlarm.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 6200},
          condition_name: "RateAlarm",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          high_limit: 10.0,
          low_limit: -10.0
        )

      t0 = ~U[2024-01-01 00:00:00Z]
      t1 = DateTime.add(t0, 1, :second)
      t2 = DateTime.add(t1, 1, :second)
      t3 = DateTime.add(t2, 1, :second)

      # First value establishes baseline
      {alarm, _} = Alarms.RateOfChangeAlarm.evaluate(alarm, 50.0, t0)

      # Small change — 5 units/sec = normal
      {alarm, state} = Alarms.RateOfChangeAlarm.evaluate(alarm, 55.0, t1)
      assert state == :normal

      # Large change — 15 units/sec = high
      {alarm, state} = Alarms.RateOfChangeAlarm.evaluate(alarm, 70.0, t2)
      assert state == :high

      # Negative large change — -15 units/sec = low
      {_alarm, state} = Alarms.RateOfChangeAlarm.evaluate(alarm, 55.0, t3)
      assert state == :low
    end

    test "discrete alarm" do
      alarm =
        Alarms.DiscreteAlarm.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 6300},
          condition_name: "DiscreteAlarm",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          alarm_values: [2, 3]
        )

      {alarm, active?} = Alarms.DiscreteAlarm.evaluate(alarm, 1)
      refute active?
      assert alarm.condition.active == false

      {alarm, active?} = Alarms.DiscreteAlarm.evaluate(alarm, 2)
      assert active?
      assert alarm.condition.active == true

      {alarm, active?} = Alarms.DiscreteAlarm.evaluate(alarm, 0)
      refute active?
      assert alarm.condition.active == false
    end
  end

  describe "Shelving" do
    test "shelve and unshelve condition" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "Test",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )

      condition = Condition.shelve(condition, :one_shot)
      assert condition.shelving_state == :one_shot_shelved

      condition = Condition.unshelve(condition)
      assert condition.shelving_state == :unshelved
    end

    test "timed shelve with duration" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "Test",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )

      condition = Condition.shelve(condition, :timed, duration: 60_000)
      assert condition.shelving_state == :timed_shelved
      assert condition.shelve_expiry != nil
    end
  end

  describe "Condition spec compliance (Part 9)" do
    test "C8: condition requiring confirmation starts unconfirmed" do
      # Part 9, Section 3.1.6: ConfirmedState starts as FALSE when requires_confirm
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "Test",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          requires_confirm: true
        )

      assert condition.confirmed == false,
             "Condition requiring confirmation must start with confirmed=false (Part 9, 3.1.6)"
    end

    test "C9: deactivated+acked condition clears retain" do
      # Part 9, Figure 2: retain should be false when inactive AND acked
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "Test",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )
        |> Condition.activate({nil, "Active"})
        |> Condition.deactivate()
        |> Condition.acknowledge()

      assert condition.retain == false,
             "Deactivated+acked condition must have retain=false (Part 9, Figure 2)"
    end

    test "C9: deactivated+acked+confirmed condition clears retain" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "Test",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          requires_confirm: true
        )
        |> Condition.activate({nil, "Active"})
        |> Condition.deactivate()
        |> Condition.acknowledge()
        |> Condition.confirm()

      assert condition.retain == false,
             "Deactivated+acked+confirmed condition must have retain=false (Part 9, Figure 2)"
    end

    test "C9: deactivated+unacked condition retains" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "Test",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )
        |> Condition.activate({nil, "Active"})
        |> Condition.deactivate()

      assert condition.retain == true,
             "Deactivated but unacked condition must retain"
    end

    test "AL3: rate of change alarm uses dPV/dt not just difference" do
      # Part 9, Section 3.1.15: rate = change per unit time
      alarm =
        Alarms.RateOfChangeAlarm.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 6200},
          condition_name: "RateAlarm",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100},
          high_limit: 10.0,
          low_limit: -10.0
        )

      # First value at t=0
      now = DateTime.utc_now()
      {alarm, _} = Alarms.RateOfChangeAlarm.evaluate(alarm, 50.0, now)

      # Large absolute change over a long period = low rate
      later = DateTime.add(now, 3600, :second)
      {_alarm, state} = Alarms.RateOfChangeAlarm.evaluate(alarm, 65.0, later)

      assert state == :normal,
             "15 unit change over 3600 seconds = 0.004/s rate, should be normal"
    end
  end

  describe "AL7: Condition branch support (Part 9, §3.1.4)" do
    test "condition has branch_id field defaulting to nil (trunk)" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "BranchTest",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )

      assert condition.branch_id == nil
    end

    test "create_branch creates a copy with a unique branch_id" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "BranchTest",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )
        |> Condition.activate({nil, "High"})

      branch = Condition.create_branch(condition)
      assert branch.branch_id != nil
      assert is_binary(branch.branch_id)
      # Branch preserves the condition state
      assert branch.active == true
      assert branch.acked == false
      assert branch.condition_name == "BranchTest"
    end

    test "event fields include branch_id" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "BranchTest",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )
        |> Condition.activate({nil, "High"})

      branch = Condition.create_branch(condition)
      fields = Condition.to_event_fields(branch)
      assert Map.has_key?(fields, :branch_id)
      assert fields.branch_id == branch.branch_id
    end
  end

  describe "AL8: LatchingAlarm (Part 9, §3.1.13)" do
    test "creates a latching alarm" do
      alarm =
        Alarms.LatchingAlarm.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 6400},
          condition_name: "LatchAlarm",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )

      assert alarm.condition.node_id == %NodeId{namespace: 1, type: :numeric, value: 6400}
      assert alarm.latched == false
    end

    test "latching alarm stays active after condition clears until reset" do
      alarm =
        Alarms.LatchingAlarm.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 6400},
          condition_name: "LatchAlarm",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )

      # Trigger the alarm
      {alarm, active?} = Alarms.LatchingAlarm.evaluate(alarm, true)
      assert active? == true
      assert alarm.condition.active == true
      assert alarm.latched == true

      # Condition clears but alarm stays latched
      {alarm, active?} = Alarms.LatchingAlarm.evaluate(alarm, false)
      assert active? == false
      # Still latched — condition remains active until reset
      assert alarm.latched == true
      assert alarm.condition.active == true

      # Reset unlatches
      alarm = Alarms.LatchingAlarm.reset(alarm)
      assert alarm.latched == false
      assert alarm.condition.active == false
    end
  end

  describe "Suppression" do
    test "suppress and unsuppress" do
      condition =
        Condition.new(
          node_id: %NodeId{namespace: 1, type: :numeric, value: 5000},
          condition_name: "Test",
          source_node: %NodeId{namespace: 1, type: :numeric, value: 100}
        )

      condition = Condition.suppress(condition)
      assert condition.suppressed == true

      condition = Condition.unsuppress(condition)
      assert condition.suppressed == false
    end
  end
end
