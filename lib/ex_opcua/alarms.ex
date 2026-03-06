defmodule ExOpcua.Alarms do
  @moduledoc """
  OPC UA Alarms & Conditions (Part 9).

  Provides alarm types: ExclusiveLevel, NonExclusiveLevel,
  RateOfChange, and Discrete alarms.
  """

  alias ExOpcua.Alarms.Condition

  defmodule ExclusiveLevelAlarm do
    @moduledoc "Exclusive level alarm — only one limit state active at a time."

    defstruct [
      :condition,
      :high_high_limit,
      :high_limit,
      :low_limit,
      :low_low_limit,
      current_state: :normal
    ]

    def new(opts) do
      %__MODULE__{
        condition: Condition.new(opts),
        high_high_limit: Keyword.get(opts, :high_high_limit),
        high_limit: Keyword.get(opts, :high_limit),
        low_limit: Keyword.get(opts, :low_limit),
        low_low_limit: Keyword.get(opts, :low_low_limit)
      }
    end

    def evaluate(%__MODULE__{} = alarm, value) do
      state = determine_state(alarm, value)

      condition =
        if state == :normal do
          if alarm.condition.active,
            do: Condition.deactivate(alarm.condition),
            else: alarm.condition
        else
          if alarm.condition.active do
            %{alarm.condition | message: {nil, "#{state}: #{value}"}}
          else
            Condition.activate(alarm.condition, {nil, "#{state}: #{value}"})
          end
        end

      alarm = %{alarm | condition: condition, current_state: state}
      {alarm, state}
    end

    defp determine_state(alarm, value) do
      check_high_high(alarm, value) ||
        check_high(alarm, value) ||
        check_low_low(alarm, value) ||
        check_low(alarm, value) ||
        :normal
    end

    defp check_high_high(%{high_high_limit: nil}, _value), do: nil
    defp check_high_high(%{high_high_limit: limit}, value) when value >= limit, do: :high_high
    defp check_high_high(_, _), do: nil

    defp check_high(%{high_limit: nil}, _value), do: nil
    defp check_high(%{high_limit: limit}, value) when value >= limit, do: :high
    defp check_high(_, _), do: nil

    defp check_low_low(%{low_low_limit: nil}, _value), do: nil
    defp check_low_low(%{low_low_limit: limit}, value) when value <= limit, do: :low_low
    defp check_low_low(_, _), do: nil

    defp check_low(%{low_limit: nil}, _value), do: nil
    defp check_low(%{low_limit: limit}, value) when value <= limit, do: :low
    defp check_low(_, _), do: nil
  end

  defmodule NonExclusiveLevelAlarm do
    @moduledoc "Non-exclusive level alarm — multiple limit states can be active simultaneously."

    defstruct [
      :condition,
      :high_high_limit,
      :high_limit,
      :low_limit,
      :low_low_limit,
      active_states: []
    ]

    def new(opts) do
      %__MODULE__{
        condition: Condition.new(opts),
        high_high_limit: Keyword.get(opts, :high_high_limit),
        high_limit: Keyword.get(opts, :high_limit),
        low_limit: Keyword.get(opts, :low_limit),
        low_low_limit: Keyword.get(opts, :low_low_limit)
      }
    end

    def evaluate(%__MODULE__{} = alarm, value) do
      states = determine_states(alarm, value)

      condition =
        if states == [:normal] do
          if alarm.condition.active,
            do: Condition.deactivate(alarm.condition),
            else: alarm.condition
        else
          if alarm.condition.active do
            %{alarm.condition | message: {nil, "#{inspect(states)}: #{value}"}}
          else
            Condition.activate(alarm.condition, {nil, "#{inspect(states)}: #{value}"})
          end
        end

      alarm = %{alarm | condition: condition, active_states: states}
      {alarm, states}
    end

    defp determine_states(alarm, value) do
      states =
        []
        |> maybe_add(alarm.high_high_limit != nil and value >= alarm.high_high_limit, :high_high)
        |> maybe_add(alarm.high_limit != nil and value >= alarm.high_limit, :high)
        |> maybe_add(alarm.low_low_limit != nil and value <= alarm.low_low_limit, :low_low)
        |> maybe_add(alarm.low_limit != nil and value <= alarm.low_limit, :low)

      if states == [], do: [:normal], else: Enum.reverse(states)
    end

    defp maybe_add(list, true, state), do: [state | list]
    defp maybe_add(list, false, _state), do: list
  end

  defmodule RateOfChangeAlarm do
    @moduledoc "Rate of change alarm — triggers when the rate of change exceeds limits."

    defstruct [
      :condition,
      :high_limit,
      :low_limit,
      :last_value,
      :last_timestamp,
      current_state: :normal
    ]

    def new(opts) do
      %__MODULE__{
        condition: Condition.new(opts),
        high_limit: Keyword.get(opts, :high_limit),
        low_limit: Keyword.get(opts, :low_limit),
        last_value: nil,
        last_timestamp: nil
      }
    end

    def evaluate(alarm, value, timestamp \\ nil)

    def evaluate(%__MODULE__{last_value: nil} = alarm, value, timestamp) do
      ts = timestamp || DateTime.utc_now()
      {%{alarm | last_value: value, last_timestamp: ts}, :normal}
    end

    def evaluate(%__MODULE__{} = alarm, value, timestamp) do
      ts = timestamp || DateTime.utc_now()
      dt_seconds = max(DateTime.diff(ts, alarm.last_timestamp, :millisecond) / 1000.0, 0.001)
      rate = (value - alarm.last_value) / dt_seconds
      state = determine_rate_state(alarm, rate)
      condition = update_condition(alarm.condition, state, "Rate #{state}: #{rate}")

      alarm = %{alarm | condition: condition, current_state: state, last_value: value, last_timestamp: ts}
      {alarm, state}
    end

    defp determine_rate_state(alarm, rate) do
      cond do
        alarm.high_limit != nil and rate > alarm.high_limit -> :high
        alarm.low_limit != nil and rate < alarm.low_limit -> :low
        true -> :normal
      end
    end

    defp update_condition(condition, :normal, _message) do
      if condition.active, do: Condition.deactivate(condition), else: condition
    end

    defp update_condition(condition, _state, message) do
      if condition.active do
        %{condition | message: {nil, message}}
      else
        Condition.activate(condition, {nil, message})
      end
    end
  end

  defmodule LatchingAlarm do
    @moduledoc """
    Latching alarm (Part 9, §3.1.13) — stays active until explicitly reset,
    even after the triggering condition clears.
    """

    defstruct [
      :condition,
      latched: false
    ]

    def new(opts) do
      %__MODULE__{
        condition: Condition.new(opts)
      }
    end

    def evaluate(%__MODULE__{} = alarm, true) do
      condition =
        if alarm.condition.active do
          alarm.condition
        else
          Condition.activate(alarm.condition, {nil, "Latching alarm triggered"})
        end

      {%{alarm | condition: condition, latched: true}, true}
    end

    def evaluate(%__MODULE__{latched: true} = alarm, false) do
      # Condition input cleared but alarm stays latched/active until reset
      {alarm, false}
    end

    def evaluate(%__MODULE__{} = alarm, false) do
      {alarm, false}
    end

    def reset(%__MODULE__{} = alarm) do
      condition = Condition.deactivate(alarm.condition)
      %{alarm | condition: condition, latched: false}
    end
  end

  defmodule DiscreteAlarm do
    @moduledoc "Discrete alarm — triggers when value matches alarm values."

    defstruct [
      :condition,
      alarm_values: []
    ]

    def new(opts) do
      %__MODULE__{
        condition: Condition.new(opts),
        alarm_values: Keyword.get(opts, :alarm_values, [])
      }
    end

    def evaluate(%__MODULE__{} = alarm, value) do
      active? = value in alarm.alarm_values

      condition =
        if active? do
          if alarm.condition.active do
            alarm.condition
          else
            Condition.activate(alarm.condition, {nil, "Alarm value: #{inspect(value)}"})
          end
        else
          if alarm.condition.active do
            Condition.deactivate(alarm.condition)
          else
            alarm.condition
          end
        end

      {%{alarm | condition: condition}, active?}
    end
  end
end
