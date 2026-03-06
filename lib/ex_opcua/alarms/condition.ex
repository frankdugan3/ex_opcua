defmodule ExOpcua.Alarms.Condition do
  @moduledoc """
  OPC UA Condition model (Part 9).

  Represents an alarm/condition instance with state machine transitions
  for activation, acknowledgement, confirmation, shelving, and suppression.
  """

  defstruct [
    :node_id,
    :condition_name,
    :source_node,
    :message,
    :shelve_expiry,
    :branch_id,
    severity: 100,
    enabled: true,
    active: false,
    acked: true,
    confirmed: true,
    retain: false,
    requires_confirm: false,
    shelving_state: :unshelved,
    suppressed: false,
    last_transition_time: nil
  ]

  def new(opts) do
    %__MODULE__{
      node_id: Keyword.fetch!(opts, :node_id),
      condition_name: Keyword.fetch!(opts, :condition_name),
      source_node: Keyword.fetch!(opts, :source_node),
      severity: Keyword.get(opts, :severity, 100),
      message: Keyword.get(opts, :message),
      requires_confirm: Keyword.get(opts, :requires_confirm, false),
      confirmed: not Keyword.get(opts, :requires_confirm, false)
    }
  end

  def activate(%__MODULE__{} = c, message \\ nil) do
    %{
      c
      | active: true,
        acked: false,
        confirmed: if(c.requires_confirm, do: false, else: c.confirmed),
        retain: true,
        message: message || c.message,
        last_transition_time: DateTime.utc_now()
    }
  end

  def deactivate(%__MODULE__{} = c) do
    %{
      c
      | active: false,
        retain: retain_after_deactivate?(c),
        last_transition_time: DateTime.utc_now()
    }
  end

  def acknowledge(%__MODULE__{} = c, _comment \\ nil) do
    c = %{c | acked: true, last_transition_time: DateTime.utc_now()}
    %{c | retain: compute_retain(c)}
  end

  def confirm(%__MODULE__{} = c, _comment \\ nil) do
    c = %{c | confirmed: true, last_transition_time: DateTime.utc_now()}
    %{c | retain: compute_retain(c)}
  end

  def enable(%__MODULE__{} = c) do
    %{c | enabled: true}
  end

  def disable(%__MODULE__{} = c) do
    %{c | enabled: false, active: false, retain: false}
  end

  def shelve(%__MODULE__{} = c, mode, opts \\ []) do
    case mode do
      :one_shot ->
        %{c | shelving_state: :one_shot_shelved}

      :timed ->
        duration = Keyword.get(opts, :duration, 0)
        expiry = DateTime.add(DateTime.utc_now(), duration, :millisecond)
        %{c | shelving_state: :timed_shelved, shelve_expiry: expiry}
    end
  end

  def unshelve(%__MODULE__{} = c) do
    %{c | shelving_state: :unshelved, shelve_expiry: nil}
  end

  @doc """
  Check if a timed shelve has expired and transition back to unshelved.
  Per Part 9, §5.8.3.5: when the shelving timer expires, the condition
  automatically transitions to the Unshelved state.
  """
  def check_shelve_expiry(%__MODULE__{shelving_state: :timed_shelved, shelve_expiry: expiry} = c)
      when not is_nil(expiry) do
    if DateTime.compare(DateTime.utc_now(), expiry) in [:gt, :eq] do
      %{c | shelving_state: :unshelved, shelve_expiry: nil}
    else
      c
    end
  end

  def check_shelve_expiry(%__MODULE__{} = c), do: c

  def suppress(%__MODULE__{} = c) do
    %{c | suppressed: true}
  end

  def unsuppress(%__MODULE__{} = c) do
    %{c | suppressed: false}
  end

  @doc """
  Create a branch of this condition (Part 9, §3.1.4).
  A branch is a snapshot of the condition state with a unique branch_id.
  The trunk condition (branch_id=nil) represents the current state;
  branches represent previous states that still require attention.
  """
  def create_branch(%__MODULE__{} = c) do
    %{c | branch_id: generate_branch_id()}
  end

  def to_event_fields(%__MODULE__{} = c) do
    %{
      event_id: generate_event_id(),
      branch_id: c.branch_id,
      condition_name: c.condition_name,
      source_node: c.source_node,
      severity: c.severity,
      message: c.message,
      enabled_state: c.enabled,
      active_state: c.active,
      acked_state: c.acked,
      confirmed_state: c.confirmed,
      retain: c.retain,
      shelving_state: c.shelving_state,
      suppressed: c.suppressed,
      time: c.last_transition_time || DateTime.utc_now()
    }
  end

  # Part 5, §6.4.2: EventId is a server-unique ByteString identifying the event
  defp generate_event_id do
    :crypto.strong_rand_bytes(16)
  end

  defp generate_branch_id do
    :crypto.strong_rand_bytes(16)
  end

  # Retain is true if active OR not yet acked (or not confirmed if required)
  defp compute_retain(c) do
    c.active or not c.acked or (c.requires_confirm and not c.confirmed)
  end

  defp retain_after_deactivate?(%{acked: false}), do: true
  defp retain_after_deactivate?(%{requires_confirm: true, confirmed: false}), do: true
  defp retain_after_deactivate?(_), do: false
end
