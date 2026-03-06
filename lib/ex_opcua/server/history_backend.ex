defmodule ExOpcua.Server.HistoryBackend do
  @moduledoc """
  Behaviour for pluggable historical data storage backends.

  Implement this behaviour to provide historical data storage using
  ETS, a database, a time-series DB, or any other storage mechanism.
  """

  alias ExOpcua.Types.NodeId

  @callback init(opts :: keyword()) :: {:ok, state :: term()}

  @callback read_raw(
              read_value_id :: map(),
              start_time :: DateTime.t() | nil,
              end_time :: DateTime.t() | nil,
              num_values :: non_neg_integer(),
              state :: term()
            ) ::
              {:ok, [term()], continuation_point :: binary() | nil} | {:error, non_neg_integer()}

  @callback read_processed(
              read_value_id :: map(),
              start_time :: DateTime.t() | nil,
              end_time :: DateTime.t() | nil,
              processing_interval :: float(),
              aggregate_type :: atom(),
              aggregate_configuration :: map() | nil,
              state :: term()
            ) ::
              {:ok, [term()], continuation_point :: binary() | nil} | {:error, non_neg_integer()}

  @callback read_at_time(
              read_value_id :: map(),
              timestamps :: [DateTime.t()],
              state :: term()
            ) ::
              {:ok, [term()], continuation_point :: binary() | nil} | {:error, non_neg_integer()}

  @callback read_events(
              read_value_id :: map(),
              start_time :: DateTime.t() | nil,
              end_time :: DateTime.t() | nil,
              num_values :: non_neg_integer(),
              filter :: term(),
              state :: term()
            ) ::
              {:ok, [term()], continuation_point :: binary() | nil} | {:error, non_neg_integer()}

  @callback read_modified(
              read_value_id :: map(),
              start_time :: DateTime.t() | nil,
              end_time :: DateTime.t() | nil,
              num_values :: non_neg_integer(),
              state :: term()
            ) ::
              {:ok, [term()], [map()], continuation_point :: binary() | nil}
              | {:error, non_neg_integer()}

  @callback insert(node_id :: NodeId.t(), values :: [term()], state :: term()) ::
              {:ok, [non_neg_integer()]} | {:error, non_neg_integer()}

  @callback replace(node_id :: NodeId.t(), values :: [term()], state :: term()) ::
              {:ok, [non_neg_integer()]} | {:error, non_neg_integer()}

  @callback delete_raw(
              node_id :: NodeId.t(),
              start_time :: DateTime.t(),
              end_time :: DateTime.t(),
              is_delete_modified :: boolean(),
              state :: term()
            ) :: {:ok, non_neg_integer()} | {:error, non_neg_integer()}

  @callback delete_at_time(
              node_id :: NodeId.t(),
              timestamps :: [DateTime.t()],
              state :: term()
            ) :: {:ok, [non_neg_integer()]} | {:error, non_neg_integer()}

  @optional_callbacks read_processed: 7,
                      read_at_time: 3,
                      read_events: 6,
                      read_modified: 5,
                      insert: 3,
                      replace: 3,
                      delete_raw: 5,
                      delete_at_time: 3
end
