defmodule ExOpcua.Server.SessionManager do
  @moduledoc """
  ETS-backed session store for the OPC UA server.

  Manages session lifecycle including creation, activation, timeout,
  and cleanup of expired sessions.
  """

  alias ExOpcua.Types.NodeId

  @nonce_size 32
  @default_session_timeout 30_000

  defstruct [:sessions_table]

  @type t :: %__MODULE__{
          sessions_table: :ets.table()
        }

  @type session :: %{
          session_id: NodeId.t(),
          authentication_token: NodeId.t(),
          secure_channel_id: non_neg_integer(),
          server_nonce: binary(),
          client_nonce: binary() | nil,
          client_certificate: binary() | nil,
          user_identity: term(),
          session_timeout: non_neg_integer(),
          created_at: integer(),
          last_activity: integer(),
          activated: boolean()
        }

  @doc """
  Creates a new session manager with an ETS table.
  """
  @spec new() :: t()
  def new do
    table = :ets.new(:opcua_sessions, [:set, :public])
    %__MODULE__{sessions_table: table}
  end

  @doc """
  Creates a new session and stores it in the ETS table.

  Returns `{session_id, auth_token, server_nonce, mgr}`.

  ## Options

    * `:client_nonce` - the client nonce
    * `:client_certificate` - the client certificate
    * `:session_timeout` - session timeout in milliseconds (default: #{@default_session_timeout})
  """
  @spec create_session(t(), non_neg_integer(), keyword()) ::
          {NodeId.t(), NodeId.t(), binary(), t()}
  def create_session(%__MODULE__{} = mgr, secure_channel_id, opts \\ []) do
    session_id = random_node_id()
    auth_token = random_node_id()
    server_nonce = :crypto.strong_rand_bytes(@nonce_size)
    now = System.monotonic_time(:millisecond)

    session = %{
      session_id: session_id,
      authentication_token: auth_token,
      secure_channel_id: secure_channel_id,
      server_nonce: server_nonce,
      client_nonce: Keyword.get(opts, :client_nonce),
      client_certificate: Keyword.get(opts, :client_certificate),
      user_identity: nil,
      session_timeout: Keyword.get(opts, :session_timeout, @default_session_timeout),
      created_at: now,
      last_activity: now,
      activated: false
    }

    :ets.insert(mgr.sessions_table, {auth_token, session})

    {session_id, auth_token, server_nonce, mgr}
  end

  @doc """
  Activates an existing session identified by its authentication token.

  Returns `{:ok, server_nonce, mgr}` on success, or `{:error, reason}` on failure.
  """
  @spec activate_session(t(), NodeId.t(), term()) ::
          {:ok, binary(), t()} | {:error, atom()}
  def activate_session(%__MODULE__{} = mgr, auth_token, user_identity) do
    case :ets.lookup(mgr.sessions_table, auth_token) do
      [{^auth_token, session}] ->
        new_nonce = :crypto.strong_rand_bytes(@nonce_size)
        now = System.monotonic_time(:millisecond)

        updated_session = %{
          session
          | activated: true,
            user_identity: user_identity,
            server_nonce: new_nonce,
            last_activity: now
        }

        :ets.insert(mgr.sessions_table, {auth_token, updated_session})
        {:ok, new_nonce, mgr}

      [] ->
        {:error, :session_not_found}
    end
  end

  @doc """
  Closes and removes a session identified by its authentication token.
  """
  @spec close_session(t(), NodeId.t()) :: t()
  def close_session(%__MODULE__{} = mgr, auth_token) do
    :ets.delete(mgr.sessions_table, auth_token)
    mgr
  end

  @doc """
  Looks up a session by its authentication token.

  Returns `{:ok, session}` or `{:error, :session_not_found}`.
  """
  @spec get_session(t(), NodeId.t()) :: {:ok, session()} | {:error, :session_not_found}
  def get_session(%__MODULE__{} = mgr, auth_token) do
    case :ets.lookup(mgr.sessions_table, auth_token) do
      [{^auth_token, session}] -> {:ok, session}
      [] -> {:error, :session_not_found}
    end
  end

  @doc """
  Updates the last_activity timestamp for the session identified by its authentication token.
  """
  @spec touch_session(t(), NodeId.t()) :: t()
  def touch_session(%__MODULE__{} = mgr, auth_token) do
    case :ets.lookup(mgr.sessions_table, auth_token) do
      [{^auth_token, session}] ->
        updated = %{session | last_activity: System.monotonic_time(:millisecond)}
        :ets.insert(mgr.sessions_table, {auth_token, updated})
        mgr

      [] ->
        mgr
    end
  end

  @doc """
  Removes sessions that have exceeded their timeout based on last_activity.
  """
  @spec cleanup_expired(t()) :: t()
  def cleanup_expired(%__MODULE__{} = mgr) do
    now = System.monotonic_time(:millisecond)

    :ets.foldl(
      fn {auth_token, session}, acc ->
        if now - session.last_activity > session.session_timeout do
          :ets.delete(mgr.sessions_table, auth_token)
        end

        acc
      end,
      :ok,
      mgr.sessions_table
    )

    mgr
  end

  @doc """
  Returns the number of active sessions.
  """
  @spec session_count(t()) :: non_neg_integer()
  def session_count(%__MODULE__{} = mgr) do
    :ets.info(mgr.sessions_table, :size)
  end

  # Generates a random numeric NodeId in namespace 1.
  defp random_node_id do
    value = :rand.uniform(2_147_483_647)
    %NodeId{namespace: 1, type: :numeric, value: value}
  end
end
