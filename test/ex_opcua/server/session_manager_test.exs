defmodule ExOpcua.Server.SessionManagerTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Server.SessionManager
  alias ExOpcua.Types.NodeId

  setup do
    mgr = SessionManager.new()
    %{mgr: mgr}
  end

  test "create_session returns session_id, auth_token, and nonce", %{mgr: mgr} do
    {session_id, auth_token, nonce, _mgr} = SessionManager.create_session(mgr, 1)
    assert %NodeId{} = session_id
    assert %NodeId{} = auth_token
    assert byte_size(nonce) == 32
  end

  test "create_session increments session count", %{mgr: mgr} do
    assert SessionManager.session_count(mgr) == 0
    SessionManager.create_session(mgr, 1)
    assert SessionManager.session_count(mgr) == 1
    SessionManager.create_session(mgr, 2)
    assert SessionManager.session_count(mgr) == 2
  end

  test "get_session returns created session", %{mgr: mgr} do
    {_sid, auth_token, _nonce, mgr} = SessionManager.create_session(mgr, 1)
    {:ok, session} = SessionManager.get_session(mgr, auth_token)
    assert session.activated == false
    assert session.secure_channel_id == 1
  end

  test "get_session returns error for unknown token", %{mgr: mgr} do
    unknown = %NodeId{namespace: 1, type: :numeric, value: 99_999}
    assert {:error, :session_not_found} = SessionManager.get_session(mgr, unknown)
  end

  test "activate_session marks session as activated", %{mgr: mgr} do
    {_sid, auth_token, _nonce, mgr} = SessionManager.create_session(mgr, 1)
    {:ok, new_nonce, mgr} = SessionManager.activate_session(mgr, auth_token, :anonymous)

    assert byte_size(new_nonce) == 32
    {:ok, session} = SessionManager.get_session(mgr, auth_token)
    assert session.activated == true
    assert session.user_identity == :anonymous
  end

  test "activate_session rotates server nonce", %{mgr: mgr} do
    {_sid, auth_token, create_nonce, mgr} = SessionManager.create_session(mgr, 1)
    {:ok, activate_nonce, _mgr} = SessionManager.activate_session(mgr, auth_token, :anonymous)
    assert create_nonce != activate_nonce
  end

  test "activate_session fails for unknown token", %{mgr: mgr} do
    unknown = %NodeId{namespace: 1, type: :numeric, value: 99_999}

    assert {:error, :session_not_found} =
             SessionManager.activate_session(mgr, unknown, :anonymous)
  end

  test "close_session removes the session", %{mgr: mgr} do
    {_sid, auth_token, _nonce, mgr} = SessionManager.create_session(mgr, 1)
    assert SessionManager.session_count(mgr) == 1
    SessionManager.close_session(mgr, auth_token)
    assert SessionManager.session_count(mgr) == 0
  end

  test "touch_session updates last_activity", %{mgr: mgr} do
    {_sid, auth_token, _nonce, mgr} = SessionManager.create_session(mgr, 1)
    {:ok, session1} = SessionManager.get_session(mgr, auth_token)
    Process.sleep(10)
    SessionManager.touch_session(mgr, auth_token)
    {:ok, session2} = SessionManager.get_session(mgr, auth_token)
    assert session2.last_activity > session1.last_activity
  end

  test "cleanup_expired removes timed-out sessions", %{mgr: mgr} do
    {_sid, _at, _nonce, mgr} = SessionManager.create_session(mgr, 1, session_timeout: 1)
    assert SessionManager.session_count(mgr) == 1
    Process.sleep(10)
    SessionManager.cleanup_expired(mgr)
    assert SessionManager.session_count(mgr) == 0
  end

  test "cleanup_expired keeps active sessions", %{mgr: mgr} do
    {_sid, _at, _nonce, mgr} = SessionManager.create_session(mgr, 1, session_timeout: 60_000)
    SessionManager.cleanup_expired(mgr)
    assert SessionManager.session_count(mgr) == 1
  end

  describe "SV9: server nonce length" do
    test "create_session generates nonce >= 32 bytes", %{mgr: mgr} do
      {_sid, _at, nonce, _mgr} = SessionManager.create_session(mgr, 1)

      assert byte_size(nonce) >= 32,
             "Server nonce must be >= 32 bytes per Part 4, §5.7.2"
    end

    test "activate_session generates new nonce >= 32 bytes", %{mgr: mgr} do
      {_sid, at, _nonce, mgr} = SessionManager.create_session(mgr, 1)
      {:ok, new_nonce, _mgr} = SessionManager.activate_session(mgr, at, :anonymous)

      assert byte_size(new_nonce) >= 32,
             "Server nonce on activate must be >= 32 bytes"
    end
  end
end
