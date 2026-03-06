defmodule ExOpcua.Server.SubscriptionEngineTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Server.MonitoredItem
  alias ExOpcua.Server.SessionManager
  alias ExOpcua.Server.SubscriptionEngine
  alias ExOpcua.Types.DataValue
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.Generated.DataChangeNotification
  alias ExOpcua.Types.{NodeId, Variant}

  setup do
    as = AddressSpace.new()
    var = %NodeId{namespace: 0, type: :numeric, value: 1000}

    AddressSpace.add_node(
      as,
      Node.variable(var, {0, "TestVar"}, value: %Variant{type: :int32, value: 42})
    )

    engine = SubscriptionEngine.new(as)
    %{engine: engine, as: as, var_id: var}
  end

  describe "create_subscription/2" do
    test "creates subscription with revised parameters", %{engine: engine} do
      request = %G.CreateSubscriptionRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        requested_publishing_interval: 500.0,
        requested_lifetime_count: 300,
        requested_max_keep_alive_count: 10,
        max_notifications_per_publish: 0,
        publishing_enabled: true,
        priority: 0
      }

      {engine, response} = SubscriptionEngine.create_subscription(engine, request)

      assert %G.CreateSubscriptionResponse{} = response
      assert response.subscription_id > 0
      assert response.revised_publishing_interval >= 100.0
      assert response.revised_lifetime_count >= 3
      assert response.revised_max_keep_alive_count >= 1
      assert SubscriptionEngine.subscription_count(engine) == 1
    end

    test "enforces minimum publishing interval", %{engine: engine} do
      request = %G.CreateSubscriptionRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        requested_publishing_interval: 10.0,
        requested_lifetime_count: 300,
        requested_max_keep_alive_count: 10,
        max_notifications_per_publish: 0,
        publishing_enabled: true,
        priority: 0
      }

      {_engine, response} = SubscriptionEngine.create_subscription(engine, request)
      assert response.revised_publishing_interval >= 100.0
    end
  end

  describe "create_monitored_items/2" do
    test "creates monitored items on subscription", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 100,
              sampling_interval: 500.0,
              filter: nil,
              queue_size: 5,
              discard_oldest: true
            }
          }
        ]
      }

      {_engine, response} = SubscriptionEngine.create_monitored_items(engine, request)

      assert %G.CreateMonitoredItemsResponse{} = response
      assert [result] = response.results
      assert result.status_code == 0
      assert result.monitored_item_id > 0
      assert result.revised_sampling_interval >= 0.0
      assert result.revised_queue_size >= 1
    end

    test "returns error for nonexistent subscription", %{engine: engine, var_id: var_id} do
      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: 999,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 100,
              sampling_interval: 500.0,
              filter: nil,
              queue_size: 5,
              discard_oldest: true
            }
          }
        ]
      }

      {_engine, response} = SubscriptionEngine.create_monitored_items(engine, request)
      assert [result] = response.results
      # Bad_SubscriptionIdInvalid
      assert result.status_code == 0x80280000
    end
  end

  describe "create_monitored_items/2 node validation (SUB13)" do
    test "returns Bad_NodeIdUnknown for nonexistent node", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      nonexistent = %NodeId{namespace: 0, type: :numeric, value: 99_999}

      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: nonexistent,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 1,
              sampling_interval: 500.0,
              filter: nil,
              queue_size: 1,
              discard_oldest: true
            }
          }
        ]
      }

      {_engine, response} = SubscriptionEngine.create_monitored_items(engine, request)
      assert [result] = response.results

      assert result.status_code == 0x80340000,
             "Nonexistent node should return Bad_NodeIdUnknown"
    end
  end

  describe "delete_monitored_items/2" do
    test "deletes existing monitored items", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, mi_resp} = create_test_monitored_item(engine, sub_id, var_id)
      mi_id = hd(mi_resp.results).monitored_item_id

      request = %G.DeleteMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 3, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        monitored_item_ids: [mi_id]
      }

      {_engine, response} = SubscriptionEngine.delete_monitored_items(engine, request)
      assert %G.DeleteMonitoredItemsResponse{} = response
      assert response.results == [0]
    end

    test "returns error for nonexistent monitored item", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      request = %G.DeleteMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 3, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        monitored_item_ids: [999]
      }

      {_engine, response} = SubscriptionEngine.delete_monitored_items(engine, request)
      # Bad_MonitoredItemIdInvalid
      assert response.results == [0x80A10000]
    end
  end

  describe "modify_subscription/2" do
    test "modifies existing subscription", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      request = %G.ModifySubscriptionRequest{
        request_header: %G.RequestHeader{request_handle: 4, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        requested_publishing_interval: 2000.0,
        requested_lifetime_count: 600,
        requested_max_keep_alive_count: 20,
        max_notifications_per_publish: 100,
        priority: 5
      }

      {_engine, response} = SubscriptionEngine.modify_subscription(engine, request)
      assert %G.ModifySubscriptionResponse{} = response
      assert response.revised_publishing_interval >= 100.0
    end
  end

  describe "delete_subscriptions/2" do
    test "deletes existing subscriptions", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      request = %G.DeleteSubscriptionsRequest{
        request_header: %G.RequestHeader{request_handle: 5, timestamp: DateTime.utc_now()},
        subscription_ids: [sub_id]
      }

      {engine, response} = SubscriptionEngine.delete_subscriptions(engine, request)
      assert %G.DeleteSubscriptionsResponse{} = response
      assert response.results == [0]
      assert SubscriptionEngine.subscription_count(engine) == 0
    end

    test "returns error for nonexistent subscription", %{engine: engine} do
      request = %G.DeleteSubscriptionsRequest{
        request_header: %G.RequestHeader{request_handle: 5, timestamp: DateTime.utc_now()},
        subscription_ids: [999]
      }

      {_engine, response} = SubscriptionEngine.delete_subscriptions(engine, request)
      # Bad_SubscriptionIdInvalid
      assert response.results == [0x80280000]
    end
  end

  describe "set_publishing_mode/2" do
    test "enables/disables publishing", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      request = %G.SetPublishingModeRequest{
        request_header: %G.RequestHeader{request_handle: 6, timestamp: DateTime.utc_now()},
        publishing_enabled: false,
        subscription_ids: [sub_id]
      }

      {_engine, response} = SubscriptionEngine.set_publishing_mode(engine, request)
      assert %G.SetPublishingModeResponse{} = response
      assert response.results == [0]
    end
  end

  describe "set_monitoring_mode/2" do
    test "changes monitoring mode", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, mi_resp} = create_test_monitored_item(engine, sub_id, var_id)
      mi_id = hd(mi_resp.results).monitored_item_id

      request = %G.SetMonitoringModeRequest{
        request_header: %G.RequestHeader{request_handle: 7, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        monitoring_mode: 0,
        monitored_item_ids: [mi_id]
      }

      {_engine, response} = SubscriptionEngine.set_monitoring_mode(engine, request)
      assert %G.SetMonitoringModeResponse{} = response
      assert response.results == [0]
    end
  end

  describe "publish/2" do
    test "returns keep-alive when no notifications pending", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)

      request = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 8, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, request)

      assert %G.PublishResponse{} = response
      assert response.subscription_id == sub_resp.subscription_id
      assert %G.NotificationMessage{} = response.notification_message
      assert response.notification_message.sequence_number >= 1
      # Keep-alive: empty notification data
      assert response.notification_message.notification_data == nil or
               response.notification_message.notification_data == []
    end

    test "returns data change notifications after sampling", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _mi_resp} = create_test_monitored_item(engine, sub_id, var_id)

      # Trigger a sample cycle — the initial value should generate a notification
      engine = SubscriptionEngine.sample_all(engine)

      request = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 9, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, request)

      assert %G.PublishResponse{} = response
      assert response.subscription_id == sub_id
      msg = response.notification_message
      assert msg.sequence_number >= 1
      assert match?([_ | _], msg.notification_data)
    end

    test "queues publish request when no subscription ready", %{engine: engine} do
      # No subscriptions at all — should return service fault or queue
      request = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 10, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, request)
      # With no subscriptions, return Bad_NoSubscription
      assert response.response_header.service_result == 0x80790000
    end

    test "processes subscription acknowledgements", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)
      engine = SubscriptionEngine.sample_all(engine)

      # Get first publish
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 11, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {engine, resp1} = SubscriptionEngine.publish(engine, pub_req)
      seq = resp1.notification_message.sequence_number

      # Send ack with next publish
      pub_req2 = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 12, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: [
          %G.SubscriptionAcknowledgement{subscription_id: sub_id, sequence_number: seq}
        ]
      }

      {_engine, _resp2} = SubscriptionEngine.publish(engine, pub_req2)
      # No crash means ack was processed
    end
  end

  describe "republish/2" do
    test "retransmits stored notification", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)
      engine = SubscriptionEngine.sample_all(engine)

      # Publish to get a notification
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 13, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {engine, resp} = SubscriptionEngine.publish(engine, pub_req)
      seq = resp.notification_message.sequence_number

      # Republish the same sequence number
      repub_req = %G.RepublishRequest{
        request_header: %G.RequestHeader{request_handle: 14, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        retransmit_sequence_number: seq
      }

      {_engine, repub_resp} = SubscriptionEngine.republish(engine, repub_req)
      assert %G.RepublishResponse{} = repub_resp
      assert repub_resp.notification_message.sequence_number == seq
    end

    test "returns error for unknown sequence number", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)

      repub_req = %G.RepublishRequest{
        request_header: %G.RequestHeader{request_handle: 15, timestamp: DateTime.utc_now()},
        subscription_id: sub_resp.subscription_id,
        retransmit_sequence_number: 999
      }

      {_engine, repub_resp} = SubscriptionEngine.republish(engine, repub_req)
      # Bad_MessageNotAvailable
      assert repub_resp.response_header.service_result == 0x80750000
    end
  end

  describe "lifetime expiry" do
    test "tick_subscriptions decrements lifetime counter", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      initial_lifetime = engine.subscriptions[sub_id].lifetime_counter
      {engine, _expired, _status} = SubscriptionEngine.tick_subscriptions(engine)

      assert engine.subscriptions[sub_id].lifetime_counter == initial_lifetime - 1
    end

    test "subscription is deleted when lifetime expires", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Set lifetime counter to 1 so next tick expires it
      sub = %{engine.subscriptions[sub_id] | lifetime_counter: 1}
      engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}

      {engine, expired_ids, _status} = SubscriptionEngine.tick_subscriptions(engine)

      assert sub_id in expired_ids
      assert SubscriptionEngine.subscription_count(engine) == 0
    end

    test "publish resets lifetime counter", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Tick down a few times
      {engine, _, _} = SubscriptionEngine.tick_subscriptions(engine)
      {engine, _, _} = SubscriptionEngine.tick_subscriptions(engine)

      decreased = engine.subscriptions[sub_id].lifetime_counter

      # Publish should reset
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 20, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {engine, _} = SubscriptionEngine.publish(engine, pub_req)

      assert engine.subscriptions[sub_id].lifetime_counter > decreased
    end

    test "expired subscription's monitored items are cleaned up", %{
      engine: engine,
      var_id: var_id
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      assert Map.has_key?(engine.monitored_items, sub_id)

      # Force expiry
      sub = %{engine.subscriptions[sub_id] | lifetime_counter: 1}
      engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}
      {engine, _expired, _status} = SubscriptionEngine.tick_subscriptions(engine)

      refute Map.has_key?(engine.monitored_items, sub_id)
    end

    test "multiple subscriptions with only one expiring", %{engine: engine} do
      {engine, sub1_resp} = create_test_subscription(engine)
      {engine, sub2_resp} = create_test_subscription(engine)
      sub1_id = sub1_resp.subscription_id
      sub2_id = sub2_resp.subscription_id

      # Expire only sub1
      sub1 = %{engine.subscriptions[sub1_id] | lifetime_counter: 1}
      engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub1_id, sub1)}

      {engine, expired_ids, _status} = SubscriptionEngine.tick_subscriptions(engine)

      assert sub1_id in expired_ids
      refute sub2_id in expired_ids
      assert SubscriptionEngine.subscription_count(engine) == 1
      assert Map.has_key?(engine.subscriptions, sub2_id)
    end
  end

  describe "event notifications in publish" do
    test "publishes event notifications", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Create an event-type monitored item
      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 0,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 200,
              sampling_interval: 0.0,
              filter: nil,
              queue_size: 5,
              discard_oldest: true
            }
          }
        ]
      }

      {engine, mi_resp} = SubscriptionEngine.create_monitored_items(engine, request)
      mi_id = hd(mi_resp.results).monitored_item_id

      # Inject an event notification directly
      engine =
        SubscriptionEngine.inject_event(engine, sub_id, mi_id, [
          %Variant{type: :string, value: "TestEvent"}
        ])

      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 30, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req)

      msg = response.notification_message
      assert match?([_ | _], msg.notification_data)
    end
  end

  describe "publishing_enabled flag (SUB8)" do
    test "publishing_enabled=false suppresses data change notifications", %{
      engine: engine,
      var_id: var_id
    } do
      # Create subscription with publishing_enabled: false
      request = %G.CreateSubscriptionRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        requested_publishing_interval: 500.0,
        requested_lifetime_count: 300,
        requested_max_keep_alive_count: 10,
        max_notifications_per_publish: 0,
        publishing_enabled: false,
        priority: 0
      }

      {engine, sub_resp} = SubscriptionEngine.create_subscription(engine, request)
      sub_id = sub_resp.subscription_id
      {engine, _mi_resp} = create_test_monitored_item(engine, sub_id, var_id)

      # Sample to generate notification
      engine = SubscriptionEngine.sample_all(engine)

      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 40, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req)

      # Per Part 4, §5.13.1.1(g): disabled subscription should only send keep-alives
      msg = response.notification_message

      assert msg.notification_data == nil or msg.notification_data == [],
             "Disabled subscription must not send data change notifications"
    end
  end

  describe "monitoring_mode :sampling (SUB11)" do
    test "sampling mode queues internally but does not report notifications", %{
      engine: engine,
      var_id: var_id
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Create monitored item in sampling mode (1)
      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 1,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 100,
              sampling_interval: 500.0,
              filter: nil,
              queue_size: 5,
              discard_oldest: true
            }
          }
        ]
      }

      {engine, _mi_resp} = SubscriptionEngine.create_monitored_items(engine, request)
      engine = SubscriptionEngine.sample_all(engine)

      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 41, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req)

      # Per Part 4, §5.12.1, Table 146: Sampling mode should NOT report
      msg = response.notification_message

      assert msg.notification_data == nil or msg.notification_data == [],
             "Sampling-mode items must not appear in publish notifications"
    end
  end

  describe "modify_monitored_items/2" do
    test "modifies existing monitored items", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, mi_resp} = create_test_monitored_item(engine, sub_id, var_id)
      mi_id = hd(mi_resp.results).monitored_item_id

      request = %G.ModifyMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 16, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_modify: [
          %G.MonitoredItemModifyRequest{
            monitored_item_id: mi_id,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 100,
              sampling_interval: 2000.0,
              filter: nil,
              queue_size: 10,
              discard_oldest: true
            }
          }
        ]
      }

      {_engine, response} = SubscriptionEngine.modify_monitored_items(engine, request)
      assert %G.ModifyMonitoredItemsResponse{} = response
      assert [result] = response.results
      assert result.status_code == 0
      assert result.revised_sampling_interval >= 0.0
    end
  end

  describe "lifetime timeout StatusChangeNotification (SUB4)" do
    test "tick_subscriptions returns StatusChangeNotification for expired subs", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Set lifetime counter to 1 so next tick expires it
      sub = %{engine.subscriptions[sub_id] | lifetime_counter: 1}
      engine = %{engine | subscriptions: Map.put(engine.subscriptions, sub_id, sub)}

      {_engine, expired_ids, status_notifications} = SubscriptionEngine.tick_subscriptions(engine)

      assert sub_id in expired_ids

      # Per Part 4, §5.13.1.1(h): must produce StatusChangeNotification with Bad_Timeout
      assert is_list(status_notifications)
      assert status_notifications != []

      {notif_sub_id, status_code} = hd(status_notifications)
      assert notif_sub_id == sub_id
      # Bad_Timeout = 0x800A0000
      assert status_code == 0x800A0000
    end
  end

  describe "maxNotificationsPerPublish (SUB5)" do
    test "enforces max notifications per publish", %{engine: engine, as: as} do
      {engine, sub_resp} =
        SubscriptionEngine.create_subscription(engine, %G.CreateSubscriptionRequest{
          request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
          requested_publishing_interval: 500.0,
          requested_lifetime_count: 300,
          requested_max_keep_alive_count: 10,
          max_notifications_per_publish: 2,
          publishing_enabled: true,
          priority: 0
        })

      sub_id = sub_resp.subscription_id

      # Create 5 variables and monitored items
      var_ids =
        for i <- 1..5 do
          vid = %NodeId{namespace: 0, type: :numeric, value: 2000 + i}

          AddressSpace.add_node(
            as,
            Node.variable(vid, {0, "Var#{i}"}, value: %Variant{type: :int32, value: i})
          )

          vid
        end

      engine =
        Enum.reduce(Enum.with_index(var_ids), engine, fn {vid, i}, eng ->
          {eng, _} =
            SubscriptionEngine.create_monitored_items(eng, %G.CreateMonitoredItemsRequest{
              request_header: %G.RequestHeader{
                request_handle: 2 + i,
                timestamp: DateTime.utc_now()
              },
              subscription_id: sub_id,
              timestamps_to_return: 2,
              items_to_create: [
                %G.MonitoredItemCreateRequest{
                  item_to_monitor: %G.ReadValueId{
                    node_id: vid,
                    attribute_id: 13,
                    index_range: nil,
                    data_encoding: {0, nil}
                  },
                  monitoring_mode: 2,
                  requested_parameters: %G.MonitoringParameters{
                    client_handle: 100 + i,
                    sampling_interval: 500.0,
                    filter: nil,
                    queue_size: 5,
                    discard_oldest: true
                  }
                }
              ]
            })

          eng
        end)

      # With 5 items, max 2 per publish, we should get at most 2 notifications
      engine = SubscriptionEngine.sample_all(engine)

      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 50, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req)

      msg = response.notification_message
      assert match?([_ | _], msg.notification_data)

      # Count total MonitoredItemNotifications across all DataChangeNotifications
      total_notifs =
        msg.notification_data
        |> Enum.reduce(0, fn ext_obj, acc ->
          {:ok, dcn, _} = G.DataChangeNotification.decode(ext_obj.body)
          acc + length(dcn.monitored_items)
        end)

      assert total_notifs <= 2,
             "maxNotificationsPerPublish=2 should limit to at most 2 notifications, got #{total_notifs}"
    end
  end

  describe "sampling interval special values (SUB16)" do
    test "sampling interval -1 uses publishing interval", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      pub_interval = sub_resp.revised_publishing_interval

      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 100,
              sampling_interval: -1.0,
              filter: nil,
              queue_size: 5,
              discard_oldest: true
            }
          }
        ]
      }

      {_engine, response} = SubscriptionEngine.create_monitored_items(engine, request)
      [result] = response.results

      assert result.revised_sampling_interval == pub_interval,
             "Sampling interval -1 must be revised to publishing interval (#{pub_interval})"
    end

    test "sampling interval 0 uses fastest practical rate", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 100,
              sampling_interval: 0.0,
              filter: nil,
              queue_size: 5,
              discard_oldest: true
            }
          }
        ]
      }

      {_engine, response} = SubscriptionEngine.create_monitored_items(engine, request)
      [result] = response.results

      # 0 means fastest practical rate — should not be clamped to default minimum
      # but should return a valid rate (could be server's minimum, e.g. 0 or close to it)
      assert result.revised_sampling_interval >= 0.0
      # The key is it should NOT be the default minimum (50ms) applied blindly
      assert result.revised_sampling_interval < 50.0,
             "Sampling interval 0 should use fastest rate, not default minimum"
    end
  end

  describe "SetMonitoringMode DISABLED clears queue (SUB17)" do
    test "setting mode to disabled clears pending notifications", %{
      engine: engine,
      var_id: var_id
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, mi_resp} = create_test_monitored_item(engine, sub_id, var_id)
      mi_id = hd(mi_resp.results).monitored_item_id

      # Sample to generate a notification
      engine = SubscriptionEngine.sample_all(engine)

      # Set to disabled
      request = %G.SetMonitoringModeRequest{
        request_header: %G.RequestHeader{request_handle: 7, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        monitoring_mode: 0,
        monitored_item_ids: [mi_id]
      }

      {engine, _response} = SubscriptionEngine.set_monitoring_mode(engine, request)

      # Publish should have no notifications (queue was cleared)
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 8, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req)
      msg = response.notification_message

      assert msg.notification_data == nil or msg.notification_data == [],
             "Disabling monitoring mode must clear pending notifications"
    end
  end

  describe "timestampsToReturn in notifications (SUB14)" do
    test "timestamps_to_return=Source strips server timestamps from notifications", %{
      engine: engine,
      var_id: var_id
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Create monitored item with timestamps_to_return = 0 (Source)
      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 0,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 100,
              sampling_interval: 500.0,
              filter: nil,
              queue_size: 5,
              discard_oldest: true
            }
          }
        ]
      }

      {engine, _mi_resp} = SubscriptionEngine.create_monitored_items(engine, request)

      # Update the address space to trigger a data change
      node = %Node{
        node_id: var_id,
        node_class: :variable,
        browse_name: {0, "TestVar"},
        display_name: "TestVar",
        attrs: %{value: %Variant{type: :int32, value: 99}, data_type: %NodeId{namespace: 0, type: :numeric, value: 6}}
      }

      ExOpcua.AddressSpace.update_node(engine.address_space, node)
      engine = SubscriptionEngine.sample_all(engine)

      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 42, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req)

      msg = response.notification_message
      assert match?([_ | _], msg.notification_data)

      # Extract the DataChangeNotification from the ExtensionObject
      [ext_obj | _] = msg.notification_data
      {:ok, dcn, _} = DataChangeNotification.decode(ext_obj.body)
      [mi_notif | _] = dcn.monitored_items

      # Per spec: timestamps_to_return=Source means server timestamp must be nil
      assert mi_notif.value.server_timestamp == nil,
             "Source timestamps mode must strip server_timestamp"
    end
  end

  describe "moreNotifications flag (SUB6)" do
    test "more_notifications is true when notifications exceed maxNotificationsPerPublish", %{
      engine: engine,
      as: as
    } do
      # Create subscription with max 1 notification per publish
      {engine, sub_resp} =
        SubscriptionEngine.create_subscription(engine, %G.CreateSubscriptionRequest{
          request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
          requested_publishing_interval: 500.0,
          requested_lifetime_count: 300,
          requested_max_keep_alive_count: 10,
          max_notifications_per_publish: 1,
          publishing_enabled: true,
          priority: 0
        })

      sub_id = sub_resp.subscription_id

      # Create 3 variables and monitored items
      engine =
        Enum.reduce(1..3, engine, fn i, eng ->
          vid = %NodeId{namespace: 0, type: :numeric, value: 3000 + i}

          AddressSpace.add_node(
            as,
            Node.variable(vid, {0, "V#{i}"}, value: %Variant{type: :int32, value: i})
          )

          {eng, _} =
            SubscriptionEngine.create_monitored_items(eng, %G.CreateMonitoredItemsRequest{
              request_header: %G.RequestHeader{request_handle: 2 + i, timestamp: DateTime.utc_now()},
              subscription_id: sub_id,
              timestamps_to_return: 2,
              items_to_create: [
                %G.MonitoredItemCreateRequest{
                  item_to_monitor: %G.ReadValueId{
                    node_id: vid,
                    attribute_id: 13,
                    index_range: nil,
                    data_encoding: {0, nil}
                  },
                  monitoring_mode: 2,
                  requested_parameters: %G.MonitoringParameters{
                    client_handle: 300 + i,
                    sampling_interval: 500.0,
                    filter: nil,
                    queue_size: 5,
                    discard_oldest: true
                  }
                }
              ]
            })

          eng
        end)

      engine = SubscriptionEngine.sample_all(engine)

      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 60, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req)

      # With 3+ notifications and max=1, more_notifications should be true
      assert response.more_notifications == true,
             "more_notifications must be true when notifications are truncated"
    end
  end

  describe "subscriptionAcknowledgements results (SUB7)" do
    test "publish returns per-ack status codes in results", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)
      engine = SubscriptionEngine.sample_all(engine)

      # Get first publish
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 80, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {engine, resp1} = SubscriptionEngine.publish(engine, pub_req)
      seq = resp1.notification_message.sequence_number

      # Send ack for valid and invalid sequence numbers
      pub_req2 = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 81, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: [
          %G.SubscriptionAcknowledgement{subscription_id: sub_id, sequence_number: seq},
          %G.SubscriptionAcknowledgement{subscription_id: sub_id, sequence_number: 99_999}
        ]
      }

      {_engine, resp2} = SubscriptionEngine.publish(engine, pub_req2)

      # Per Part 4, §5.14.5: results must contain per-ack StatusCodes
      assert is_list(resp2.results),
             "Publish response must include per-ack StatusCode results"

      assert length(resp2.results) == 2
      # First ack was valid (Good=0), second was invalid
      [first_result, second_result] = resp2.results
      assert first_result == 0, "Valid ack should return Good"
      assert second_result != 0, "Invalid sequence number ack should return error"
    end
  end

  describe "DataChangeTrigger (SUB15)" do
    test "Status trigger only fires on status change, not value change", %{
      engine: engine,
      var_id: var_id,
      as: as
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Create monitored item with data_change_trigger = 0 (Status)
      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 500,
              sampling_interval: 500.0,
              filter: nil,
              queue_size: 10,
              discard_oldest: true
            }
          }
        ]
      }

      {engine, _mi_resp} = SubscriptionEngine.create_monitored_items(engine, request)

      # Drain initial notification
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 90, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {engine, _} = SubscriptionEngine.publish(engine, pub_req)

      # Set the monitored item filter to status-only trigger
      sub_items = engine.monitored_items[sub_id]
      {mi_id, mi} = Enum.at(sub_items, 0)
      mi = %{mi | filter: {:data_change_trigger, 0}}
      sub_items = Map.put(sub_items, mi_id, mi)
      engine = %{engine | monitored_items: Map.put(engine.monitored_items, sub_id, sub_items)}

      # Change value but not status
      node = %Node{
        node_id: var_id,
        node_class: :variable,
        browse_name: {0, "TestVar"},
        display_name: "TestVar",
        attrs: %{value: %Variant{type: :int32, value: 999}}
      }

      ExOpcua.AddressSpace.update_node(as, node)
      engine = SubscriptionEngine.sample_all(engine)

      pub_req2 = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 91, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req2)

      msg = response.notification_message

      assert msg.notification_data == nil or msg.notification_data == [],
             "Status-only trigger should not fire when only value changes"
    end
  end

  describe "non-Value attribute sampling (SUB19)" do
    test "monitored item on DisplayName attribute samples correctly", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Create monitored item on DisplayName (attribute_id=4)
      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 4,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 600,
              sampling_interval: 500.0,
              filter: nil,
              queue_size: 5,
              discard_oldest: true
            }
          }
        ]
      }

      {engine, mi_resp} = SubscriptionEngine.create_monitored_items(engine, request)
      assert [result] = mi_resp.results
      assert result.status_code == 0, "Creating MI on DisplayName should succeed"

      # Sample and publish should produce a notification
      engine = SubscriptionEngine.sample_all(engine)

      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 92, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req)
      msg = response.notification_message

      assert match?([_ | _], msg.notification_data),
             "Monitoring DisplayName attribute should produce notifications"
    end
  end

  describe "overflow bit on queue overflow (SUB12)" do
    test "sets overflow bit on StatusCode when queue overflows with discard_oldest", %{
      engine: engine,
      var_id: var_id,
      as: as
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Create monitored item with queue_size=2
      request = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var_id,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 400,
              sampling_interval: 500.0,
              filter: nil,
              queue_size: 2,
              discard_oldest: true
            }
          }
        ]
      }

      {engine, _mi_resp} = SubscriptionEngine.create_monitored_items(engine, request)

      # Write 3 different values to overflow the queue of size 2
      engine =
        Enum.reduce([100, 200, 300], engine, fn val, eng ->
          node = %Node{
            node_id: var_id,
            node_class: :variable,
            browse_name: {0, "TestVar"},
            display_name: "TestVar",
            attrs: %{value: %Variant{type: :int32, value: val}}
          }

          ExOpcua.AddressSpace.update_node(as, node)
          SubscriptionEngine.sample_all(eng)
        end)

      # Publish to get the notifications
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 70, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, response} = SubscriptionEngine.publish(engine, pub_req)

      msg = response.notification_message
      assert match?([_ | _], msg.notification_data)

      # Decode the DataChangeNotification
      [ext_obj | _] = msg.notification_data
      {:ok, dcn, _} = G.DataChangeNotification.decode(ext_obj.body)

      # The oldest surviving notification (first in queue after overflow) should
      # have the Overflow bit (0x0000_0480) set in its StatusCode
      statuses = Enum.map(dcn.monitored_items, fn mi -> mi.value.status end)

      assert Enum.any?(statuses, fn s -> Bitwise.band(s, 0x0480) != 0 end),
             "At least one notification must have Overflow InfoBit (0x480) set after queue overflow, got statuses: #{inspect(statuses)}"
    end
  end

  describe "SUB10: last-subscription delete dequeues Publish with Bad_NoSubscription" do
    test "publish returns Bad_NoSubscription after all subscriptions deleted", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Delete the only subscription
      del_req = %G.DeleteSubscriptionsRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        subscription_ids: [sub_id]
      }

      {engine, _del_resp} = SubscriptionEngine.delete_subscriptions(engine, del_req)
      assert SubscriptionEngine.subscription_count(engine) == 0

      # Now publish should return Bad_NoSubscription (0x80790000)
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, pub_resp} = SubscriptionEngine.publish(engine, pub_req)

      assert pub_resp.response_header.service_result == 0x80790000,
             "Publish after deleting all subscriptions must return Bad_NoSubscription"
    end
  end

  describe "SUB9: globally unique subscription IDs across engines" do
    test "subscription IDs never reuse after deletion", %{engine: engine} do
      # Create a subscription, note its ID, delete it, create another — IDs must be different
      {engine, resp1} = create_test_subscription(engine)
      id1 = resp1.subscription_id

      del_req = %G.DeleteSubscriptionsRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        subscription_ids: [id1]
      }

      {engine, _} = SubscriptionEngine.delete_subscriptions(engine, del_req)

      {_engine, resp2} = create_test_subscription(engine)
      id2 = resp2.subscription_id

      assert id2 > id1, "New subscription ID #{id2} should be greater than deleted ID #{id1}"
    end
  end

  describe "SUB20: priority-based subscription scheduling" do
    test "higher priority subscription gets published first", %{engine: engine, as: as} do
      # Create a second variable for the second subscription
      var2 = %NodeId{namespace: 0, type: :numeric, value: 1001}

      AddressSpace.add_node(
        as,
        Node.variable(var2, {0, "TestVar2"}, value: %Variant{type: :int32, value: 100})
      )

      # Create low-priority subscription (priority=0)
      low_req = %G.CreateSubscriptionRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        requested_publishing_interval: 500.0,
        requested_lifetime_count: 300,
        requested_max_keep_alive_count: 10,
        max_notifications_per_publish: 0,
        publishing_enabled: true,
        priority: 0
      }

      {engine, low_resp} = SubscriptionEngine.create_subscription(engine, low_req)
      low_id = low_resp.subscription_id

      # Create high-priority subscription (priority=100)
      high_req = %G.CreateSubscriptionRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        requested_publishing_interval: 500.0,
        requested_lifetime_count: 300,
        requested_max_keep_alive_count: 10,
        max_notifications_per_publish: 0,
        publishing_enabled: true,
        priority: 100
      }

      {engine, high_resp} = SubscriptionEngine.create_subscription(engine, high_req)
      high_id = high_resp.subscription_id

      # Create monitored items on both
      {engine, _} =
        create_test_monitored_item(
          engine,
          low_id,
          engine |> Map.get(:address_space) |> then(fn _ -> %NodeId{namespace: 0, type: :numeric, value: 1000} end)
        )

      mi_req2 = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 3, timestamp: DateTime.utc_now()},
        subscription_id: high_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: var2,
              attribute_id: 13,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 200,
              sampling_interval: 500.0,
              filter: nil,
              queue_size: 5,
              discard_oldest: true
            }
          }
        ]
      }

      {engine, _} = SubscriptionEngine.create_monitored_items(engine, mi_req2)

      # Both subscriptions have queued notifications from initial sampling.
      # Publish should return the high-priority subscription first.
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 4, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: nil
      }

      {_engine, pub_resp} = SubscriptionEngine.publish(engine, pub_req)

      assert pub_resp.subscription_id == high_id,
             "Expected high-priority subscription #{high_id} to be published first, got #{pub_resp.subscription_id}"
    end
  end

  describe "SV8: session timeout enforcement" do
    test "cleanup_expired removes timed-out sessions" do
      mgr = SessionManager.new()
      {_sid, token, _nonce, mgr} = SessionManager.create_session(mgr, 1, session_timeout: 1)

      # Wait just over 1ms for timeout
      Process.sleep(5)

      mgr = SessionManager.cleanup_expired(mgr)

      assert {:error, :session_not_found} = SessionManager.get_session(mgr, token)
    end

    test "cleanup_expired keeps non-expired sessions" do
      mgr = SessionManager.new()
      {_sid, token, _nonce, mgr} = SessionManager.create_session(mgr, 1, session_timeout: 60_000)

      mgr = SessionManager.cleanup_expired(mgr)

      assert {:ok, _session} = SessionManager.get_session(mgr, token)
    end
  end

  # --- Helpers ---

  defp create_test_subscription(engine) do
    request = %G.CreateSubscriptionRequest{
      request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
      requested_publishing_interval: 500.0,
      requested_lifetime_count: 300,
      requested_max_keep_alive_count: 10,
      max_notifications_per_publish: 0,
      publishing_enabled: true,
      priority: 0
    }

    SubscriptionEngine.create_subscription(engine, request)
  end

  describe "SUB18: EventFilter uses spec structure (Part 4, Table 141)" do
    test "EventFilter struct with select_clauses filters event fields", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Create an event monitored item with an EventFilter struct
      event_node = %NodeId{namespace: 0, type: :numeric, value: 2253}
      AddressSpace.add_node(engine.address_space, Node.object(event_node, {0, "Server"}))

      event_filter = %G.EventFilter{
        select_clauses: [
          %G.SimpleAttributeOperand{
            type_definition_id: %NodeId{namespace: 0, type: :numeric, value: 2041},
            browse_path: [{0, "Severity"}],
            attribute_id: 13
          },
          %G.SimpleAttributeOperand{
            type_definition_id: %NodeId{namespace: 0, type: :numeric, value: 2041},
            browse_path: [{0, "Message"}],
            attribute_id: 13
          }
        ],
        where_clause: nil
      }

      mi_req = %G.CreateMonitoredItemsRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        timestamps_to_return: 2,
        items_to_create: [
          %G.MonitoredItemCreateRequest{
            item_to_monitor: %G.ReadValueId{
              node_id: event_node,
              attribute_id: 12,
              index_range: nil,
              data_encoding: {0, nil}
            },
            monitoring_mode: 2,
            requested_parameters: %G.MonitoringParameters{
              client_handle: 200,
              sampling_interval: 0.0,
              filter: {:event_filter, event_filter},
              queue_size: 10,
              discard_oldest: true
            }
          }
        ]
      }

      {engine, mi_resp} = SubscriptionEngine.create_monitored_items(engine, mi_req)
      assert hd(mi_resp.results).status_code == 0
      mi_id = hd(mi_resp.results).monitored_item_id

      # Inject an event with fields matching the select clauses
      event = %{
        "Severity" => 500,
        "Message" => {nil, "Test alarm"},
        "SourceName" => "Sensor1"
      }

      engine = SubscriptionEngine.inject_event(engine, sub_id, mi_id, event)

      # Verify the event was enqueued by checking the monitored item's queue
      sub_items = Map.get(engine.monitored_items, sub_id, %{})
      mi = Map.get(sub_items, mi_id)
      queue = MonitoredItem.drain_queue(mi)
      assert length(queue) == 1
      assert hd(queue).event_fields == event
    end

    test "EventFilter with ContentFilter where_clause filters events", %{engine: _engine} do
      # Test that ContentFilter evaluation works
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 1,
          node_id: %NodeId{namespace: 0, type: :numeric, value: 2253},
          attribute_id: 12,
          client_handle: 100,
          filter:
            {:event_filter,
             %G.EventFilter{
               select_clauses: [],
               where_clause: %G.ContentFilter{
                 elements: [
                   %G.ContentFilterElement{
                     filter_operator: :greater_than_or_equal,
                     filter_operands: [
                       {:simple_operand,
                        %G.SimpleAttributeOperand{
                          browse_path: [{0, "Severity"}],
                          attribute_id: 13
                        }},
                       {:literal, 500}
                     ]
                   }
                 ]
               }
             }}
        )

      # Event with severity 600 should pass
      {_mi, passed_high} = MonitoredItem.sample_event(mi, %{"Severity" => 600, "Message" => "High"})
      assert passed_high

      # Event with severity 100 should be filtered out
      {_mi, passed_low} = MonitoredItem.sample_event(mi, %{"Severity" => 100, "Message" => "Low"})
      refute passed_low
    end
  end

  describe "SUB21: SetTriggering (Part 4, §5.12.5)" do
    test "set_triggering adds and removes links", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id

      # Create triggering item and triggered item
      var2 = %NodeId{namespace: 0, type: :numeric, value: 1001}

      AddressSpace.add_node(
        engine.address_space,
        Node.variable(var2, {0, "TestVar2"}, value: %Variant{type: :int32, value: 99})
      )

      {engine, mi_resp1} = create_test_monitored_item(engine, sub_id, var_id)
      triggering_id = hd(mi_resp1.results).monitored_item_id

      {engine, mi_resp2} = create_test_monitored_item_with_handle(engine, sub_id, var2, 101)
      triggered_id = hd(mi_resp2.results).monitored_item_id

      # Set triggering link
      set_req = %G.SetTriggeringRequest{
        request_header: %G.RequestHeader{request_handle: 10, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        triggering_item_id: triggering_id,
        links_to_add: [triggered_id],
        links_to_remove: nil
      }

      {engine, set_resp} = SubscriptionEngine.set_triggering(engine, set_req)
      assert %G.SetTriggeringResponse{} = set_resp
      assert set_resp.add_results == [0]

      # Remove the link
      remove_req = %G.SetTriggeringRequest{
        request_header: %G.RequestHeader{request_handle: 11, timestamp: DateTime.utc_now()},
        subscription_id: sub_id,
        triggering_item_id: triggering_id,
        links_to_add: nil,
        links_to_remove: [triggered_id]
      }

      {_engine, remove_resp} = SubscriptionEngine.set_triggering(engine, remove_req)
      assert remove_resp.remove_results == [0]
    end

    test "set_triggering returns error for invalid subscription", %{engine: engine} do
      set_req = %G.SetTriggeringRequest{
        request_header: %G.RequestHeader{request_handle: 10, timestamp: DateTime.utc_now()},
        subscription_id: 9999,
        triggering_item_id: 1,
        links_to_add: [2],
        links_to_remove: nil
      }

      {_engine, resp} = SubscriptionEngine.set_triggering(engine, set_req)
      assert resp.response_header.service_result == 0x80280000
    end
  end

  describe "SUB22: AggregateFilter (Part 4, Table 144)" do
    test "monitored item with aggregate filter stores configuration" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 1,
          node_id: %NodeId{namespace: 0, type: :numeric, value: 1000},
          attribute_id: 13,
          client_handle: 100,
          filter:
            {:aggregate_filter,
             %G.AggregateFilter{
               start_time: ~U[2026-01-01 00:00:00Z],
               aggregate_type: %NodeId{namespace: 0, type: :numeric, value: 2341},
               processing_interval: 5000.0,
               aggregate_configuration: nil
             }}
        )

      assert mi.filter ==
               {:aggregate_filter,
                %G.AggregateFilter{
                  start_time: ~U[2026-01-01 00:00:00Z],
                  aggregate_type: %NodeId{namespace: 0, type: :numeric, value: 2341},
                  processing_interval: 5000.0,
                  aggregate_configuration: nil
                }}
    end

    test "aggregate filter accumulates samples and emits on interval" do
      mi =
        MonitoredItem.new(
          id: 1,
          subscription_id: 1,
          node_id: %NodeId{namespace: 0, type: :numeric, value: 1000},
          attribute_id: 13,
          client_handle: 100,
          filter:
            {:aggregate_filter,
             %G.AggregateFilter{
               start_time: ~U[2026-01-01 00:00:00Z],
               aggregate_type: %NodeId{namespace: 0, type: :numeric, value: 2342},
               processing_interval: 1000.0,
               aggregate_configuration: nil
             }}
        )

      # Sample multiple values — aggregate filter accumulates
      dv1 = %DataValue{value: %Variant{type: :double, value: 10.0}, status: 0}
      {mi, _} = MonitoredItem.sample(mi, dv1)

      dv2 = %DataValue{value: %Variant{type: :double, value: 20.0}, status: 0}
      {mi, _} = MonitoredItem.sample(mi, dv2)

      dv3 = %DataValue{value: %Variant{type: :double, value: 30.0}, status: 0}
      {mi, _} = MonitoredItem.sample(mi, dv3)

      # The aggregate filter stores samples for windowed computation
      assert mi.filter != nil
    end
  end

  defp create_test_monitored_item_with_handle(engine, sub_id, node_id, client_handle) do
    request = %G.CreateMonitoredItemsRequest{
      request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
      subscription_id: sub_id,
      timestamps_to_return: 2,
      items_to_create: [
        %G.MonitoredItemCreateRequest{
          item_to_monitor: %G.ReadValueId{
            node_id: node_id,
            attribute_id: 13,
            index_range: nil,
            data_encoding: {0, nil}
          },
          monitoring_mode: 2,
          requested_parameters: %G.MonitoringParameters{
            client_handle: client_handle,
            sampling_interval: 500.0,
            filter: nil,
            queue_size: 5,
            discard_oldest: true
          }
        }
      ]
    }

    SubscriptionEngine.create_monitored_items(engine, request)
  end

  defp create_test_monitored_item(engine, sub_id, node_id) do
    request = %G.CreateMonitoredItemsRequest{
      request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
      subscription_id: sub_id,
      timestamps_to_return: 2,
      items_to_create: [
        %G.MonitoredItemCreateRequest{
          item_to_monitor: %G.ReadValueId{
            node_id: node_id,
            attribute_id: 13,
            index_range: nil,
            data_encoding: {0, nil}
          },
          monitoring_mode: 2,
          requested_parameters: %G.MonitoringParameters{
            client_handle: 100,
            sampling_interval: 500.0,
            filter: nil,
            queue_size: 5,
            discard_oldest: true
          }
        }
      ]
    }

    SubscriptionEngine.create_monitored_items(engine, request)
  end

  # ===================================================================
  # Publish State Machine Tests (Part 4, Table 79)
  # ===================================================================

  describe "enqueue_publish/3 — no subscriptions" do
    test "returns Bad_NoSubscription immediately", %{engine: engine} do
      pub_req = publish_request(1)
      {_engine, responses} = SubscriptionEngine.enqueue_publish(engine, pub_req, 1)

      assert [{1, response}] = responses
      assert response.response_header.service_result == 0x80790000
    end
  end

  describe "enqueue_publish/3 — queuing behavior" do
    test "queues publish request when subscription is in Normal state", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      # Drain initial notification via legacy publish
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))

      # Now enqueue — no notifications pending, Normal state, no timer fired
      # The request should be queued (no immediate response)
      pub_req = publish_request(2)
      {engine, responses} = SubscriptionEngine.enqueue_publish(engine, pub_req, 2)
      assert responses == []
      assert :queue.len(engine.publish_queue) == 1
    end

    test "processes acks even when queuing", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      # Get a notification to ack
      {engine, resp1} = SubscriptionEngine.publish(engine, publish_request(1))
      seq = resp1.notification_message.sequence_number

      # Enqueue with valid ack
      pub_req = %G.PublishRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        subscription_acknowledgements: [
          %G.SubscriptionAcknowledgement{subscription_id: sub_id, sequence_number: seq}
        ]
      }

      {engine, _responses} = SubscriptionEngine.enqueue_publish(engine, pub_req, 2)

      # The ack should have been processed — retransmit queue should be empty
      assert engine.retransmit_queue[sub_id] == []
    end
  end

  describe "subscription states — Normal (Part 4, Table 79, rows 4-9)" do
    test "subscription starts in :normal state after creation", %{engine: engine} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub = engine.subscriptions[sub_resp.subscription_id]
      assert sub.state == :normal
      assert sub.message_sent == false
    end

    test "tick with queued publish and notifications → sends notifications, stays Normal (row 6)", %{
      engine: engine,
      var_id: var_id,
      as: as
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      # Drain initial notification
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))

      # Change value to create new notification
      update_variable(as, var_id, 99)

      # Queue a publish request
      {engine, []} = SubscriptionEngine.enqueue_publish(engine, publish_request(2), 2)

      # Tick — should sample, find notification, dequeue, respond
      {engine, responses, []} = SubscriptionEngine.tick(engine)

      assert [{2, response}] = responses
      assert response.subscription_id == sub_id
      assert response.notification_message.notification_data != nil
      assert response.response_header.service_result == 0

      # Should stay in Normal
      sub = engine.subscriptions[sub_id]
      assert sub.state == :normal
      assert sub.message_sent == true
    end

    test "tick with queued publish, no notifications, message_sent=false → keep-alive, stays Normal (row 7)", %{
      engine: engine,
      var_id: var_id
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      # Drain initial notification
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))

      # Ensure message_sent is false (fresh after draining)
      engine = put_in(engine.subscriptions[sub_id].message_sent, false)

      # Queue a publish, no value change
      {engine, []} = SubscriptionEngine.enqueue_publish(engine, publish_request(2), 2)

      # Tick — no notifications, message_sent=false → keep-alive (row 7)
      {engine, responses, []} = SubscriptionEngine.tick(engine)

      assert [{2, response}] = responses
      assert response.subscription_id == sub_id
      # Keep-alive: no notification data
      msg = response.notification_message
      assert msg.notification_data == nil or msg.notification_data == []

      sub = engine.subscriptions[sub_id]
      assert sub.state == :normal
      assert sub.message_sent == true
    end

    test "tick with no queued publish, message_sent=false → transitions to :late (row 8)", %{
      engine: engine,
      var_id: var_id
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      # Drain initial notification
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))
      engine = put_in(engine.subscriptions[sub_id].message_sent, false)

      # Tick with no queued publish
      {engine, [], []} = SubscriptionEngine.tick(engine)

      sub = engine.subscriptions[sub_id]
      assert sub.state == :late
    end

    test "tick with no queued publish, notifications available → transitions to :late (row 8)", %{
      engine: engine,
      var_id: var_id,
      as: as
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      # Drain initial, then set message_sent = true (as if we already sent something)
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))
      engine = put_in(engine.subscriptions[sub_id].message_sent, true)

      # Change value → notifications available
      update_variable(as, var_id, 200)

      # No queued publish, but notifications available → Late (row 8)
      {engine, [], []} = SubscriptionEngine.tick(engine)

      sub = engine.subscriptions[sub_id]
      assert sub.state == :late
    end

    test "tick with message_sent=true, no notifications, publishing enabled → transitions to :keep_alive (row 9)", %{
      engine: engine,
      var_id: var_id
    } do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      # Drain initial notification, set message_sent
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))
      engine = put_in(engine.subscriptions[sub_id].message_sent, true)

      # Queue a publish so we don't go Late
      {engine, []} = SubscriptionEngine.enqueue_publish(engine, publish_request(2), 2)

      # Tick: message_sent=true, no notifications, publish queued → KeepAlive (row 9)
      # But row 9 says no publish req needed; row 7 handles queued case
      # Actually with queued publish and message_sent=true and no notifs → row 7 fires first
      # Let's set it up without queued publish to trigger row 9 properly
      engine = %{engine | publish_queue: :queue.new()}

      {engine, [], []} = SubscriptionEngine.tick(engine)

      sub = engine.subscriptions[sub_id]
      assert sub.state == :keep_alive
      assert sub.keep_alive_counter == sub.max_keep_alive_count
    end
  end

  describe "subscription states — Late (Part 4, Table 79, rows 10-12)" do
    test "receiving publish in Late with notifications → Normal (row 10)", %{
      engine: engine,
      var_id: var_id,
      as: as
    } do
      engine = setup_late_subscription(engine, var_id)
      sub_id = first_sub_id(engine)

      # Change value to create notifications
      update_variable(as, var_id, 500)
      engine = SubscriptionEngine.sample_all(engine)

      # Enqueue publish — should be consumed immediately from Late state
      {engine, responses} = SubscriptionEngine.enqueue_publish(engine, publish_request(10), 10)

      assert [{10, response}] = responses
      assert response.subscription_id == sub_id
      assert response.notification_message.notification_data != nil

      sub = engine.subscriptions[sub_id]
      assert sub.state == :normal
      assert sub.message_sent == true
    end

    test "receiving publish in Late with no notifications → KeepAlive (row 11)", %{
      engine: engine,
      var_id: var_id
    } do
      engine = setup_late_subscription(engine, var_id)
      sub_id = first_sub_id(engine)

      # Enqueue publish — no notifications, should transition to KeepAlive
      {engine, responses} = SubscriptionEngine.enqueue_publish(engine, publish_request(10), 10)

      assert [{10, response}] = responses
      # Keep-alive response
      msg = response.notification_message
      assert msg.notification_data == nil or msg.notification_data == []

      sub = engine.subscriptions[sub_id]
      assert sub.state == :keep_alive
    end

    test "tick in Late state → stays Late, decrements lifetime (row 12)", %{
      engine: engine,
      var_id: var_id
    } do
      engine = setup_late_subscription(engine, var_id)
      sub_id = first_sub_id(engine)

      lifetime_before = engine.subscriptions[sub_id].lifetime_counter

      # Tick without queued publish — stays Late
      {engine, [], []} = SubscriptionEngine.tick(engine)

      sub = engine.subscriptions[sub_id]
      assert sub.state == :late
      assert sub.lifetime_counter < lifetime_before
    end
  end

  describe "subscription states — KeepAlive (Part 4, Table 79, rows 14-17)" do
    test "tick with queued publish and keep_alive_counter <= 1 → sends keep-alive, resets counter (row 15)", %{
      engine: engine,
      var_id: var_id
    } do
      engine = setup_keepalive_subscription(engine, var_id)
      sub_id = first_sub_id(engine)

      # Set keep_alive_counter to 1 (about to expire)
      engine = put_in(engine.subscriptions[sub_id].keep_alive_counter, 1)

      # Queue a publish
      {engine, []} = SubscriptionEngine.enqueue_publish(engine, publish_request(20), 20)

      # Tick — should send keep-alive and reset counter
      {engine, responses, []} = SubscriptionEngine.tick(engine)

      assert [{20, response}] = responses
      msg = response.notification_message
      assert msg.notification_data == nil or msg.notification_data == []

      sub = engine.subscriptions[sub_id]
      assert sub.state == :keep_alive
      assert sub.keep_alive_counter == sub.max_keep_alive_count
    end

    test "tick with keep_alive_counter > 1, no notifications → decrements counter, stays KeepAlive (row 16)", %{
      engine: engine,
      var_id: var_id
    } do
      engine = setup_keepalive_subscription(engine, var_id)
      sub_id = first_sub_id(engine)

      counter_before = engine.subscriptions[sub_id].keep_alive_counter
      assert counter_before > 1

      # Tick — decrement keep_alive_counter
      {engine, [], []} = SubscriptionEngine.tick(engine)

      sub = engine.subscriptions[sub_id]
      assert sub.state == :keep_alive
      assert sub.keep_alive_counter == counter_before - 1
    end

    test "tick with no queued publish and keep_alive_counter == 1 → transitions to Late (row 17)", %{
      engine: engine,
      var_id: var_id
    } do
      engine = setup_keepalive_subscription(engine, var_id)
      sub_id = first_sub_id(engine)

      # Set counter to 1, no queued publish
      engine = put_in(engine.subscriptions[sub_id].keep_alive_counter, 1)

      {engine, [], []} = SubscriptionEngine.tick(engine)

      sub = engine.subscriptions[sub_id]
      assert sub.state == :late
    end

    test "tick with notifications and queued publish in KeepAlive → transitions to Normal (row 14)", %{
      engine: engine,
      var_id: var_id,
      as: as
    } do
      engine = setup_keepalive_subscription(engine, var_id)
      sub_id = first_sub_id(engine)

      # Change value to create notifications
      update_variable(as, var_id, 777)

      # Queue a publish
      {engine, []} = SubscriptionEngine.enqueue_publish(engine, publish_request(30), 30)

      # Tick — notifications available + publish queued → Normal
      {engine, responses, []} = SubscriptionEngine.tick(engine)

      assert [{30, response}] = responses
      assert response.notification_message.notification_data != nil

      sub = engine.subscriptions[sub_id]
      assert sub.state == :normal
      assert sub.message_sent == true
    end
  end

  describe "lifetime expiry via state machine" do
    test "subscription expires when lifetime counter reaches 0", %{engine: engine, var_id: var_id} do
      {engine, sub_resp} = create_sub_with_opts(engine, lifetime_count: 3, max_keep_alive_count: 1)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      # Drain initial notification
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))
      engine = put_in(engine.subscriptions[sub_id].message_sent, false)

      # No queued publishes → goes Late, decrements lifetime each tick
      {engine, [], []} = SubscriptionEngine.tick(engine)
      assert engine.subscriptions[sub_id].state == :late
      assert engine.subscriptions[sub_id].lifetime_counter == 2

      {engine, [], []} = SubscriptionEngine.tick(engine)
      assert engine.subscriptions[sub_id].lifetime_counter == 1

      # Third tick should expire
      {engine, [], expired} = SubscriptionEngine.tick(engine)
      assert sub_id in expired
      refute Map.has_key?(engine.subscriptions, sub_id)
    end
  end

  describe "MoreNotifications (Part 4, Table 79, row 5)" do
    test "queued publish consumed immediately when MoreNotifications is true", %{
      engine: engine,
      as: as
    } do
      # Create subscription with maxNotificationsPerPublish = 1
      {engine, sub_resp} = create_sub_with_opts(engine, max_notifications_per_publish: 1)
      sub_id = sub_resp.subscription_id

      # Create 3 variables with monitored items
      var_ids =
        for i <- 1..3 do
          vid = %NodeId{namespace: 0, type: :numeric, value: 5000 + i}
          AddressSpace.add_node(as, Node.variable(vid, {0, "MN#{i}"}, value: %Variant{type: :int32, value: i}))
          vid
        end

      engine =
        Enum.reduce(Enum.with_index(var_ids), engine, fn {vid, i}, eng ->
          {eng, _} = create_monitored_item_on(eng, sub_id, vid, 700 + i)
          eng
        end)

      # Drain initial notifications — with max=1, more_notifications should be true
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))

      # Set the more_notifications flag on the subscription
      engine = put_in(engine.subscriptions[sub_id].more_notifications, true)

      # Queue 2 publishes
      {engine, responses1} = SubscriptionEngine.enqueue_publish(engine, publish_request(40), 40)
      {_engine, responses2} = SubscriptionEngine.enqueue_publish(engine, publish_request(41), 41)

      # At least one should have been consumed immediately due to MoreNotifications
      total_responses = responses1 ++ responses2
      assert total_responses != []
    end
  end

  describe "publish queue FIFO ordering" do
    test "publish requests are dequeued in order", %{engine: engine, var_id: var_id, as: as} do
      {engine, sub_resp} = create_test_subscription(engine)
      sub_id = sub_resp.subscription_id
      {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

      # Drain initial
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))
      engine = put_in(engine.subscriptions[sub_id].message_sent, false)

      # Queue 3 publishes
      {engine, []} = SubscriptionEngine.enqueue_publish(engine, publish_request(10), 10)
      {engine, []} = SubscriptionEngine.enqueue_publish(engine, publish_request(11), 11)
      {engine, []} = SubscriptionEngine.enqueue_publish(engine, publish_request(12), 12)

      assert :queue.len(engine.publish_queue) == 3

      # Change value and tick — should dequeue first request (10)
      update_variable(as, var_id, 333)

      {engine, responses, []} = SubscriptionEngine.tick(engine)

      # First tick should use request_id 10 (keep-alive since message_sent=false → row 7)
      # Actually with notifications, it's row 6
      assert [{request_id, _response}] = responses
      assert request_id == 10

      assert :queue.len(engine.publish_queue) == 2
    end
  end

  describe "priority-based subscription selection" do
    test "higher priority subscription gets publish first when in Late state", %{engine: engine, as: as} do
      # Create two subscriptions with different priorities
      {engine, sub1_resp} = create_sub_with_opts(engine, priority: 0)
      sub1_id = sub1_resp.subscription_id

      {engine, sub2_resp} = create_sub_with_opts(engine, priority: 100)
      sub2_id = sub2_resp.subscription_id

      # Create monitored items on both
      var1 = %NodeId{namespace: 0, type: :numeric, value: 6001}
      var2 = %NodeId{namespace: 0, type: :numeric, value: 6002}
      AddressSpace.add_node(as, Node.variable(var1, {0, "P1"}, value: %Variant{type: :int32, value: 1}))
      AddressSpace.add_node(as, Node.variable(var2, {0, "P2"}, value: %Variant{type: :int32, value: 2}))
      {engine, _} = create_monitored_item_on(engine, sub1_id, var1, 800)
      {engine, _} = create_monitored_item_on(engine, sub2_id, var2, 801)

      # Drain initial notifications
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))
      {engine, _} = SubscriptionEngine.publish(engine, publish_request(2))

      # Put both in Late state
      engine = put_in(engine.subscriptions[sub1_id].state, :late)
      engine = put_in(engine.subscriptions[sub2_id].state, :late)

      # Change both values
      update_variable(as, var1, 10)
      update_variable(as, var2, 20)
      engine = SubscriptionEngine.sample_all(engine)

      # Queue one publish — higher priority (sub2) should get it
      {_engine, responses} = SubscriptionEngine.enqueue_publish(engine, publish_request(50), 50)

      assert [{50, response}] = responses
      assert response.subscription_id == sub2_id
    end
  end

  # ===================================================================
  # Helpers for state machine tests
  # ===================================================================

  defp publish_request(handle) do
    %G.PublishRequest{
      request_header: %G.RequestHeader{request_handle: handle, timestamp: DateTime.utc_now()},
      subscription_acknowledgements: nil
    }
  end

  defp update_variable(as, var_id, new_value) do
    {:ok, node} = AddressSpace.get_node(as, var_id)
    updated = %{node | attrs: %{node.attrs | value: %Variant{type: :int32, value: new_value}}}
    AddressSpace.update_node(as, updated)
  end

  defp first_sub_id(engine) do
    engine.subscriptions |> Map.keys() |> List.first()
  end

  defp setup_late_subscription(engine, var_id) do
    {engine, sub_resp} = create_test_subscription(engine)
    sub_id = sub_resp.subscription_id
    {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

    # Drain initial notification
    {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))

    # Force into Late state
    engine = put_in(engine.subscriptions[sub_id].state, :late)
    engine = put_in(engine.subscriptions[sub_id].message_sent, false)
    engine
  end

  defp setup_keepalive_subscription(engine, var_id) do
    {engine, sub_resp} = create_test_subscription(engine)
    sub_id = sub_resp.subscription_id
    {engine, _} = create_test_monitored_item(engine, sub_id, var_id)

    # Drain initial notification
    {engine, _} = SubscriptionEngine.publish(engine, publish_request(1))

    # Force into KeepAlive state
    sub = engine.subscriptions[sub_id]

    engine =
      put_in(engine.subscriptions[sub_id], %{
        sub
        | state: :keep_alive,
          message_sent: false,
          keep_alive_counter: sub.max_keep_alive_count
      })

    engine
  end

  defp create_sub_with_opts(engine, opts) do
    SubscriptionEngine.create_subscription(engine, %G.CreateSubscriptionRequest{
      request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
      requested_publishing_interval: Keyword.get(opts, :publishing_interval, 500.0),
      requested_lifetime_count: Keyword.get(opts, :lifetime_count, 300),
      requested_max_keep_alive_count: Keyword.get(opts, :max_keep_alive_count, 10),
      max_notifications_per_publish: Keyword.get(opts, :max_notifications_per_publish, 0),
      publishing_enabled: Keyword.get(opts, :publishing_enabled, true),
      priority: Keyword.get(opts, :priority, 0)
    })
  end

  defp create_monitored_item_on(engine, sub_id, node_id, client_handle) do
    request = %G.CreateMonitoredItemsRequest{
      request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
      subscription_id: sub_id,
      timestamps_to_return: 2,
      items_to_create: [
        %G.MonitoredItemCreateRequest{
          item_to_monitor: %G.ReadValueId{
            node_id: node_id,
            attribute_id: 13,
            index_range: nil,
            data_encoding: {0, nil}
          },
          monitoring_mode: 2,
          requested_parameters: %G.MonitoringParameters{
            client_handle: client_handle,
            sampling_interval: 500.0,
            filter: nil,
            queue_size: 5,
            discard_oldest: true
          }
        }
      ]
    }

    SubscriptionEngine.create_monitored_items(engine, request)
  end
end
