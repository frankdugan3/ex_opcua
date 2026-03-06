defmodule ExOpcua.Server.Services.Subscription do
  @moduledoc """
  Server-side subscription service handlers.

  These delegate to the SubscriptionEngine stored in the context.
  The engine is a pure data structure, so the connection handler
  must update its state with the returned engine.
  """

  alias ExOpcua.Server.SubscriptionEngine

  def create_subscription(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.create_subscription(engine, request)
    {:update_engine, engine, response}
  end

  def modify_subscription(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.modify_subscription(engine, request)
    {:update_engine, engine, response}
  end

  def delete_subscriptions(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.delete_subscriptions(engine, request)
    {:update_engine, engine, response}
  end

  def set_publishing_mode(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.set_publishing_mode(engine, request)
    {:update_engine, engine, response}
  end

  def create_monitored_items(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.create_monitored_items(engine, request)
    {:update_engine, engine, response}
  end

  def modify_monitored_items(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.modify_monitored_items(engine, request)
    {:update_engine, engine, response}
  end

  def delete_monitored_items(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.delete_monitored_items(engine, request)
    {:update_engine, engine, response}
  end

  def set_monitoring_mode(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.set_monitoring_mode(engine, request)
    {:update_engine, engine, response}
  end

  def publish(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.publish(engine, request)
    {:update_engine, engine, response}
  end

  def set_triggering(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.set_triggering(engine, request)
    {:update_engine, engine, response}
  end

  def republish(request, context) do
    engine = context.subscription_engine
    {engine, response} = SubscriptionEngine.republish(engine, request)
    {:update_engine, engine, response}
  end
end
