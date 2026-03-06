defmodule ExOpcua.AddressSpace.Node do
  @moduledoc """
  OPC UA Node representation per Part 3.

  Every node in the address space has a set of common attributes
  (NodeId, NodeClass, BrowseName, DisplayName, etc.) plus
  node-class-specific attributes.
  """

  alias ExOpcua.Types.NodeId

  # Node class integer values per Part 3
  @node_classes %{
    object: 1,
    variable: 2,
    method: 4,
    object_type: 8,
    variable_type: 16,
    reference_type: 32,
    data_type: 64,
    view: 128
  }

  defstruct [
    :node_id,
    :node_class,
    :browse_name,
    :display_name,
    :description,
    :write_mask,
    :user_write_mask,
    :role_permissions,
    :user_role_permissions,
    access_restrictions: 0,
    # Node-class-specific attributes stored in a map
    attrs: %{}
  ]

  @doc "Create an Object node."
  def object(node_id, browse_name, opts \\ []) do
    %__MODULE__{
      node_id: node_id,
      node_class: :object,
      browse_name: browse_name,
      display_name: normalize_display_name(Keyword.get(opts, :display_name, elem_name(browse_name))),
      description: Keyword.get(opts, :description),
      write_mask: Keyword.get(opts, :write_mask, 0),
      user_write_mask: Keyword.get(opts, :user_write_mask, 0),
      role_permissions: Keyword.get(opts, :role_permissions),
      user_role_permissions: Keyword.get(opts, :user_role_permissions),
      access_restrictions: Keyword.get(opts, :access_restrictions, 0),
      attrs: %{
        event_notifier: Keyword.get(opts, :event_notifier, 0)
      }
    }
  end

  @doc "Create a Variable node."
  def variable(node_id, browse_name, opts \\ []) do
    %__MODULE__{
      node_id: node_id,
      node_class: :variable,
      browse_name: browse_name,
      display_name: normalize_display_name(Keyword.get(opts, :display_name, elem_name(browse_name))),
      description: Keyword.get(opts, :description),
      write_mask: Keyword.get(opts, :write_mask, 0),
      user_write_mask: Keyword.get(opts, :user_write_mask, 0),
      role_permissions: Keyword.get(opts, :role_permissions),
      user_role_permissions: Keyword.get(opts, :user_role_permissions),
      access_restrictions: Keyword.get(opts, :access_restrictions, 0),
      attrs: %{
        value: Keyword.get(opts, :value),
        data_type: Keyword.get(opts, :data_type, %NodeId{namespace: 0, type: :numeric, value: 24}),
        value_rank: Keyword.get(opts, :value_rank, -1),
        array_dimensions: Keyword.get(opts, :array_dimensions),
        access_level: Keyword.get(opts, :access_level, 1),
        user_access_level: Keyword.get(opts, :user_access_level, 1),
        access_level_ex: Keyword.get(opts, :access_level_ex),
        minimum_sampling_interval: Keyword.get(opts, :minimum_sampling_interval, 0.0),
        historizing: Keyword.get(opts, :historizing, false)
      }
    }
  end

  @doc "Create a Method node."
  def method(node_id, browse_name, opts \\ []) do
    %__MODULE__{
      node_id: node_id,
      node_class: :method,
      browse_name: browse_name,
      display_name: normalize_display_name(Keyword.get(opts, :display_name, elem_name(browse_name))),
      description: Keyword.get(opts, :description),
      write_mask: Keyword.get(opts, :write_mask, 0),
      user_write_mask: Keyword.get(opts, :user_write_mask, 0),
      role_permissions: Keyword.get(opts, :role_permissions),
      user_role_permissions: Keyword.get(opts, :user_role_permissions),
      access_restrictions: Keyword.get(opts, :access_restrictions, 0),
      attrs: %{
        executable: Keyword.get(opts, :executable, true),
        user_executable: Keyword.get(opts, :user_executable, true),
        input_arguments: Keyword.get(opts, :input_arguments),
        output_arguments: Keyword.get(opts, :output_arguments)
      }
    }
  end

  @doc "Create an ObjectType node."
  def object_type(node_id, browse_name, opts \\ []) do
    %__MODULE__{
      node_id: node_id,
      node_class: :object_type,
      browse_name: browse_name,
      display_name: normalize_display_name(Keyword.get(opts, :display_name, elem_name(browse_name))),
      description: Keyword.get(opts, :description),
      write_mask: Keyword.get(opts, :write_mask, 0),
      user_write_mask: Keyword.get(opts, :user_write_mask, 0),
      role_permissions: Keyword.get(opts, :role_permissions),
      user_role_permissions: Keyword.get(opts, :user_role_permissions),
      access_restrictions: Keyword.get(opts, :access_restrictions, 0),
      attrs: %{
        is_abstract: Keyword.get(opts, :is_abstract, false)
      }
    }
  end

  @doc "Create a VariableType node."
  def variable_type(node_id, browse_name, opts \\ []) do
    %__MODULE__{
      node_id: node_id,
      node_class: :variable_type,
      browse_name: browse_name,
      display_name: normalize_display_name(Keyword.get(opts, :display_name, elem_name(browse_name))),
      description: Keyword.get(opts, :description),
      write_mask: Keyword.get(opts, :write_mask, 0),
      user_write_mask: Keyword.get(opts, :user_write_mask, 0),
      role_permissions: Keyword.get(opts, :role_permissions),
      user_role_permissions: Keyword.get(opts, :user_role_permissions),
      access_restrictions: Keyword.get(opts, :access_restrictions, 0),
      attrs: %{
        value: Keyword.get(opts, :value),
        data_type: Keyword.get(opts, :data_type, %NodeId{namespace: 0, type: :numeric, value: 24}),
        value_rank: Keyword.get(opts, :value_rank, -1),
        array_dimensions: Keyword.get(opts, :array_dimensions),
        is_abstract: Keyword.get(opts, :is_abstract, false)
      }
    }
  end

  @doc "Create a ReferenceType node."
  def reference_type(node_id, browse_name, opts \\ []) do
    %__MODULE__{
      node_id: node_id,
      node_class: :reference_type,
      browse_name: browse_name,
      display_name: normalize_display_name(Keyword.get(opts, :display_name, elem_name(browse_name))),
      description: Keyword.get(opts, :description),
      write_mask: Keyword.get(opts, :write_mask, 0),
      user_write_mask: Keyword.get(opts, :user_write_mask, 0),
      role_permissions: Keyword.get(opts, :role_permissions),
      user_role_permissions: Keyword.get(opts, :user_role_permissions),
      access_restrictions: Keyword.get(opts, :access_restrictions, 0),
      attrs: %{
        is_abstract: Keyword.get(opts, :is_abstract, false),
        symmetric: Keyword.get(opts, :symmetric, false),
        inverse_name: Keyword.get(opts, :inverse_name)
      }
    }
  end

  @doc "Create a DataType node."
  def data_type(node_id, browse_name, opts \\ []) do
    %__MODULE__{
      node_id: node_id,
      node_class: :data_type,
      browse_name: browse_name,
      display_name: normalize_display_name(Keyword.get(opts, :display_name, elem_name(browse_name))),
      description: Keyword.get(opts, :description),
      write_mask: Keyword.get(opts, :write_mask, 0),
      user_write_mask: Keyword.get(opts, :user_write_mask, 0),
      role_permissions: Keyword.get(opts, :role_permissions),
      user_role_permissions: Keyword.get(opts, :user_role_permissions),
      access_restrictions: Keyword.get(opts, :access_restrictions, 0),
      attrs: %{
        is_abstract: Keyword.get(opts, :is_abstract, false),
        data_type_definition: Keyword.get(opts, :data_type_definition)
      }
    }
  end

  @doc "Create a View node."
  def view(node_id, browse_name, opts \\ []) do
    %__MODULE__{
      node_id: node_id,
      node_class: :view,
      browse_name: browse_name,
      display_name: normalize_display_name(Keyword.get(opts, :display_name, elem_name(browse_name))),
      description: Keyword.get(opts, :description),
      write_mask: Keyword.get(opts, :write_mask, 0),
      user_write_mask: Keyword.get(opts, :user_write_mask, 0),
      role_permissions: Keyword.get(opts, :role_permissions),
      user_role_permissions: Keyword.get(opts, :user_role_permissions),
      access_restrictions: Keyword.get(opts, :access_restrictions, 0),
      attrs: %{
        contains_no_loops: Keyword.get(opts, :contains_no_loops, false),
        event_notifier: Keyword.get(opts, :event_notifier, 0)
      }
    }
  end

  @doc "Get the integer node class value."
  def node_class_value(class) when is_atom(class), do: Map.fetch!(@node_classes, class)

  defp elem_name({_ns, name}) when is_binary(name), do: name
  defp elem_name(name) when is_binary(name), do: name

  # Normalize display_name to LocalizedText {locale, text} tuple
  defp normalize_display_name({locale, text}) when is_binary(text) or is_nil(text), do: {locale, text}
  defp normalize_display_name(text) when is_binary(text), do: {nil, text}
  defp normalize_display_name(nil), do: nil
end
