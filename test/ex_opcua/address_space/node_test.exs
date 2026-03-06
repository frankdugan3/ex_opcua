defmodule ExOpcua.AddressSpace.NodeTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Types.NodeId

  @test_id %NodeId{namespace: 0, type: :numeric, value: 1000}

  describe "AS6: DisplayName stored as LocalizedText (Part 3, Table 7)" do
    test "display_name defaults to LocalizedText tuple" do
      node = Node.object(@test_id, {0, "MyObject"})
      assert node.display_name == {nil, "MyObject"}
    end

    test "display_name option stores as LocalizedText tuple" do
      node = Node.object(@test_id, {0, "MyObject"}, display_name: {nil, "My Display"})
      assert node.display_name == {nil, "My Display"}
    end

    test "display_name with locale" do
      node = Node.object(@test_id, {0, "MyObject"}, display_name: {"en", "English Name"})
      assert node.display_name == {"en", "English Name"}
    end

    test "all node classes default display_name to LocalizedText" do
      for builder <- [
            &Node.object/3,
            &Node.variable/3,
            &Node.method/3,
            &Node.object_type/3,
            &Node.variable_type/3,
            &Node.reference_type/3,
            &Node.data_type/3,
            &Node.view/3
          ] do
        node = builder.(@test_id, {0, "Test"}, [])

        assert {nil, "Test"} == node.display_name,
               "#{node.node_class} must store display_name as LocalizedText"
      end
    end
  end

  describe "AS1: RolePermissions/AccessRestrictions (Part 3, Table 7)" do
    test "object node supports role_permissions option" do
      node = Node.object(@test_id, {0, "TestObj"}, role_permissions: [:browse, :read])
      assert node.role_permissions == [:browse, :read]
    end

    test "variable node supports role_permissions option" do
      node = Node.variable(@test_id, {0, "TestVar"}, role_permissions: [:read, :write])
      assert node.role_permissions == [:read, :write]
    end

    test "node supports user_role_permissions option" do
      node = Node.object(@test_id, {0, "TestObj"}, user_role_permissions: [:browse])
      assert node.user_role_permissions == [:browse]
    end

    test "node supports access_restrictions option" do
      node = Node.object(@test_id, {0, "TestObj"}, access_restrictions: 0x01)
      assert node.access_restrictions == 0x01
    end

    test "role_permissions defaults to nil" do
      node = Node.object(@test_id, {0, "TestObj"})
      assert node.role_permissions == nil
    end

    test "access_restrictions defaults to 0" do
      node = Node.object(@test_id, {0, "TestObj"})
      assert node.access_restrictions == 0
    end

    test "all node classes support role_permissions" do
      for builder <- [
            &Node.object/3,
            &Node.variable/3,
            &Node.method/3,
            &Node.object_type/3,
            &Node.variable_type/3,
            &Node.reference_type/3,
            &Node.data_type/3,
            &Node.view/3
          ] do
        node = builder.(@test_id, {0, "Test"}, role_permissions: [:browse])

        assert node.role_permissions == [:browse],
               "#{node.node_class} must support role_permissions"
      end
    end
  end
end
