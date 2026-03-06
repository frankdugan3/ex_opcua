defmodule ExOpcua.Server.Services.ViewTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Server.Services.View
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  @root %NodeId{namespace: 0, type: :numeric, value: 84}
  @objects %NodeId{namespace: 0, type: :numeric, value: 85}
  @types %NodeId{namespace: 0, type: :numeric, value: 86}
  @server %NodeId{namespace: 0, type: :numeric, value: 2253}
  @organizes %NodeId{namespace: 0, type: :numeric, value: 35}
  @nonexistent %NodeId{namespace: 0, type: :numeric, value: 9999}

  setup do
    as = AddressSpace.new()

    AddressSpace.add_node(as, Node.object(@root, {0, "Root"}, display_name: "Root"))
    AddressSpace.add_node(as, Node.object(@objects, {0, "Objects"}, display_name: "Objects"))
    AddressSpace.add_node(as, Node.object(@types, {0, "Types"}, display_name: "Types"))
    AddressSpace.add_node(as, Node.object(@server, {0, "Server"}, display_name: "Server"))

    AddressSpace.add_reference(as, @root, @organizes, @objects)
    AddressSpace.add_reference(as, @root, @organizes, @types)
    AddressSpace.add_reference(as, @objects, @organizes, @server)

    context = %{address_space: as}

    %{as: as, context: context}
  end

  defp request_header do
    %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()}
  end

  defp browse_request(node_id, opts) do
    %G.BrowseRequest{
      request_header: request_header(),
      view: nil,
      requested_max_references_per_node: 0,
      nodes_to_browse: [
        %G.BrowseDescription{
          node_id: node_id,
          browse_direction: Keyword.get(opts, :direction, 0),
          reference_type_id: Keyword.get(opts, :reference_type_id, %NodeId{}),
          include_subtypes: Keyword.get(opts, :include_subtypes, true),
          node_class_mask: Keyword.get(opts, :node_class_mask, 0),
          result_mask: Keyword.get(opts, :result_mask, 63)
        }
      ]
    }
  end

  defp ref_node_values(refs) do
    Enum.map(refs, fn ref -> ref.node_id.node_id.value end)
    |> Enum.sort()
  end

  describe "browse/2" do
    test "browse forward from Root returns Objects and Types", %{context: context} do
      request = browse_request(@root, direction: 0)
      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [%G.BrowseResult{status_code: 0, references: refs}]} =
               response

      assert length(refs) == 2
      values = ref_node_values(refs)
      assert 85 in values
      assert 86 in values
      assert Enum.all?(refs, fn ref -> ref.is_forward == true end)
    end

    test "browse inverse from Objects returns Root", %{context: context} do
      request = browse_request(@objects, direction: 1)
      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [%G.BrowseResult{status_code: 0, references: refs}]} =
               response

      assert length(refs) == 1
      [ref] = refs
      assert ref.node_id.node_id.value == 84
      assert ref.is_forward == false
    end

    test "browse both directions from Objects returns Root and Server", %{context: context} do
      request = browse_request(@objects, direction: 2)
      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [%G.BrowseResult{status_code: 0, references: refs}]} =
               response

      assert length(refs) == 2
      values = ref_node_values(refs)
      assert 84 in values
      assert 2253 in values

      inverse_ref = Enum.find(refs, fn ref -> ref.node_id.node_id.value == 84 end)
      assert inverse_ref.is_forward == false

      forward_ref = Enum.find(refs, fn ref -> ref.node_id.node_id.value == 2253 end)
      assert forward_ref.is_forward == true
    end

    test "browse nonexistent node returns Bad_NodeIdUnknown", %{context: context} do
      request = browse_request(@nonexistent, direction: 0)
      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [%G.BrowseResult{status_code: 0x80340000}]} = response
    end

    test "SV20: requestedMaxReferencesPerNode limits results", %{context: context} do
      # Root has 2 forward references (Objects, Types). Limit to 1.
      request = %G.BrowseRequest{
        request_header: request_header(),
        view: nil,
        requested_max_references_per_node: 1,
        nodes_to_browse: [
          %G.BrowseDescription{
            node_id: @root,
            browse_direction: 0,
            reference_type_id: %NodeId{},
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: 63
          }
        ]
      }

      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [%G.BrowseResult{status_code: 0, references: refs}]} =
               response

      assert length(refs) == 1, "Should limit to 1 reference"
    end

    test "browse with node class mask filters results", %{context: context} do
      # node_class_mask = 1 means only :object nodes (bit 0)
      # All our nodes are objects, so all should pass
      request = browse_request(@root, direction: 0, node_class_mask: 1)
      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [%G.BrowseResult{status_code: 0, references: refs}]} =
               response

      assert length(refs) == 2

      # node_class_mask = 2 means only :variable nodes (bit 1)
      # None of our nodes are variables, so nothing should pass
      request = browse_request(@root, direction: 0, node_class_mask: 2)
      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [%G.BrowseResult{status_code: 0, references: refs}]} =
               response

      assert refs == []
    end
  end

  describe "SV21: BrowseNext with continuation points" do
    test "browse with max_refs returns continuation point when more results exist", %{
      context: context
    } do
      # Root has 2 forward references (Objects, Types). Limit to 1.
      request = %G.BrowseRequest{
        request_header: request_header(),
        view: nil,
        requested_max_references_per_node: 1,
        nodes_to_browse: [
          %G.BrowseDescription{
            node_id: @root,
            browse_direction: 0,
            reference_type_id: %NodeId{},
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: 63
          }
        ]
      }

      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [result]} = response
      assert result.status_code == 0
      assert length(result.references) == 1

      # Must return a continuation point when results were truncated
      assert result.continuation_point != nil,
             "Browse must return a continuation point when results are truncated"
    end

    test "browse_next returns remaining references from continuation point", %{context: context} do
      # First, browse with max_refs=1
      browse_req = %G.BrowseRequest{
        request_header: request_header(),
        view: nil,
        requested_max_references_per_node: 1,
        nodes_to_browse: [
          %G.BrowseDescription{
            node_id: @root,
            browse_direction: 0,
            reference_type_id: %NodeId{},
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: 63
          }
        ]
      }

      browse_resp = View.browse(browse_req, context)
      [browse_result] = browse_resp.results
      cp = browse_result.continuation_point
      assert cp != nil

      # Now use BrowseNext with the continuation point
      next_req = %G.BrowseNextRequest{
        request_header: request_header(),
        release_continuation_points: false,
        continuation_points: [cp]
      }

      next_resp = View.browse_next(next_req, context)

      assert %G.BrowseNextResponse{results: [next_result]} = next_resp
      assert next_result.status_code == 0
      assert is_list(next_result.references)

      assert next_result.references != [],
             "BrowseNext must return the remaining references"

      # Collect all node IDs from both batches
      first_ids = Enum.map(browse_result.references, & &1.node_id.node_id.value)
      next_ids = Enum.map(next_result.references, & &1.node_id.node_id.value)
      all_ids = Enum.sort(first_ids ++ next_ids)

      assert 85 in all_ids, "Objects node must appear in combined results"
      assert 86 in all_ids, "Types node must appear in combined results"
    end

    test "browse_next with release_continuation_points releases without returning data", %{
      context: context
    } do
      # Get a continuation point
      browse_req = %G.BrowseRequest{
        request_header: request_header(),
        view: nil,
        requested_max_references_per_node: 1,
        nodes_to_browse: [
          %G.BrowseDescription{
            node_id: @root,
            browse_direction: 0,
            reference_type_id: %NodeId{},
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: 63
          }
        ]
      }

      browse_resp = View.browse(browse_req, context)
      cp = hd(browse_resp.results).continuation_point
      assert cp != nil

      # Release it
      release_req = %G.BrowseNextRequest{
        request_header: request_header(),
        release_continuation_points: true,
        continuation_points: [cp]
      }

      release_resp = View.browse_next(release_req, context)
      assert %G.BrowseNextResponse{results: [result]} = release_resp
      assert result.status_code == 0
      assert result.references == nil or result.references == []
    end

    test "returns Bad_ContinuationPointInvalid for invalid continuation point", %{
      context: context
    } do
      request = %G.BrowseNextRequest{
        request_header: request_header(),
        release_continuation_points: false,
        continuation_points: [<<1, 2, 3>>]
      }

      response = View.browse_next(request, context)

      assert %G.BrowseNextResponse{
               results: [%G.BrowseResult{status_code: 0x804A0000}]
             } = response
    end
  end

  describe "AS9: Browse with ViewDescription" do
    test "returns Bad_ViewIdUnknown for non-existent view", %{context: context} do
      request = %G.BrowseRequest{
        request_header: request_header(),
        view: %G.ViewDescription{
          view_id: %NodeId{namespace: 0, type: :numeric, value: 99_999},
          timestamp: nil,
          view_version: 0
        },
        requested_max_references_per_node: 0,
        nodes_to_browse: [
          %G.BrowseDescription{
            node_id: @root,
            browse_direction: 0,
            reference_type_id: %NodeId{},
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: 63
          }
        ]
      }

      response = View.browse(request, context)

      # Bad_ViewIdUnknown = 0x80350000
      assert %G.BrowseResponse{} = response
      # The response should indicate the view is unknown
      [result] = response.results

      assert result.status_code == 0x80350000,
             "Must return Bad_ViewIdUnknown for non-existent view"
    end

    test "accepts nil/default view (no restriction)", %{context: context} do
      # nil view = default view = browse entire address space
      request = %G.BrowseRequest{
        request_header: request_header(),
        view: nil,
        requested_max_references_per_node: 0,
        nodes_to_browse: [
          %G.BrowseDescription{
            node_id: @root,
            browse_direction: 0,
            reference_type_id: %NodeId{},
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: 63
          }
        ]
      }

      response = View.browse(request, context)
      [result] = response.results
      assert result.status_code == 0, "nil view should be accepted"
      assert length(result.references) == 2
    end

    test "accepts view with zero node_id (default view)", %{context: context} do
      request = %G.BrowseRequest{
        request_header: request_header(),
        view: %G.ViewDescription{
          view_id: %NodeId{namespace: 0, type: :numeric, value: 0},
          timestamp: nil,
          view_version: 0
        },
        requested_max_references_per_node: 0,
        nodes_to_browse: [
          %G.BrowseDescription{
            node_id: @root,
            browse_direction: 0,
            reference_type_id: %NodeId{},
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: 63
          }
        ]
      }

      response = View.browse(request, context)
      [result] = response.results
      assert result.status_code == 0, "View with NodeId(0,0) should be treated as default"
    end
  end

  describe "translate_browse_paths/2" do
    test "resolves path from Root to Server via Objects", %{context: context} do
      request = %G.TranslateBrowsePathsToNodeIdsRequest{
        request_header: request_header(),
        browse_paths: [
          %G.BrowsePath{
            starting_node: @root,
            relative_path: %G.RelativePath{
              elements: [
                %G.RelativePathElement{
                  reference_type_id: @organizes,
                  is_inverse: false,
                  include_subtypes: true,
                  target_name: {0, "Objects"}
                },
                %G.RelativePathElement{
                  reference_type_id: @organizes,
                  is_inverse: false,
                  include_subtypes: true,
                  target_name: {0, "Server"}
                }
              ]
            }
          }
        ]
      }

      response = View.translate_browse_paths(request, context)

      assert %G.TranslateBrowsePathsToNodeIdsResponse{
               results: [%G.BrowsePathResult{status_code: 0, targets: [target]}]
             } = response

      assert %G.BrowsePathTarget{target_id: expanded} = target
      assert expanded.node_id.value == 2253
    end

    test "SV22: respects namespace index in browse path target names", %{as: as, context: context} do
      # Add a node in namespace 1 with the same name as "Objects" (ns=0)
      ns1_objects = %NodeId{namespace: 1, type: :numeric, value: 5000}
      AddressSpace.add_node(as, Node.object(ns1_objects, {1, "Objects"}, display_name: "Objects"))
      AddressSpace.add_reference(as, @root, @organizes, ns1_objects)

      # Path targeting ns=1 "Objects" should find the ns=1 node, not ns=0
      request = %G.TranslateBrowsePathsToNodeIdsRequest{
        request_header: request_header(),
        browse_paths: [
          %G.BrowsePath{
            starting_node: @root,
            relative_path: %G.RelativePath{
              elements: [
                %G.RelativePathElement{
                  reference_type_id: @organizes,
                  is_inverse: false,
                  include_subtypes: true,
                  target_name: {1, "Objects"}
                }
              ]
            }
          }
        ]
      }

      response = View.translate_browse_paths(request, context)

      assert %G.TranslateBrowsePathsToNodeIdsResponse{
               results: [%G.BrowsePathResult{status_code: 0, targets: targets}]
             } = response

      # Should only find the ns=1 node, not the ns=0 one
      target_values = Enum.map(targets, & &1.target_id.node_id.value)
      assert 5000 in target_values, "Should find ns=1 Objects node"
      refute 85 in target_values, "Should NOT find ns=0 Objects when searching ns=1"
    end

    test "returns Bad_NoMatch for unknown path", %{context: context} do
      request = %G.TranslateBrowsePathsToNodeIdsRequest{
        request_header: request_header(),
        browse_paths: [
          %G.BrowsePath{
            starting_node: @root,
            relative_path: %G.RelativePath{
              elements: [
                %G.RelativePathElement{
                  reference_type_id: @organizes,
                  is_inverse: false,
                  include_subtypes: true,
                  target_name: {0, "DoesNotExist"}
                }
              ]
            }
          }
        ]
      }

      response = View.translate_browse_paths(request, context)

      assert %G.TranslateBrowsePathsToNodeIdsResponse{
               results: [%G.BrowsePathResult{status_code: 0x806F0000, targets: nil}]
             } = response
    end
  end

  describe "SV23: browse resultMask" do
    test "result_mask=0 returns empty fields in ReferenceDescription", %{context: context} do
      # result_mask=0 means no optional fields
      request = browse_request(@root, direction: 0, result_mask: 0)
      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [%G.BrowseResult{status_code: 0, references: refs}]} =
               response

      assert length(refs) == 2

      # With result_mask=0, optional fields should be empty/default
      for ref <- refs do
        # BrowseName (bit 2) not requested
        assert ref.browse_name == {0, ""} or ref.browse_name == nil,
               "browse_name should be empty when not in result_mask"

        # DisplayName (bit 3) not requested
        assert ref.display_name == {nil, ""} or ref.display_name == nil,
               "display_name should be empty when not in result_mask"

        # NodeClass (bit 4) not requested
        assert ref.node_class == 0 or ref.node_class == nil,
               "node_class should be 0/nil when not in result_mask"

        # TypeDefinition (bit 5) not requested — should be null ExpandedNodeId
        assert ref.type_definition == nil or ref.type_definition.node_id.value == 0,
               "type_definition should be null when not in result_mask"
      end
    end

    test "result_mask with only BrowseName bit returns browse_name", %{context: context} do
      # result_mask bit 2 = BrowseName (0x04)
      request = browse_request(@root, direction: 0, result_mask: 0x04)
      response = View.browse(request, context)

      assert %G.BrowseResponse{results: [%G.BrowseResult{status_code: 0, references: refs}]} =
               response

      assert length(refs) == 2

      # BrowseName should be present
      browse_names = Enum.map(refs, fn ref -> ref.browse_name end) |> Enum.sort()
      assert {0, "Objects"} in browse_names or {0, "Types"} in browse_names

      # NodeClass should be empty (not in mask)
      for ref <- refs do
        assert ref.node_class == 0 or ref.node_class == nil
      end
    end
  end

  describe "register_nodes/2" do
    test "returns same node ids as pass-through", %{context: context} do
      nodes = [@root, @objects, @server]

      request = %G.RegisterNodesRequest{
        request_header: request_header(),
        nodes_to_register: nodes
      }

      response = View.register_nodes(request, context)

      assert %G.RegisterNodesResponse{registered_node_ids: ^nodes} = response
    end
  end

  describe "unregister_nodes/2" do
    test "returns success", %{context: context} do
      request = %G.UnregisterNodesRequest{
        request_header: request_header(),
        nodes_to_unregister: [@root, @objects]
      }

      response = View.unregister_nodes(request, context)

      assert %G.UnregisterNodesResponse{} = response
    end
  end
end
