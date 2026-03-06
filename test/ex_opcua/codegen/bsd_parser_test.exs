defmodule ExOpcua.Codegen.BsdParserTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Codegen.BsdParser

  @bsd_path Path.join([__DIR__, "..", "..", "..", "priv", "schemas", "Opc.Ua.Types.bsd"])

  describe "parse/1" do
    test "parses the BSD file without errors" do
      {structured, enums} = BsdParser.parse(@bsd_path)
      assert is_list(structured)
      assert is_list(enums)
      assert length(structured) > 200
      assert length(enums) > 50
    end

    test "finds ReadRequest with correct fields" do
      {structured, _enums} = BsdParser.parse(@bsd_path)

      read_req = Enum.find(structured, &(&1.name == "ReadRequest"))
      assert read_req != nil
      assert read_req.base_type == "ua:ExtensionObject"

      field_names = Enum.map(read_req.fields, & &1.name)
      assert "RequestHeader" in field_names
      assert "MaxAge" in field_names
      assert "TimestampsToReturn" in field_names
      assert "NodesToRead" in field_names

      # NodesToRead should be marked as array, NoOfNodesToRead should be removed
      nodes_field = Enum.find(read_req.fields, &(&1.name == "NodesToRead"))
      assert nodes_field.is_array == true
      refute "NoOfNodesToRead" in field_names
    end

    test "finds ReadResponse" do
      {structured, _enums} = BsdParser.parse(@bsd_path)

      read_resp = Enum.find(structured, &(&1.name == "ReadResponse"))
      assert read_resp != nil

      field_names = Enum.map(read_resp.fields, & &1.name)
      assert "ResponseHeader" in field_names
      assert "Results" in field_names
      assert "DiagnosticInfos" in field_names
    end

    test "finds RequestHeader with correct fields" do
      {structured, _enums} = BsdParser.parse(@bsd_path)

      header = Enum.find(structured, &(&1.name == "RequestHeader"))
      assert header != nil

      field_names = Enum.map(header.fields, & &1.name)
      assert "AuthenticationToken" in field_names
      assert "Timestamp" in field_names
      assert "RequestHandle" in field_names
    end

    test "finds TimestampsToReturn enumeration" do
      {_structured, enums} = BsdParser.parse(@bsd_path)

      ts_enum = Enum.find(enums, &(&1.name == "TimestampsToReturn"))
      assert ts_enum != nil
      assert {"Source", 0} in ts_enum.values
      assert {"Server", 1} in ts_enum.values
      assert {"Both", 2} in ts_enum.values
    end

    test "skips built-in types" do
      {structured, _enums} = BsdParser.parse(@bsd_path)

      names = MapSet.new(Enum.map(structured, & &1.name))
      refute "NodeId" in names
      refute "ExpandedNodeId" in names
      refute "DiagnosticInfo" in names
      refute "QualifiedName" in names
      refute "LocalizedText" in names
      refute "DataValue" in names
      refute "ExtensionObject" in names
      refute "Variant" in names
    end

    test "fields have correct type info" do
      {structured, _enums} = BsdParser.parse(@bsd_path)

      header = Enum.find(structured, &(&1.name == "RequestHeader"))
      ts_field = Enum.find(header.fields, &(&1.name == "Timestamp"))
      assert ts_field.type_name == "opc:DateTime"
      assert ts_field.is_array == false

      token_field = Enum.find(header.fields, &(&1.name == "AuthenticationToken"))
      assert token_field.type_name == "ua:NodeId"
    end
  end
end
