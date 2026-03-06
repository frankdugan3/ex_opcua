defmodule ExOpcua.Types.Generated do
  @moduledoc """
  Parent module for all code-generated OPC UA types.

  At compile time, parses the OPC UA BSD schema and creates modules
  under this namespace for all StructuredTypes and EnumeratedTypes.
  """

  alias ExOpcua.Codegen.Generator

  {struct_modules, enum_modules} = Generator.generate_all()

  @struct_modules struct_modules
  @enum_modules enum_modules

  def struct_modules, do: @struct_modules
  def enum_modules, do: @enum_modules
end
