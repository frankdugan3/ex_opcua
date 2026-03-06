defmodule ExOpcua.DataAccess.EngineeringUnits do
  @moduledoc """
  Common UNECE engineering unit definitions for OPC UA Data Access.

  Unit IDs follow the UNECE Recommendation N°20 codes encoded as
  4-byte ASCII values per the OPC UA specification.
  """

  alias ExOpcua.Types.Generated, as: G

  @opcfoundation_units_ns "http://www.opcfoundation.org/UA/units/un/cefact"

  @doc "Create a custom EUInformation with unit_id=0."
  def custom(display_name, description) do
    %G.EUInformation{
      namespace_uri: "",
      unit_id: 0,
      display_name: {nil, display_name},
      description: {nil, description}
    }
  end

  # --- Temperature ---

  def celsius do
    eu("CEL", 4_408_652, "°C", "degree Celsius")
  end

  def fahrenheit do
    eu("FAH", 4_604_232, "°F", "degree Fahrenheit")
  end

  def kelvin do
    eu("KEL", 4_932_428, "K", "kelvin")
  end

  # --- Pressure ---

  def pascal do
    eu("PAL", 5_259_596, "Pa", "pascal")
  end

  def kilopascal do
    eu("KPA", 4_932_940, "kPa", "kilopascal")
  end

  def bar do
    eu("BAR", 4_342_098, "bar", "bar")
  end

  def psi do
    eu("PS", 20_563, "psi", "pound-force per square inch")
  end

  # --- Flow ---

  def cubic_metre_per_hour do
    eu("MQH", 5_067_848, "m³/h", "cubic metre per hour")
  end

  def litre_per_minute do
    eu("L2", 19_506, "l/min", "litre per minute")
  end

  # --- Electrical ---

  def volt do
    eu("VLT", 5_655_636, "V", "volt")
  end

  def ampere do
    eu("AMP", 4_279_632, "A", "ampere")
  end

  def watt do
    eu("WTT", 5_723_220, "W", "watt")
  end

  def kilowatt do
    eu("KWT", 4_937_556, "kW", "kilowatt")
  end

  def kilowatt_hour do
    eu("KWH", 4_937_544, "kWh", "kilowatt hour")
  end

  def hertz do
    eu("HTZ", 4_740_954, "Hz", "hertz")
  end

  def ohm do
    eu("OHM", 5_197_901, "Ω", "ohm")
  end

  # --- Length ---

  def metre do
    eu("MTR", 5_067_858, "m", "metre")
  end

  def millimetre do
    eu("MMT", 5_066_068, "mm", "millimetre")
  end

  def centimetre do
    eu("CMT", 4_410_708, "cm", "centimetre")
  end

  def kilometre do
    eu("KMT", 4_934_484, "km", "kilometre")
  end

  # --- Mass ---

  def kilogram do
    eu("KGM", 4_932_941, "kg", "kilogram")
  end

  def gram do
    eu("GRM", 4_674_125, "g", "gram")
  end

  def tonne do
    eu("TNE", 5_525_829, "t", "tonne (metric ton)")
  end

  # --- Time ---

  def second do
    eu("SEC", 5_457_219, "s", "second")
  end

  def minute do
    eu("MIN", 5_062_990, "min", "minute")
  end

  def hour do
    eu("HUR", 4_740_946, "h", "hour")
  end

  # --- Ratio/Dimensionless ---

  def percent do
    eu("P1", 20_529, "%", "percent")
  end

  def parts_per_million do
    eu("59", 13_625, "ppm", "parts per million")
  end

  # --- Volume ---

  def litre do
    eu("LTR", 5_002_834, "l", "litre")
  end

  def cubic_metre do
    eu("MTQ", 5_067_857, "m³", "cubic metre")
  end

  # --- Speed ---

  def metre_per_second do
    eu("MTS", 5_067_859, "m/s", "metre per second")
  end

  def kilometre_per_hour do
    eu("KMH", 4_934_472, "km/h", "kilometre per hour")
  end

  # --- Helpers ---

  defp eu(code, unit_id, display, description) do
    _ = code

    %G.EUInformation{
      namespace_uri: @opcfoundation_units_ns,
      unit_id: unit_id,
      display_name: {nil, display},
      description: {nil, description}
    }
  end
end
