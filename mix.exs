defmodule ExOpcua.MixProject do
  use Mix.Project

  def project do
    [
      app: :ex_opcua,
      version: "0.1.0",
      elixir: "~> 1.19",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      elixirc_options: [no_warn_undefined: [:xmerl_scan, :xmerl_xpath, :public_key, :crypto]]
    ]
  end

  def cli do
    [
      # quokka:sort
      preferred_envs: [
        "deps.audit": :test,
        "test.watch": :test,
        check: :test,
        credo: :test,
        dialyzer: :test,
        doctor: :test,
        licensir: :test
      ]
    ]
  end

  def application do
    [
      extra_applications: [:logger, :xmerl, :public_key, :crypto]
    ]
  end

  defp deps do
    # Dev tooling
    [
      {:git_ops, ">= 0.0.0", only: [:dev, :test], runtime: false},
      {:quokka, ">= 0.0.0", only: [:dev, :test], runtime: false},
      {:credo, ">= 0.0.0", only: [:dev, :test], runtime: false},
      {:ex_doc, ">= 0.0.0", only: :dev, runtime: false},
      {:dialyxir, ">= 0.0.0", only: :test, runtime: false},
      {:doctor, ">= 0.0.0", only: :test, runtime: false},
      {:ex_check, ">= 0.0.0", only: :test, runtime: false},
      {:licensir, ">= 0.0.0", only: :test, runtime: false},
      {:mix_audit, ">= 0.0.0", only: :test, runtime: false},
      # Core dependencies
      {:thousand_island, "~> 1.0"},
      {:stream_data, "~> 1.0", only: [:test, :dev]}
    ]
  end
end
