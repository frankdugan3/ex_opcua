import Config

if Mix.env() == :dev do
  config :git_ops,
    mix_project: Mix.Project.get!(),
    changelog_file: "CHANGELOG.md",
    repository_url: "https://github.com/frankdugan3/ex_opcua",
    types: [
      tidbit: [hidden?: true],
      important: [header: "Important Changes"]
    ],
    manage_mix_version?: true,
    manage_readme_version: ["README.md", "documentation/tutorials/get-started.md"],
    version_tag_prefix: "v"
end
