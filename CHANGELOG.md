# Changelog #

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0.dev0] - Unreleased ##

### Added 0.1.0 ###

- A `SecureConfigSection` for [secure](https://pypi.org/project/secure/) 2.x: a preset (`basic`, `balanced` or
  `strict`) of which headers can be replaced or removed by sections in a config file, and custom headers can be added.
- Sections for the headers Content-Security-Policy, Strict-Transport-Security, Permissions-Policy, Referrer-Policy,
  X-Frame-Options, X-Content-Type-Options, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy,
  Cross-Origin-Embedder-Policy, Cache-Control and Reporting-Endpoints.
- Values are validated when the config is loaded, also where `secure` does not.
- Show the headers of a config file with `python -m secure_configurable -c config.toml`, or get the `Secure` object
  with `secure_from_cli()`. Both use the new `SecureStandaloneConfig`.
- A warning is logged when a section makes a header weaker than that of the preset.
- Examples, and documentation with a generated overview of all options.
