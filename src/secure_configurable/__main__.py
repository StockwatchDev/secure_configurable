"""Show the headers that a config file gives: 'python -m secure_configurable -c config.toml'."""

from secure_configurable.secure_application_config import print_headers_from_cli

if __name__ == "__main__":
    print_headers_from_cli()
