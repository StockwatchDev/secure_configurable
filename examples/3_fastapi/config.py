"""File containing the config and setup of the example."""

from application_settings import ConfigBase, config_filepath_from_cli, dataclass

from secure_configurable import SecureConfigSection


@dataclass(frozen=True)
class ExampleConfig(ConfigBase):
    """Config for the FastAPI example."""

    secure_config: SecureConfigSection = SecureConfigSection()


# Load config.
config_filepath_from_cli(ExampleConfig, load=True)
