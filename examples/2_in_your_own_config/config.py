"""File containing the config and setup of the example."""

from application_settings import ConfigBase, ConfigSectionBase, config_filepath_from_cli, dataclass

from secure_configurable import SecureConfigSection


@dataclass(frozen=True)
class MyAppConfigSection(ConfigSectionBase):
    """The settings of the application itself; here just a placeholder."""

    name: str = "my app"


@dataclass(frozen=True)
class ExampleConfig(ConfigBase):
    """Config of an application that has settings of its own, next to the headers of secure."""

    my_app: MyAppConfigSection = MyAppConfigSection()
    secure_config: SecureConfigSection = SecureConfigSection()


# Load config.
config_filepath_from_cli(ExampleConfig, load=True)
