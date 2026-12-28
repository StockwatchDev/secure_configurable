"""Module that defines a Config for an application that uses secure-configurable and no other application settings"""

import logging
from argparse import ArgumentParser
from difflib import get_close_matches

from application_settings import ConfigBase, attributes_doc, config_filepath_from_cli, dataclass
from secure import Secure

from secure_configurable.config import SecureConfigSection


@attributes_doc
@dataclass(frozen=True)
class SecureStandaloneConfig(ConfigBase):
    """Utility config class for applications that only use secure-configurable and no other application-settings"""

    secure_config: SecureConfigSection = SecureConfigSection()
    """The secure configuration section."""


def secure_from_cli() -> Secure:
    """Create the Secure object for the config file that is passed on the command line with '-c'.
    Without '-c', the default config is used, which gives the headers of the 'balanced' preset."""
    # no --help: that is for the parser of the application that calls this
    return _secure_from_cli(add_help=False)


def _secure_from_cli(add_help: bool) -> Secure:
    # a parser of our own: the default one of application_settings is shared, so '-c' can be added to it only once
    # without abbreviations, so that e.g. --config of the application is not read as --config_filepath
    parser = ArgumentParser(
        description="Show the security headers of a config file", add_help=add_help, allow_abbrev=False
    )
    config_filepath_from_cli(SecureStandaloneConfig, parser=parser, load=True)
    filepath = SecureStandaloneConfig.filepath()
    # a file that is not found is fine if it is the default location, but if it was asked for, then loading it silently
    # gives the default headers, which may differ from what was meant
    if filepath is not None and filepath != SecureStandaloneConfig.default_filepath() and not filepath.is_file():
        raise FileNotFoundError(f"config file not found: {filepath}")
    # application_settings only logs this and uses the defaults; it does not export its enum of formats, but the type
    # of the default format is that enum
    suffixes = [f".{file_format.value}" for file_format in type(SecureStandaloneConfig.default_file_format())]
    if filepath is not None and filepath.suffix.lower() not in suffixes:
        raise ValueError(f"the config file must be a {' or '.join(suffixes)} file: {filepath}")
    return SecureStandaloneConfig.get().secure_config.as_secure()


class _UnknownParameters(logging.Handler):
    """Collects the unknown names that concern this package, from the warnings of application_settings. Its strict mode
    cannot be used for this: it also refuses the tables that an application has for itself."""

    def __init__(self) -> None:
        super().__init__()
        self.names: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        # the message is 'Unknown parameter <dotted path>.'
        if (message := record.getMessage()).startswith("Unknown parameter "):
            name = message.removeprefix("Unknown parameter ").removesuffix(".")
            table = name.split(".")[0]
            # a close match is a misspelled [secure_config]; other tables belong to the application
            if get_close_matches(table.lower(), ["secure_config"], cutoff=0.9):
                self.names.append(name)


def print_headers_from_cli() -> None:
    """Print the headers that the config file that is passed on the command line with '-c' makes secure set."""
    # application_settings has a NullHandler, so without this its warnings are lost
    logging.basicConfig(format="%(levelname)s: %(message)s")
    unknown = _UnknownParameters()
    settings_logger = logging.getLogger("application_settings._private.unknown_parameters")
    settings_logger.addHandler(unknown)
    try:
        secure = _secure_from_cli(add_help=True)
        if unknown.names:
            raise ValueError(f"unknown parameter(s): {', '.join(unknown.names)}")
    # a message is more useful here than a traceback; ValueError includes pydantic's ValidationError
    except (ValueError, OSError) as error:
        raise SystemExit(f"invalid configuration: {error}") from error
    finally:
        settings_logger.removeHandler(unknown)
    print(secure)
