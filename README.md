# secure_configurable - version develop (to become 0.1.0) #

[![pypi](https://img.shields.io/pypi/v/secure_configurable.svg)](https://pypi.python.org/pypi/secure_configurable)
[![versions](https://img.shields.io/pypi/pyversions/secure_configurable.svg)](https://github.com/StockwatchDev/secure_configurable)
<!-- [![Build Status](https://github.com/StockwatchDev/secure_configurable/actions/workflows/merge_checks.yml/badge.svg?branch=develop)](https://github.com/StockwatchDev/secure_configurable/actions) -->
<!-- [![codecov](https://codecov.io/gh/StockwatchDev/secure_configurable/branch/develop/graph/badge.svg)](https://app.codecov.io/gh/StockwatchDev/secure_configurable) -->
[![Checked with mypy](http://www.mypy-lang.org/static/mypy_badge.svg)](http://mypy-lang.org/)
[![linting: pylint](https://img.shields.io/badge/linting-pylint-yellowgreen)](https://github.com/PyCQA/pylint)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Imports: isort](https://img.shields.io/badge/%20imports-isort-%231674b1?style=flat&labelColor=ef8336)](https://pycqa.github.io/isort/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Facilitates file-based configuration of the HTTP security headers of [`secure`](https://pypi.org/project/secure/),
through the use of an [`application_settings`](https://github.com/StockwatchDev/application_settings) ConfigSection.

## Installation ##

```console
python -m pip install secure_configurable
```

This installs `secure` 2.0.1 or newer (not 1.x, which has a different API) along with it.

## Usage ##

The headers start as those of a preset of `secure`: `basic`, `balanced` (the default) or `strict`. A section for a
header in your config file replaces that header of the preset, and with `enabled = false` it removes the header:

```toml
[secure_config]
preset = "balanced"

[secure_config.hsts]
max_age = 63072000

[secure_config.csp]
img_src = ["'self'", "data:"]
style_src = []  # an empty list leaves a directive out

[secure_config.permissions_policy]
enabled = false
```

### Without writing code ###

To see the headers that a config file gives, run:

```console
python -m secure_configurable -c config.toml
```

The same can be done from your own code with `secure_from_cli()`, which reads the `-c` option and returns a
`secure.Secure` object. If your application has no other settings, give that to the middleware of your web framework,
here FastAPI:

```python
from fastapi import FastAPI
from secure.middleware import SecureASGIMiddleware

from secure_configurable import secure_from_cli

app = FastAPI()
app.add_middleware(SecureASGIMiddleware, secure=secure_from_cli())
```

Run your application with `-c config.toml`, using a config file like the one above.

### With your own config class ###

If your application has more settings, add a `SecureConfigSection` to your config and give the result to the
middleware in the same way:

```python
from application_settings import ConfigBase, config_filepath_from_cli, dataclass
from fastapi import FastAPI
from secure.middleware import SecureASGIMiddleware

from secure_configurable import SecureConfigSection


@dataclass(frozen=True)
class ExampleConfig(ConfigBase):
    """Config for the application."""

    secure_config: SecureConfigSection = SecureConfigSection()


config_filepath_from_cli(ExampleConfig, load=True)

app = FastAPI()
app.add_middleware(SecureASGIMiddleware, secure=ExampleConfig.get().secure_config.as_secure())
```

Run your application with `-c config.toml`, using a config file like the one above. See the
[documentation](https://stockwatchdev.github.io/secure_configurable/develop/) for all options.

The `-c` option is read from the command line of your own program, so start the server from it, as the FastAPI example
does with `uvicorn.run(app)`, and run `python main.py -c config.toml`. The command `uvicorn main:app` does not accept
`-c`: the file is then looked for in the default location in your home folder, and without a file you get the headers
of the `balanced` preset, with a warning in the log. To use a file with that command, give the path in your code:
replace `config_filepath_from_cli(ExampleConfig, load=True)` by `ExampleConfig.set_filepath("config.toml", load=True)`,
or, without a config class of your own, call `SecureStandaloneConfig.set_filepath("config.toml", load=True)` and use
`SecureStandaloneConfig.get().secure_config.as_secure()` instead of `secure_from_cli()`.

## Security ##

To report a vulnerability, please read the
[security policy](https://github.com/StockwatchDev/secure_configurable/blob/develop/SECURITY.md).

## License ##

This project is licensed under the terms of the MIT license.
