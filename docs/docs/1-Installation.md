# Install the package #

`secure_configurable` is available for [pypi](https://pypi.org/project/secure_configurable/)
and can hence be installed with [pip](https://pypi.org/project/pip) or
[poetry](https://python-poetry.org). The package is not available on
[conda](https://docs.conda.io/en/latest/).

If you don't want to wait for a release and prefer to try the develop version, then you
can install from our repo.

=== "Windows"
    ```python
    # From pypi with pip:
    py -m pip install -U secure_configurable

    # From pypi with poetry:
    poetry add secure_configurable

    # From the repo with pip:
    py -m pip install "secure_configurable @ git+https://github.com/StockwatchDev/secure_configurable@develop"

    # From the repo with poetry:
    poetry add git+https://github.com/StockwatchDev/secure_configurable#develop
    ```

=== "Linux"
    ```python
    # From pypi with pip:
    python -m pip install -U secure_configurable

    # From pypi with poetry:
    poetry add secure_configurable

    # From the repo with pip:
    python -m pip install "secure_configurable @ git+https://github.com/StockwatchDev/secure_configurable@develop"

    # From the repo with poetry:
    poetry add git+https://github.com/StockwatchDev/secure_configurable#develop
    ```

We have direct dependencies on the following package(s):

- [secure](https://pypi.org/project/secure/), version 2.0.1 or newer. Version 1.x of `secure` has a different API and
  is not supported.
- [application_settings](https://pypi.org/project/application_settings/)
- [pydantic](https://pypi.org/project/pydantic/)

The web framework that you apply the headers in is not a dependency. `secure` has middleware for ASGI and WSGI
applications, such as FastAPI, Starlette, Flask and Django, which you install yourself.
