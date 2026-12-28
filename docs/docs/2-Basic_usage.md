# Basic usage #

The `secure_configurable` package makes the HTTP security headers of [`secure`](https://pypi.org/project/secure/)
configurable in a file. This guide explains how to use it in your Python application. The examples in the
[repo](https://github.com/StockwatchDev/secure_configurable/tree/develop/examples) are complete and are run by its
tests.

## How the headers are determined ##

1. The headers start as those of a **preset** of `secure`: `balanced` (the default), `basic` (compatible with Helmet)
   or `strict` (tighter and more isolated). To see what a preset sets, run
   `python -m secure_configurable -c config.toml` with `preset = "..."` in the file; without a file, you get the
   `balanced` preset.
2. A **section** for a header that is present in the config file **replaces** that header of the preset as a whole. It
   is not merged with it: you get the defaults of the section, not the values of the preset, for what you do not set.
   The defaults of a section are documented in [Configuration options](3-Configuration.md). Take care with this: a
   section for a header of the `strict` preset, for instance, can give a weaker header than the preset has.
   [Contents of the presets](3-Configuration.md#contents-of-the-presets) lists what each preset sets, and
   `python -m secure_configurable -c config.toml` shows the result for your file, so check that after every change.
3. A section with `enabled = false` **removes** the header from the preset.
4. Headers that you do not mention stay as they are in the preset.
5. `custom_headers` adds other headers, or replaces a header of the preset with the same name. Do not use it for a
   header that has a section.
!!! note
    Headers that are not in the preset, such as `Cache-Control` for the `balanced` preset, are added by a section for
    them.

## Setting up configuration ##

### Without writing code ###

If you only need the headers, you need no configuration module of your own. Create a configuration file as described
[below](#configuration-file) and run:

```console
python -m secure_configurable -c config.toml
```

This shows the headers that the file gives, and an error message if the file is invalid or not found, or has an
unknown name in `[secure_config]`. With `strict_mode = true` in the file, it also refuses the tables that your
application has for itself. From your own
code, `secure_from_cli()` reads the file given with `-c` and returns the `secure.Secure` object. Both use the config
class `SecureStandaloneConfig`, in which the options are in the table `[secure_config]`.

The rest of this page is for applications that define their own config class, for instance because they have more
settings.

### Configuration module ###

Define a module to load and manage the configuration of your application. For example, `config.py`:

```python
from application_settings import ConfigBase, config_filepath_from_cli, dataclass

from secure_configurable import SecureConfigSection


@dataclass(frozen=True)
class ExampleConfig(ConfigBase):
    """Config for the application."""

    secure_config: SecureConfigSection = SecureConfigSection()


# Load config.
config_filepath_from_cli(ExampleConfig, load=True)
```

This module uses `application_settings` to load the configuration from file. Every section in the file is a table
within `secure_config`; if you name the field differently, the names of the tables change accordingly.

### Configuration file ###

Create a `config.toml` file. Everything is optional; here is an example:

```toml
[secure_config]
preset = "balanced"

# replaces the Strict-Transport-Security header of the preset
[secure_config.hsts]
max_age = 63072000
preload = true

# replaces the Content-Security-Policy header of the preset; what is not set here keeps the default of the section
[secure_config.csp]
img_src = ["'self'", "data:"]
script_src = ["'self'", "https://cdn.example.com"]
style_src = []  # an empty list leaves a directive out
report_to = "csp-group"

[secure_config.reporting_endpoints.endpoints]
csp-group = "https://example.com/csp-reports"

# removes the Permissions-Policy header of the preset
[secure_config.permissions_policy]
enabled = false
```

## Using the configured headers ##

The method `as_secure()` creates a `secure.Secure` object with the configured headers. Give that to a middleware or a
response hook of your web framework, for instance in FastAPI:

```python
from config import ExampleConfig
from fastapi import FastAPI
from secure.middleware import SecureASGIMiddleware

app = FastAPI()
app.add_middleware(SecureASGIMiddleware, secure=ExampleConfig.get().secure_config.as_secure())
```

See the [documentation of secure](https://pypi.org/project/secure/) for the other frameworks. In the `examples` folder
of the repo, there is a [complete FastAPI
example](https://github.com/StockwatchDev/secure_configurable/tree/develop/examples/3_fastapi). Note that, before
`as_secure()` is called, the config must have been loaded, which is done by the module `config`.

The `-c` option is read from the command line of your own program, so start the server from it, as the FastAPI example
does with `uvicorn.run(app)`, and run `python main.py -c config.toml`. The command `uvicorn main:app` does not accept
`-c`: the file is then looked for in the default location in your home folder, and without a file you get the headers
of the `balanced` preset, with a warning in the log. To use a file with that command, give the path in your code:
replace `config_filepath_from_cli(ExampleConfig, load=True)` by `ExampleConfig.set_filepath("config.toml", load=True)`,
or, without a config class of your own, call `SecureStandaloneConfig.set_filepath("config.toml", load=True)` and use
`SecureStandaloneConfig.get().secure_config.as_secure()` instead of `secure_from_cli()`.

## Good to know ##

### Misspelled parameters ###

If you misspell a parameter in the config file, for instance `max_agee` instead of `max_age`, then you get the default
of the parameter, which for a security header may be weaker than what you intended. Such a parameter is logged as a
warning, and refused if you set `strict_mode = true` in the table `[application_config]`; we recommend doing that.
Strict mode also logs a warning for every parameter that you leave out, so look for the
[warnings about weaker headers](#warning-about-weaker-headers) among those.

### Warning about weaker headers ###

Because a section replaces the header of the preset as a whole, it can give a weaker header than the preset, for what
you did not set. When the config is loaded, a warning is logged (by the logger `secure_configurable.config`) for each
header that is weaker than the same header of the preset, with what is weaker, for instance
`X-Frame-Options is weaker than in the preset 'strict': 'SAMEORIGIN' instead of 'DENY'`. This is checked for the
content security policy (a source that the preset does not allow, a directive that is no longer set, a policy that
only reports), Strict-Transport-Security, Permissions-Policy, Referrer-Policy, X-Frame-Options and the Cross-Origin
policies. A header that you remove with `enabled = false` gives no warning. A weaker value that you chose on purpose,
such as an extra source for `img_src`, is also reported; filter the logger if you do not want to see that.

### What is checked when loading ###

`secure` does not check all values, and some versions of it accept values that would let a header break out of its
place in the response. Therefore, the following is refused when the config is loaded, with a message that names the
parameter:

- A policy or a name that is not one of the possibilities, such as a typo in the policy of `referrer_policy`.
- Values of `custom_headers` with control characters, such as line breaks, or characters that are not latin-1; names
  that are no header names.
- In the content security policy: keywords without single quotes, such as `self` instead of `"'self'"`, because
  browsers read them as a host name; a `'none'` combined with other sources; a nonce, because it has to be new for
  every response and hence cannot be set in a file; values with whitespace, `,` or `;`, or characters that are not
  ASCII (write an international domain name in punycode).
- A header that would be empty, for instance a `csp` with all directives left out, because `secure` would then silently
  use its own default. Use `enabled = false` to leave the header out.
- A `preload` of HSTS without `include_subdomains` or with a `max_age` below one year.
- A `report_to` of the content security policy that is not a group in `reporting_endpoints`, because the reports
  would go nowhere.
- A header that is set by a section and by `custom_headers`.

### Content security policy ###

Nonces are the recommended way to allow inline scripts without `'unsafe-inline'`, but a nonce has to be generated for
every response, so it cannot be in a config file. If you need them, build that header per response with the builders of
`secure`, and leave it out of the config with `enabled = false`.

The `report_to` of the content security policy names a group, which browsers look up in the `Reporting-Endpoints`
header. Define the group in the section `reporting_endpoints`, as in the example above. The older `report_uri` works
without, and is still the only option for some browsers.

### Permissions policy ###

The features are free names, because browsers add new ones regularly. If a name is not known to the installed version
of `secure`, then a warning is logged, as it may be misspelled; browsers ignore features that they do not know.

### The Server header ###

The `balanced` and `strict` presets set an empty `Server` header, to hide the name of the server. Some servers add
their own, for instance `uvicorn`, which then results in something like `Server: uvicorn,`. Switch off the server
header of your server: for `uvicorn`, that is `server_header = false` in the section `http` of
[uvicorn_configurable](https://github.com/StockwatchDev/uvicorn_configurable), or `--no-server-header` on its command
line.

### HSTS ###

The `Strict-Transport-Security` header makes browsers refuse plain HTTP for the time of `max_age`; browsers ignore it
over HTTP. Test with a short `max_age` first, and be careful with `preload`: removal from the preload lists of browsers
takes months.

### Using secure's allowlist ###

If you call `allowlist_headers()` on the result of `as_secure()`, then `Reporting-Endpoints` and the headers that you
have in `custom_headers` have to be added to the allowed headers, otherwise `secure` raises an error. `as_secure()`
itself does not apply an allowlist.
