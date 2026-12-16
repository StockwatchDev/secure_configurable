# Security policy

## Reporting a vulnerability

Please do not report security problems through public issues, pull requests or discussions.

Use GitHub's private reporting instead: open the **Security** tab of this repository and choose
**Report a vulnerability**. Please include:

- a description of the problem and its impact,
- steps to reproduce it (a small configuration file and code snippet is ideal),
- the versions of `secure_configurable`, `secure` and `application-settings` you used,
- how you would like to be credited, if at all.

## What you can expect

This project is maintained by a small team, so the times below are targets, not guarantees.

- We acknowledge your report within 2 weeks.
- We keep you informed while we investigate and fix the problem.
- We aim to release a fix for a confirmed problem within 90 days.
- We coordinate disclosure with you. When the fix is released we publish a GitHub security advisory and credit you,
  unless you prefer not to be named. Please keep the problem confidential until then.
- We do not offer a bug bounty.

We will not take action against anyone who researches and reports a problem in good faith.

## Supported versions

Only the latest release receives security fixes. Fixes are not backported to older releases, so please upgrade.

## Scope

In scope are problems in the code of this package, for example:

- a configuration value that can inject or split an HTTP header,
- a configuration file that makes the application crash or misbehave in an unexpected way at startup,
- a configuration that silently turns off a header that was meant to be enabled.

Out of scope:

- Problems in [`secure`](https://github.com/TypeError/secure),
  [`application-settings`](https://github.com/StockwatchDev/application_settings) or other dependencies. Please
  report those to their maintainers.
- A weak but valid configuration. The package sends the headers you configure; it logs a warning when a section
  replaces a preset header with a weaker one, but choosing the headers is your responsibility.
