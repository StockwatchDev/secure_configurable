# Configuration Options #

This document provides a tabular overview of the configuration options available in the `secure_configurable` module.
The tables are generated from the code. For what the headers mean, see the
[documentation of `secure`](https://pypi.org/project/secure/) and the
[MDN Web Docs](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers).

How the headers of the preset and the sections combine is described in [Basic
usage](2-Basic_usage.md#how-the-headers-are-determined).
In short: a section that is present replaces the header of the preset as a whole, with the defaults that are listed
here, and `enabled = false` removes the header. A section that is not present leaves the header as it is in the preset.

The examples assume that your config class has a field `secure_config: SecureConfigSection`. Every section below is
then a TOML table within `secure_config`; if you name the field differently, the table names change accordingly.

Values outside the listed options, negative numbers where they have no meaning and combinations that do not work, such
as `preload` without `include_subdomains`, are rejected with a `ValidationError` when the configuration is loaded, see
[Basic usage](2-Basic_usage.md#what-is-checked-when-loading).

TOML has no value for "nothing", so a list that is empty means that the directive is not set, which for the content
security policy is also the way to remove one of its defaults. A negative number means "not set" in `cache_control`.

<!-- BEGIN GENERATED OPTIONS (helperscripts/generate_configuration_page.py) -->

## Contents of the presets ##

The headers that each preset of `secure` sets; `-` means that the preset does not set the
header. A section for a header **replaces** the header of the preset as a whole: what you do not set in the
section gets the default of the section, as listed below, and not the value of the preset. Compare with this
page, and check the result for your file with `python -m secure_configurable -c config.toml`.

| **Header** | **basic** | **balanced** | **strict** |
| --- | --- | --- | --- |
| Cache-Control | - | - | `no-store, max-age=0` |
| Cross-Origin-Embedder-Policy | - | - | `require-corp` |
| Cross-Origin-Opener-Policy | `same-origin` | `same-origin` | `same-origin` |
| Cross-Origin-Resource-Policy | `same-origin` | `same-origin` | - |
| Origin-Agent-Cluster | `?1` | - | - |
| Permissions-Policy | - | `geolocation=(), microphone=(), camera=()` | `geolocation=(), microphone=(), camera=()` |
| Referrer-Policy | `no-referrer` | `strict-origin-when-cross-origin` | `no-referrer` |
| Server | - | *empty* | *empty* |
| Strict-Transport-Security | `max-age=31536000; includeSubDomains` | `max-age=31536000; includeSubDomains` | `max-age=63072000; includeSubDomains` |
| X-Content-Type-Options | `nosniff` | `nosniff` | `nosniff` |
| X-DNS-Prefetch-Control | `off` | - | - |
| X-Download-Options | `noopen` | - | - |
| X-Frame-Options | `SAMEORIGIN` | `SAMEORIGIN` | `DENY` |
| X-Permitted-Cross-Domain-Policies | `none` | - | - |
| X-XSS-Protection | `0` | - | - |

The Content-Security-Policy of the presets, with one directive per line:

**basic**

```text
default-src 'self';
base-uri 'self';
font-src 'self' https: data:;
form-action 'self';
frame-ancestors 'self';
img-src 'self' data:;
object-src 'none';
script-src 'self';
script-src-attr 'none';
style-src 'self' https: 'unsafe-inline';
upgrade-insecure-requests
```

**balanced**

```text
default-src 'self';
base-uri 'self';
font-src 'self' https: data:;
form-action 'self';
frame-ancestors 'self';
img-src 'self' data:;
object-src 'none';
script-src 'self';
script-src-attr 'none';
style-src 'self' https: 'unsafe-inline';
upgrade-insecure-requests
```

**strict**

```text
default-src 'self';
script-src 'self';
style-src 'self';
object-src 'none';
base-uri 'none';
frame-ancestors 'none'
```

## Secure ##

TOML table: `[secure_config]`

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| preset | "basic" \| "balanced" \| "strict" | `"balanced"` | The starting point: the headers of this preset of secure. 'balanced' is a practical default for many applications, 'basic' is compatible with Helmet and 'strict' is tighter and more isolated. |
| custom_headers | table of str = str | `{}` | Other headers to set, as name = value. A header of the preset with the same name is replaced. For a header that has a section, use that section. |

## Content-Security-Policy ##

TOML table: `[secure_config.csp]`

Each directive that lists sources is a list of strings; an empty list leaves the directive out. Write keywords between
single quotes inside the double quotes of the string, e.g. "'self'". Sources are host names, schemes (like "https:" or
"data:"), keywords or hashes (like "'sha256-...'"). A nonce cannot be configured, because it has to be new for every
response.

The defaults are the default policy of secure: they allow resources from the same origin only and no plugins. A
directive that you do not set keeps its default. If a directive is not set at all, the browser falls back on
default-src for it, where that applies. See https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP and
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html.

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| default_src | list[str] | `["'self'"]` | Fallback for the fetch directives that are not set. |
| script_src | list[str] | `["'self'"]` | Sources of JavaScript and WebAssembly. |
| style_src | list[str] | `["'self'"]` | Sources of stylesheets. |
| object_src | list[str] | `["'none'"]` | Sources of plugins such as &lt;object&gt; and &lt;embed&gt;. |
| base_uri | list[str] | `["'self'"]` | Sources for the URL of the &lt;base&gt; element. |
| frame_ancestors | list[str] | `["'self'"]` | Sources that are allowed to embed the page in a frame. |
| form_action | list[str] | `["'self'"]` | Sources that forms may be submitted to. |
| child_src | list[str] | `[]` | Sources of web workers and nested browsing contexts. |
| connect_src | list[str] | `[]` | Sources that scripts may connect to, with e.g. fetch, XHR or WebSocket. |
| font_src | list[str] | `[]` | Sources of fonts. |
| frame_src | list[str] | `[]` | Sources of frames and iframes. |
| img_src | list[str] | `[]` | Sources of images and favicons. |
| manifest_src | list[str] | `[]` | Sources of application manifests. |
| media_src | list[str] | `[]` | Sources of audio, video and tracks. |
| script_src_attr | list[str] | `[]` | Sources of inline event handlers; use ["'none'"] to forbid them. |
| script_src_elem | list[str] | `[]` | Sources of &lt;script&gt; elements. |
| style_src_attr | list[str] | `[]` | Sources of inline styles on elements. |
| style_src_elem | list[str] | `[]` | Sources of &lt;style&gt; and stylesheet &lt;link&gt; elements. |
| worker_src | list[str] | `[]` | Sources of Worker, SharedWorker and ServiceWorker scripts. |
| upgrade_insecure_requests | bool | `false` | Whether or not browsers upgrade requests for http URLs to https. |
| report_uri | list[str] | `[]` | URLs to send violation reports to. Deprecated, but it is still the only way for browsers that do not support report_to. Browsers that support report_to ignore this. |
| report_to | str | `""` | Name of the reporting endpoint group to send violation reports to; the group itself has to be defined with a Reporting-Endpoints header, see ReportingEndpointsConfigSection. |
| report_only | bool | `false` | Whether or not to only report violations and not enforce the policy, by using the header Content-Security-Policy-Report-Only. |

## Strict-Transport-Security ##

TOML table: `[secure_config.hsts]`

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| max_age | int | `31536000` | Time in seconds that browsers must remember to access the site via HTTPS only; 0 makes browsers forget. |
| include_subdomains | bool | `true` | Whether or not this rule applies to all subdomains as well. |
| preload | bool | `false` | Whether or not to allow inclusion in the browsers' preload lists; requires include_subdomains = true and a max_age of at least 1 year. Submit the domain at https://hstspreload.org/ too. |

## Permissions-Policy ##

TOML table: `[secure_config.permissions_policy]`

ConfigSection for the Permissions-Policy header, which restricts the browser features that the page and the frames in
it may use. See https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy for the features
that browsers know.

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| features | table of str = list[str] | `{ geolocation = [], microphone = [], camera = [] }` | The features to restrict, each with the list of origins that may use it: [] for no one, ["self"] for the origin of the page, ["*"] for everyone and origins like "https://example.com" for those origins; "src" is also possible, in the allow attribute of an iframe. Features that you do not list are not restricted by this header. Setting this replaces the default as a whole. |

## Referrer-Policy ##

TOML table: `[secure_config.referrer_policy]`

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| policy | "no-referrer" \| "no-referrer-when-downgrade" \| "origin" \| "origin-when-cross-origin" \| "same-origin" \| "strict-origin" \| "strict-origin-when-cross-origin" \| "unsafe-url" | `"strict-origin-when-cross-origin"` | How much referrer information is sent along with requests. |

## X-Frame-Options ##

TOML table: `[secure_config.x_frame_options]`

ConfigSection for the X-Frame-Options header. For a more flexible alternative, use the frame_ancestors directive of the
Content-Security-Policy.

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| policy | "DENY" \| "SAMEORIGIN" | `"SAMEORIGIN"` | Whether the page may be shown in a frame never ('DENY') or only on pages of the same origin ('SAMEORIGIN'). |

## X-Content-Type-Options ##

TOML table: `[secure_config.x_content_type_options]`

ConfigSection for the X-Content-Type-Options header, which prevents browsers from guessing the content type of a
response. The only value is 'nosniff', so the only option is to enable or disable the header.

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |

## Cross-Origin-Opener-Policy ##

TOML table: `[secure_config.cross_origin_opener_policy]`

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| policy | "same-origin" \| "same-origin-allow-popups" \| "noopener-allow-popups" \| "unsafe-none" | `"same-origin"` | Whether the page shares its browsing context group with cross-origin windows. |

## Cross-Origin-Resource-Policy ##

TOML table: `[secure_config.cross_origin_resource_policy]`

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| policy | "same-origin" \| "same-site" \| "cross-origin" | `"same-origin"` | Which origins may load the resource. |

## Cross-Origin-Embedder-Policy ##

TOML table: `[secure_config.cross_origin_embedder_policy]`

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| policy | "require-corp" \| "credentialless" \| "unsafe-none" | `"require-corp"` | Which cross-origin resources the page may embed. |

## Cache-Control ##

TOML table: `[secure_config.cache_control]`

ConfigSection for the Cache-Control header of responses. At least one directive must be set. The default stops all
caching, which suits an API; a site with static files will want to configure this for those.

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| no_store | bool | `true` | Do not store the response in any cache. |
| no_cache | bool | `false` | Caches must revalidate the response with the server before using it. |
| public | bool | `false` | Shared caches may store the response, also if it is normally not cacheable. |
| private | bool | `false` | Only the browser of the user may store the response, not shared caches. |
| max_age | int | `0` | Time in seconds that the response is fresh. A negative number implies not set. |
| s_maxage | int | `-1` | Like max_age, but for shared caches only. A negative number implies not set. |
| stale_while_revalidate | int | `-1` | Time in seconds that a stale response may be used while it is revalidated in the background. A negative number implies not set. |
| stale_if_error | int | `-1` | Time in seconds that a stale response may be used if revalidation fails. A negative number implies not set. |
| must_revalidate | bool | `false` | Caches must not use a stale response without revalidating it. |
| proxy_revalidate | bool | `false` | Like must_revalidate, but for shared caches only. |
| immutable | bool | `false` | The response will not change while it is fresh, so browsers need not revalidate it. |
| no_transform | bool | `false` | Intermediaries must not modify the response. |
| must_understand | bool | `false` | Caches may store the response only if they understand the status code. |

## Reporting-Endpoints ##

TOML table: `[secure_config.reporting_endpoints]`

ConfigSection for the Reporting-Endpoints header, which defines the groups that browsers can send reports to. A group
is used by name, e.g. as the report_to of the Content-Security-Policy. This is the successor of the Report-To header,
which is not supported. See https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Reporting-Endpoints.

| **Option** | **Type** | **Default** | **Description** |
| --- | --- | --- | --- |
| enabled | bool | `true` | Whether or not to set this header; False leaves it out, also when the preset contains it. |
| endpoints | table of str = str | `{}` | The endpoints, by group name, e.g. csp-reports = "https://example.com/csp-reports". The name consists of lowercase letters, digits and '_', '-', '.' or '*', and starts with a lowercase letter or '*'. The URL is an https URL, or a path that starts with a single '/', which is relative to the page. At least one is required if the header is enabled. |

<!-- END GENERATED OPTIONS -->
