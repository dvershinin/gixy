---
title: "Reflected CORS Origin with Credentials"
description: "Echoing $http_origin into Access-Control-Allow-Origin with credentials lets any website read your users' data. Use a map allowlist instead."
---

# Reflected CORS Origin with Credentials

_Gixy Check ID: `cors_reflected_origin`_


Reports configurations that send back whatever `Origin` the request contains while also allowing credentials. Any website a logged-in visitor opens can then read your responses with that visitor's cookies.

- Severity: High
- Directives: `add_header`, `more_set_headers`

## Bad Example

```nginx
location /api/ {
    add_header Access-Control-Allow-Origin $http_origin always;
    add_header Access-Control-Allow-Credentials true always;
}
```

Browsers refuse `Access-Control-Allow-Origin: *` together with credentials. Echoing `$http_origin` gets past that refusal, but it trusts every website.

The check also follows the origin through `set` and `map`. A `map` whose `default` is `$http_origin` allows everyone too.

--8<-- "en/snippets/amplify-cta.md"

## Good Example

List the origins you trust and leave the default empty. NGINX does not send a header whose value is empty.

```nginx
map $http_origin $cors_origin {
    default                     "";
    "https://app.example.com"   $http_origin;
    "https://admin.example.com" $http_origin;
}

server {
    location /api/ {
        add_header Access-Control-Allow-Origin $cors_origin always;
        add_header Access-Control-Allow-Credentials true always;
        add_header Vary Origin always;
    }
}
```

`Vary: Origin` keeps a shared cache from serving one site's response to another.

If the response is the same for everyone and needs no cookies, use `Access-Control-Allow-Origin *` and remove `Access-Control-Allow-Credentials`.

## What is not reported

- An origin tested first, by an `if ($http_origin ~ ...)` or a `map` allowlist. The [`origins`](origins.md) check reviews those patterns.
- A reflected origin without `Access-Control-Allow-Credentials: true`.
- Headers set by the application behind NGINX, which Gixy cannot see.
