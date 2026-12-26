---
title: "HTTPS to HTTP Redirect"
description: "Redirecting HTTPS visitors to an http:// address exposes their next request on the network. Point the redirect at https:// instead."
---

# HTTPS to HTTP Redirect

_Gixy Check ID: `https_downgrade_redirect`_


Reports a server that accepts HTTPS and redirects to an `http://` address. The visitor's next request travels unencrypted, so anyone on the network path can read or change it, even if the site then sends them back to HTTPS.

- Severity: Medium
- Directives: `return`, `rewrite`

## Bad Example

```nginx
server {
    listen 443 ssl;
    server_name example.com;

    return 301 http://www.example.com$request_uri;
}
```

The same applies to a server that listens on both port 80 and port 443: its HTTPS visitors are redirected to HTTP as well.

--8<-- "en/snippets/amplify-cta.md"

## Good Example

```nginx
server {
    listen 443 ssl;
    server_name example.com;

    return 301 https://www.example.com$request_uri;
}
```

## What is not reported

- Redirects that only plain HTTP requests reach, such as those inside `if ($scheme = http)`.
- `$scheme://` targets, which keep the visitor's protocol.
- `localhost`, loopback addresses and `.onion` hosts.
- Servers behind a load balancer that terminates TLS, because their configuration shows only plain HTTP.
