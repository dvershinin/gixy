---
title: "NGINX security headers: the complete add_header config (and the inheritance trap)"
description: "Copy-paste NGINX security headers for HSTS, CSP, X-Frame-Options, Referrer-Policy and Permissions-Policy, plus why add_header in a location silently drops them and how to fix it."
keywords: "nginx security headers, nginx HSTS, nginx Content-Security-Policy, nginx X-Frame-Options, nginx CORS headers, nginx add_header"
---

# NGINX security headers done right

Security headers tell the browser how to treat your pages: only over HTTPS, not inside someone else's frame, no MIME sniffing, no camera access, and which scripts may run. Setting them in NGINX takes a few lines. Keeping them on every response is the hard part, because of how `add_header` inherits. This guide gives you a working config first, then explains each header, the inheritance trap, and how to check the result.

## Quick answer

Put the headers in one snippet file:

```nginx
# /etc/nginx/snippets/security-headers.conf
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;
add_header Content-Security-Policy-Report-Only "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'; report-uri https://example.com/csp-report; report-to csp" always;
add_header Reporting-Endpoints 'csp="https://example.com/csp-report"' always;
```

Include it in the HTTPS server block, and again in every location that has an `add_header` of its own:

```nginx
server {
    listen 443 ssl;
    http2 on;                       # NGINX 1.25.1+; older versions use "listen 443 ssl http2;"
    server_name example.com;

    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    root /var/www/html;

    include snippets/security-headers.conf;

    location / {
        try_files $uri $uri/ =404;
    }

    location /downloads/ {
        add_header Content-Disposition "attachment" always;
        include snippets/security-headers.conf;   # needed: this location has its own add_header
    }
}

server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}
```

Three details matter here:

- `always` makes NGINX send the header on every response. Without it, headers are added only to 200, 201, 204, 206, 301, 302, 303, 304, 307 and 308 responses, so your 404 and 500 pages go out unprotected.
- The plain HTTP server only redirects. Browsers ignore HSTS received over plain HTTP, so there is no point sending it there.
- The CSP starts in Report-Only mode. It reports violations without blocking anything. The Content-Security-Policy section below explains how to move it to enforcement.

Run `nginx -t && systemctl reload nginx`, then check the result as shown in Check your headers below.

## The add_header inheritance trap

This is the most common reason security headers go missing, and NGINX gives no warning about it.

`add_header` is inherited from the enclosing level (http, then server, then location) only when the current level has no `add_header` directives of its own. As soon as a location sets even one header, it stops inheriting all of them.

```nginx
server {
    listen 80;
    server_name example.com;
    root /var/www/html;

    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;

    location /static/ {
        add_header Cache-Control "public, max-age=31536000, immutable";
        # Responses from /static/ get Cache-Control and nothing else.
        # Both headers from the server level are gone.
    }
}
```

Requests to `/` get both security headers. Requests to `/static/app.css` get only `Cache-Control`. The config is valid, `nginx -t` passes, and nothing is logged.

The same happens inside `if`. An `if` block in a location creates its own configuration level, so an `add_header` there replaces everything above it for the requests that match:

```nginx
server {
    listen 80;
    server_name example.com;
    root /var/www/html;

    add_header X-Frame-Options "SAMEORIGIN" always;

    location / {
        if ($arg_debug) {
            add_header X-Debug "1";
            # When ?debug=1 is set, X-Frame-Options disappears.
        }
    }
}
```

The rule is not specific to `add_header`. `proxy_set_header`, `fastcgi_param` and other directives that build a list follow it too.

There are three ways to deal with it.

### Fix 1: include the snippet wherever you add headers

This is what the quick answer does. Keep all security headers in one file and include it at the server level and in every location (or `if`) that has its own `add_header`:

```nginx
location /static/ {
    add_header Cache-Control "public, max-age=31536000, immutable";
    include snippets/security-headers.conf;
}
```

It works on every NGINX version. The cost is discipline: every new location with an `add_header` needs the include, and it is easy to forget. Gixy catches the ones you miss (see Check your headers below).

### Fix 2: add_header_inherit merge (NGINX 1.29.3 and later)

NGINX 1.29.3 added the `add_header_inherit` directive, which changes the inheritance rule itself. It is available in 1.29.3 mainline and later, including the 1.30 stable branch. It takes three values:

- `on` (default): the classic behavior described above.
- `off`: no inheritance from the enclosing level at all.
- `merge`: the enclosing level's headers are added to the current level's headers.

Set it once at the http level and it applies to every server and location below:

```nginx
# Requires NGINX 1.29.3 or later
http {
    add_header_inherit merge;

    server {
        listen 443 ssl;
        server_name example.com;
        ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
        include snippets/security-headers.conf;

        location /static/ {
            add_header Cache-Control "public, max-age=31536000, immutable";
            # also gets every header from the server level
        }
    }
}
```

`merge` appends; it does not override. If the server level and a location both set a header with the same name, both copies are sent. That is harmless for most headers, but two `Content-Security-Policy` headers are both enforced, so the effective policy becomes the stricter combination of the two. `add_trailer_inherit` does the same for `add_trailer`.

If you run an older NGINX, use Fix 1 or Fix 3.

### Fix 3: the headers-more module

`more_set_headers` from the headers-more module does not have this problem: directives from outer levels run first, then the ones in the location, so outer headers are kept. It also applies to all status codes by default, so there is no `always` to forget. See the modules section below.

## Each header and its value

### Strict-Transport-Security

```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

HSTS tells the browser to use HTTPS for your domain for `max-age` seconds, even if the user types `http://` or follows an old link. It protects against SSL stripping and cookie leaks over plain HTTP.

When to change it:

- **First rollout:** start with a short `max-age` and raise it as you confirm nothing breaks: 300, then 86400, then 604800, then 31536000. A browser that has seen the header keeps forcing HTTPS until `max-age` expires, so a long value is hard to take back.
- **Subdomains still on plain HTTP:** leave out `includeSubDomains` until every subdomain serves HTTPS. With it, a forgotten `http://intranet.example.com` becomes unreachable.
- **Preload:** add `preload` only when you intend to submit the domain to the browser preload list. The list requires `includeSubDomains` and a `max-age` of at least one year; two years (`63072000`) is the usual value. Getting removed from the list takes months.

Send HSTS from the HTTPS server only.

### Content-Security-Policy

CSP limits where scripts, styles, images, frames and other resources can load from. It is the main defense against XSS that gets past your application, and it is also the header most likely to break a site. That is why the snippet starts with `Content-Security-Policy-Report-Only`: the browser evaluates the policy and reports violations, but blocks nothing.

The starting policy:

- `default-src 'self'`: everything from your own origin unless a more specific directive says otherwise.
- `img-src 'self' data: https:`: images from anywhere over HTTPS, plus inline `data:` images.
- `style-src 'self' 'unsafe-inline'`: allows inline styles, which most themes and frameworks still use.
- `base-uri 'self'` and `form-action 'self'`: these two do not fall back to `default-src`, so they need to be set explicitly.
- `frame-ancestors 'self'`: only your own pages may frame yours (the CSP version of X-Frame-Options).

Scripts fall under `default-src 'self'`. Avoid adding `'unsafe-inline'` or `'unsafe-eval'` to `script-src`: they cancel most of what CSP protects against. Move inline scripts into files, or have your application emit nonces or hashes.

#### Rolling out CSP with reports

Reports go to two places, because browsers support two mechanisms:

- `report-to csp` names an endpoint defined in the `Reporting-Endpoints` header. This is the current Reporting API. The endpoint URL must be HTTPS.
- `report-uri https://example.com/csp-report` is the older mechanism, for browsers that do not support `report-to` yet. A browser that supports `report-to` ignores `report-uri`, so sending both is safe.

You can point both at a hosted CSP reporting service, or collect reports with NGINX itself. NGINX fills `$request_body` only when it reads the body for a proxied request, so the trick is to proxy the report to a tiny local server that returns 204, and log the body on the way:

```nginx
# http {} level
log_format csp_report escape=json '{"time":"$time_iso8601","ip":"$remote_addr","report":"$request_body"}';

server {
    listen 127.0.0.1:8081;    # any free local port
    return 204;
}

# inside your HTTPS server {} block
location = /csp-report {
    limit_except POST { deny all; }
    client_max_body_size    64k;
    client_body_buffer_size 64k;   # keep the body in memory so $request_body is set
    access_log /var/log/nginx/csp-report.log csp_report;
    proxy_pass http://127.0.0.1:8081;
}
```

The rollout then looks like this:

1. Deploy the Report-Only policy and browse the site yourself, including logged-in areas, checkout and admin pages.
2. Read the reports for a few days. Each one names the blocked URL and the directive that blocked it. Add legitimate sources (your CDN, analytics, payment provider, font host) to the matching directive.
3. When new reports are only noise, such as browser extensions, switch the header name:

```nginx
add_header Content-Security-Policy "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'; report-uri https://example.com/csp-report; report-to csp" always;
```

Keep the reporting directives so you hear about breakage after deployment. To tighten an enforced policy later, send the stricter candidate as `Content-Security-Policy-Report-Only` next to the enforced header. Browsers evaluate both, and only the enforced one blocks.

A JSON API does not need your HTML policy. For API locations, `default-src 'none'; frame-ancestors 'none'` is enough.

### X-Frame-Options

```nginx
add_header X-Frame-Options "SAMEORIGIN" always;
```

Prevents clickjacking by controlling who can put your pages in a frame. Use `SAMEORIGIN` if your own pages frame each other, otherwise `DENY`.

`ALLOW-FROM` is not an option: current browsers ignore it, which leaves the page frameable by anyone. To allow specific sites, use CSP `frame-ancestors`, as shown in the per-path frame rules section below. Modern browsers ignore X-Frame-Options when an enforced CSP has `frame-ancestors`. Sending both is still worthwhile for older browsers.

### X-Content-Type-Options

```nginx
add_header X-Content-Type-Options "nosniff" always;
```

Stops the browser from guessing a response's type from its content. `nosniff` is the only value. With it, a script or stylesheet served with the wrong `Content-Type` is refused, so make sure `include mime.types;` is in your http block and your backend sets correct types.

### Referrer-Policy

```nginx
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
```

Controls how much of the current URL is sent in the `Referer` header. `strict-origin-when-cross-origin` sends the full URL within your site, only the origin to other HTTPS sites, and nothing when going from HTTPS to HTTP. It is already the default in current browsers; setting it makes the policy explicit and covers older ones.

Use `same-origin` if other sites should not learn even your domain, or `no-referrer` for maximum privacy. Both can break analytics or partner integrations that rely on the referrer.

### Permissions-Policy

```nginx
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;
```

Turns browser features off for your pages and any frames they embed. `()` disables a feature completely. List the features your site does not use; an unexpected script then cannot use them either.

To allow a feature for your own origin and one other, quote the origin and wrap the value in single quotes for NGINX:

```nginx
add_header Permissions-Policy 'camera=(), microphone=(), geolocation=(self "https://maps.example.com"), payment=(self)' always;
```

Permissions-Policy replaces Feature-Policy, which uses a different syntax. Do not send both.

### Cross-origin isolation headers

`Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy` and `Cross-Origin-Resource-Policy` isolate your pages from other origins. They are needed for features such as `SharedArrayBuffer` and high-resolution timers, and most sites do not need them. If you do, start with `Cross-Origin-Opener-Policy: same-origin` and test carefully: COEP `require-corp` blocks every cross-origin resource that does not opt in.

### Duplicate headers from the backend

If your application already sends a header, `add_header` adds a second copy instead of replacing it. Two different X-Frame-Options values can make the browser ignore the header altogether. Hide the backend's copy before adding your own:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_hide_header X-Frame-Options;
    proxy_hide_header X-Powered-By;
    include snippets/security-headers.conf;
}
```

Use `fastcgi_hide_header` for PHP-FPM.

## Per-path frame rules without ALLOW-FROM

A common need: the site must not be framed, except for an `/embed/` section that a partner frames. Older guides use `X-Frame-Options: ALLOW-FROM` for this, which no longer works. Use two maps instead, one for CSP `frame-ancestors` and one that turns X-Frame-Options off for the embed path:

```nginx
# http {} level
map $uri $frame_ancestors {
    default     "'self'";
    ~^/embed/   "'self' https://partner.example.com";
}

map $uri $x_frame_options {
    default     "SAMEORIGIN";
    ~^/embed/   "";              # empty value: NGINX skips the header
}
```

Then replace the X-Frame-Options line in `security-headers.conf` with these two:

```nginx
add_header X-Frame-Options $x_frame_options always;
add_header Content-Security-Policy "frame-ancestors $frame_ancestors" always;
```

`add_header` does not send a header whose value is empty, so `/embed/` responses carry only the CSP that allows the partner, and everything else gets both headers. When you move your main policy from Report-Only to enforced, put `frame-ancestors $frame_ancestors` into that policy and drop the separate header.

## CORS without a wildcard

`Access-Control-Allow-Origin: *` lets any website read the response with JavaScript. That is fine for truly public data, but browsers refuse `*` together with credentials, and many configs work around that by reflecting `$http_origin` unchecked, which lets any site read authenticated responses. Use an allowlist:

```nginx
map $http_origin $cors_origin {
    default                     "";
    "https://app.example.com"   $http_origin;
    "https://admin.example.com" $http_origin;
}

server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    root /var/www/api;

    include snippets/security-headers.conf;

    location /api/ {
        include snippets/security-headers.conf;   # this location has its own add_header

        add_header Access-Control-Allow-Origin      $cors_origin always;
        add_header Access-Control-Allow-Credentials "true" always;
        add_header Access-Control-Allow-Methods     "GET, POST, OPTIONS" always;
        add_header Access-Control-Allow-Headers     "Content-Type, Authorization" always;
        add_header Access-Control-Max-Age           86400 always;
        add_header Vary                             Origin always;

        if ($request_method = OPTIONS) {
            return 204;
        }

        try_files $uri =404;
    }
}
```

How it works:

- For an allowed origin, `$cors_origin` holds that origin and the browser gets an exact match. For any other origin it is empty, NGINX skips the header, and the browser blocks the cross-origin read.
- The `if` block contains only `return`, which is the one safe use of `if` in a location. Because it has no `add_header` of its own, the preflight 204 inherits all the CORS headers from the location.
- The method, header and max-age headers only matter on preflight responses. Browsers ignore them on normal responses, so sending them everywhere keeps the config simple.
- `Vary: Origin` stops caches from serving one origin's response to another.

Drop the `Access-Control-Allow-Credentials` line if the API does not use cookies or HTTP authentication.

## Headers to drop

Several headers still appear in older guides and scanner reports. Remove them:

- **X-XSS-Protection.** It controlled the XSS auditor in old browsers. Chrome and Edge removed the auditor, Firefox never had one, and `1; mode=block` could itself be abused to leak information from pages. Leave it out. If a scanner insists, send `X-XSS-Protection: 0`, which turns the auditor off in the old browsers that still have it. CSP is the real protection.
- **Public-Key-Pins (HPKP).** Browsers dropped it because a wrong pin could lock users out of a site for the whole `max-age`. Certificate Transparency covers the same risk.
- **Expect-CT.** Certificate Transparency is now enforced by browsers without it, and the header is deprecated.
- **Feature-Policy.** Replaced by Permissions-Policy.
- **X-Permitted-Cross-Domain-Policies.** Only relevant for Flash and Adobe Reader cross-domain policy files. Harmless, but nothing uses it.

## Modules: headers-more and security-headers

Two modules from the GetPageSpeed repository remove most of the `add_header` friction. On RHEL, AlmaLinux and Rocky Linux:

```bash
sudo dnf install https://extras.getpagespeed.com/release-latest.rpm
sudo dnf install nginx-module-headers-more nginx-module-security-headers
```

On Debian and Ubuntu, set up the GetPageSpeed APT repository and install the same package names with `apt`.

### headers-more

```nginx
load_module modules/ngx_http_headers_more_filter_module.so;

http {
    more_set_headers "X-Content-Type-Options: nosniff";
    more_set_headers "Referrer-Policy: strict-origin-when-cross-origin";
    more_set_headers -t 'text/html application/xhtml+xml' "X-Frame-Options: SAMEORIGIN";
    more_clear_headers X-Powered-By;
}
```

`more_set_headers` replaces a header of the same name instead of duplicating it, applies to every status code without an `always` flag, and keeps outer-level headers when a location adds its own. `-t` limits a header to the listed content types, and `more_clear_headers` removes headers, including ones set by the backend. It does not replace a header that `add_header` sets, so set each header with one of the two, not both, or you get two copies.

### security-headers

The security-headers module sends a sensible default set with one directive:

```nginx
load_module modules/ngx_http_security_headers_module.so;

http {
    security_headers on;
    security_headers_hsts_preload off;   # unless you plan to submit to the preload list
    hide_server_tokens on;
}
```

It adds X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Cross-Origin-Resource-Policy and HSTS (on HTTPS only), sends X-Frame-Options only on HTML-type responses, and skips the headers on conditional 304 responses. HSTS includes `preload` by default, so turn that off unless you mean it. The module does not write a CSP or Permissions-Policy for you; add those with `add_header` as above. Debian and Ubuntu packages load the module automatically, so skip the `load_module` line there. All directives and their defaults are in the [NGINX security headers module guide](https://www.getpagespeed.com/server-setup/nginx/nginx-security-headers-module).

## Check your headers

Check a normal page, an error page and a location with its own headers:

```bash
curl -sI https://example.com/
curl -sI https://example.com/does-not-exist        # 404: headers should still be there
curl -sI https://example.com/static/app.css        # location with its own add_header
```

`curl -I` sends a HEAD request. If your application answers HEAD differently, use a GET and print only the headers:

```bash
curl -s -D - -o /dev/null https://example.com/
```

The browser's developer tools (Network tab, then the response headers) show the same thing, and the Console lists CSP violations as they happen.

curl only shows what one URL returns today. [Gixy](https://gixy.getpagespeed.com/) reads the whole configuration and finds locations where headers will go missing:

```bash
pip install gixy-ng
gixy /etc/nginx/nginx.conf
```

For the `/static/` example from the inheritance section, gixy reports:

```text
>> Problem: [add_header_redefinition] Nested "add_header" drops parent headers.
Severity: MEDIUM
Description: "add_header" and "add_trailer" replace their corresponding parent fields. See documentation: https://nginx.org/en/docs/http/ngx_http_headers_module.html#add_header Note: nginx 1.29.3+ supports "add_header_inherit merge;" and "add_trailer_inherit merge;" to append parent fields.
Additional info: https://gixy.getpagespeed.com/checks/add-header-redefinition/
Reason: Parent header(s) "x-content-type-options", "x-frame-options" dropped in nested block
Pseudo config:

server {
	server_name example.com;
	add_header X-Frame-Options SAMEORIGIN always;
	add_header X-Content-Type-Options nosniff always;

	location /static/ {
		add_header Cache-Control public, max-age=31536000, immutable;
	}
}
```

Its [add_header_redefinition](https://gixy.getpagespeed.com/checks/add-header-redefinition/) check covers locations and `if` blocks, and current gixy-ng understands `add_header_inherit merge`, so it stops flagging locations that merge. The [hsts_header](https://gixy.getpagespeed.com/checks/hsts-header/) check reports HTTPS servers without HSTS. Gixy also reports unrelated issues in the same run, such as `server_tokens` left on, which are worth fixing while you are there. Run it in CI so a new location cannot silently drop your headers.

## FAQ

### Why are my security headers missing on some pages?

A location (or an `if` block) on that path has its own `add_header`, so it inherits none from the server level. Include the snippet in that location, use `add_header_inherit merge` on NGINX 1.29.3 or later, or switch to headers-more. `gixy` lists every affected block.

### Why do I need `always`?

Without it, NGINX adds headers only to 200, 201, 204, 206, 301, 302, 303, 304, 307 and 308 responses. Error pages, including the 404 and 500 pages attackers poke at most, go out without them.

### Should I put the headers in http, server or location?

Server level is the usual choice, through an include, because HSTS belongs only on the HTTPS server. Headers in the http block reach every server, including plain HTTP ones and default servers. Wherever you put them, any lower level with its own `add_header` needs the include again.

### Should I still send X-XSS-Protection?

No. Leave it out, or send `0` if a scanner requires the header. Use CSP instead.

### Is X-Frame-Options still needed if I use CSP frame-ancestors?

Modern browsers use `frame-ancestors` and ignore X-Frame-Options when both are present. X-Frame-Options covers older browsers. Sending both is fine, as long as they agree.

### Why don't I see HSTS when I test over HTTP?

Because it is not there, and should not be. Browsers ignore HSTS received over plain HTTP, so it belongs in the HTTPS server only. Test with an `https://` URL.
