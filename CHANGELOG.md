# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.70] - 2026-12-12

### Fixed
- `http_splitting` no longer reports "can contain \r" for a capture taken from a `set` variable, such as WP Rocket's `set $rocket_args $args; if ($rocket_args ~ ^(.*)...) { set $rocket_args $1$2; }`. The capture is now bounded by what the variable held at that `if`, and `$1` inside a variable's value is no longer looked up again after a later `if` replaced the capture groups.
- No more "Can't find variable '1'" INFO lines when a `$1` copied into a variable inside an `if` is used after another regex `if`.

## [0.2.69] - 2026-12-12

### Fixed
- `regex_redos --deep` no longer reports "O(n^4) backtracking" for ambiguous patterns that stay linear, such as `.*a.*a` or `(.*)&&+(.*)`. It requires ReDoctor 0.1.6, which reports a polynomial finding only with an input whose cost it measured, and reports the measured degree.

## [0.2.68] - 2026-12-12

### Fixed
- `regex_redos` no longer reports "Adjacent greedy quantifiers" when nothing after the pair can fail, as in `(.*)(?:&|^)utm_source=[^&]*(.*)`, the query-parameter stripping generated for WP Rocket page caches. The first attempt matches there, so no other split is tried. A pair followed by a literal, a class, an anchor or a lookahead is reported as before.

## [0.2.67] - 2026-12-09

### Added
- `nginx_cves` checks six NGINX advisories of 2026-12-09, all fixed in NGINX 1.30.9 and 1.31.11: CVE-2026-137663 (use-after-free discarding a request body; `ssi on`, `mirror`, `auth_request`, `add_before_body`/`add_after_body`), CVE-2026-141128 (TLS 1.3 keepalive crash; TLS 1.3 listeners), CVE-2026-141132 (`underscores_in_headers on` with `fastcgi_pass`/`uwsgi_pass`/`scgi_pass`), CVE-2026-141133 (variable in `root`/`alias`), CVE-2026-141135 (`listen ... quic` with `ssl_stapling on` or `ssl_ocsp on|leaf`) and CVE-2026-141138 (`mp4`).

## [0.2.66] - 2026-12-08

### Added
- `--format json_report` and `gixy.api` results carry a `warnings` list. A `regex_skipped` entry names a regex Gixy could not parse, with its directive, file and line; the report stays `report_version` 1.

### Fixed
- A regex Gixy cannot parse no longer aborts the whole analysis with `internal_error`. The checks that need it skip it, every other check runs, and the regex is reported as a warning.
- The regex parser accepts PCRE syntax that NGINX accepts: `\Q...\E` literal quoting, `(?|...)` branch reset groups, subroutine calls and recursion (`(?R)`, `(?1)`, `(?-1)`, `(?&name)`, `(?P>name)`), and unsetting inline flags (`(?-i)`). `regex_redos` does not analyse patterns with subroutine calls.

## [0.2.65] - 2026-12-08

### Fixed
- `weak_ssl_tls` no longer reports "Possibly weak SSL/TLS cipher selection" for OpenSSL intersections of an ephemeral key exchange (`ECDHE`, `EECDH`, `DHE`, `EDH`) with `AES` or `CHACHA20` and an optional digest, such as `ECDHE+CHACHA20` or `ECDHE+AES+SHA384`.

## [0.2.64] - 2026-11-23

### Added
- `nginx_cves` checks CVE-2026-132779 (excessive CPU usage in TLS 1.3 with `ssl_early_data`), fixed in NGINX 1.30.8 and 1.31.10. It reports servers whose effective `ssl_early_data` is `on` and that can negotiate TLS 1.3; the mitigation is `ssl_early_data off;`.

## [0.2.63] - 2026-11-19

### Added
- `nginx_cves` checks all ten advisories addressed by NGINX 1.30.7 and 1.31.9 against the target version and configuration. The PROXY protocol v2 advisory applies only to mainline versions 1.31.4 through 1.31.8.

### Fixed
- Gixy now runs CVE checks on standalone mail and stream configurations and recognizes the stream directive `proxy_protocol v2`.
- The frozen binary workflow now publishes successful platform builds when another platform runner is unavailable.

## [0.2.62] - 2026-11-14

### Added
- **`gixy.api.analyze()`: a stable Python entry point**. It takes configuration
  text and returns a result whose `status` is `analysed`, `rejected` or `error`,
  with the issues `--format json` prints or the reason there are none. It does
  not raise for anything the configuration can cause, and does not follow
  `include` directives unless asked to.
- **`--format json_report`**. Prints one object with `report_version`,
  `gixy_version`, `status`, `error` and `issues`, so a wrapper no longer has to
  guess whether an empty list means "clean" or "not analysed".
- **`status` in `gixy --server` responses**. The existing `issues` and `error`
  fields are unchanged.

### Fixed
- **Exit code 2 when a configuration is not analysed**. A configuration Gixy
  could not parse exited 1, the same code as "issues found", and
  `--format json` printed `[]` for it, so wrappers showed it as a clean result.
  It now exits 2, as the documentation already said. A crash during analysis
  also exits 2 instead of ending in a traceback with exit code 1.
- **Parse errors for stdin and server-mode text name the input**. The message
  showed the path of an internal temporary file; it now shows `<stdin>` or the
  filename the client gave.

## [0.2.61] - 2026-11-07

### Added
- **`ssl_ecdh_curve`: classical-only group lists (MEDIUM)**. An explicit list
  replaces OpenSSL's default, so `X25519:secp384r1:prime256v1` on nginx linked
  against OpenSSL 3.5+ turns `X25519MLKEM768` post-quantum key exchange off for
  every client, browsers included. The fixes remove the directive, or prepend a
  post-quantum tier on OpenSSL 3.5+.
- **`ssl_ecdh_curve`: post-quantum groups sharing a preference tier with
  classical ones (LOW)**. OpenSSL 3.5 takes the client's leading key share
  inside a `:`-joined tier, so `?X25519MLKEM768:X25519` negotiates classical
  X25519 with clients that lead with an X25519 share. The fix moves the hybrids
  into their own top tier: `?X25519MLKEM768/X25519:prime256v1`.

### Fixed
- **`ssl_ecdh_curve` parsing of `/` tiers and `?`/`*`/`-` prefixes**. Groups were
  split on `:` only, so `X25519/X25519MLKEM768` produced a broken suggested fix.
  `DEFAULT`-based lists are no longer flagged.
- **`ssl_ecdh_curve` HIGH fix now ranks post-quantum first**. It used to add `?`
  to the existing colon list, which keeps the shared-tier downgrade above.
- **`ssl_ecdh_curve` docs**: RHEL 9.8 and Debian 13 ship OpenSSL 3.5; the
  distribution table said RHEL 9 cannot start with a post-quantum group.

## [0.2.60] - 2026-10-30

### Added
- **`non_expanding_variable` check**: Flags variables in `geo` and
  `split_clients` values (HIGH), which NGINX stores as literal text. When a
  `geo` variable keys `limit_req_zone`/`limit_conn_zone`, the report explains
  that every client shares one limit bucket and shows the geo-to-map fix.
  Also flags variables in `error_log`, `*_temp_path` and `*_cache_path` paths
  (LOW), which NGINX creates with `$` in the name.
  It also reports variables in `location` and `server_name` matches and in
  `location`, `rewrite`, `if` and `server_name` regexes, where `$name` is a
  dead end-of-string anchor (MEDIUM). A variable in the `auth_request` URI is
  reported as HIGH, because the subrequest goes to the literal URI and a 2xx
  answer authorizes every request. Unrendered `${UPPER_CASE}` template
  placeholders are reported as MEDIUM.
- Opt-in local NGINX version/flavor detection with `nginx-version = auto`,
  shared across version-aware checks and scanned files, plus explicit
  `nginx-flavor` overrides for offline targets. Detection is bounded,
  disabled by default and rejected in server mode.
- Bundled, validated flavor fix evidence; recognize the nginx-mod banner and
  its QUIC reload backport from advertised version 1.30.6 without suppressing
  unrelated checks or CVEs or changing the advertised upstream version.

### Fixed
- A syntax error such as a missing closing brace, or a missing config file,
  no longer yields "No issues found" with exit code 0. Crossplane recorded
  these errors without raising them, so gixy audited an empty tree; it now
  reports `Configuration error: unexpected end of file ...` and exits non-zero.

## [0.2.59] - 2026-10-25

### Added
- Support for Zstd, srcache, Echo and VTS variables, with built-in definitions of
  their possible values, a coverage matrix listing reviewed source versions and
  a contribution checklist.
- Recognition of GeoIP2 variables declared in HTTP/stream main configuration,
  including case-insensitive names and declarations after their uses. The last
  GeoIP2 declaration wins; conflicting map/geo/njs/Perl declarations allow any
  characters and retain all declaration locations, even with filesystem policy
  loading disabled.
- Recognition of Lua file/block and njs variable declarations, treating their
  output as text that may contain any characters, without executing scripts.

### Fixed
- Preserve quoted control characters when parsing NGINX configuration values.
- Prove mandatory disjoint boundaries in static ReDoS analysis, including
  negated classes, while retaining warnings for nullable, case-folded and
  DOTALL overlaps.
- Evaluate OpenSSL cipher list commands in order, including intersections,
  permanent and reversible exclusions, and reorder-only `+`; flag anonymous
  and NULL selections and retain conditional warnings for unresolved aliases.
- Bound map captures by their complete source expression, including literal
  text and nested maps, and keep capture scope distinct across map entries.
- Suppress proxy `$uri`/`$document_uri` HTTP-splitting warnings only when
  every local rewrite path reaching the proxy proves the URI safe.
- Share an explicitly supplied nginx version between CVE and QUIC checks;
  upstream 1.31.7 and later suppress the QUIC reload warning.
- Replace blanket trust of GeoIP, SSL and JWT prefixes with definitions for exact
  names or documented prefixes. Values that may contain any characters,
  including line breaks, remain subject to security checks.
- Preserve Lua block destination arguments and treat Lua/Perl return values as
  text that may contain any characters rather than assuming they are safe; skip
  invalid includes inside GeoIP2 before I/O.
- Limit return HTTP-splitting checks to redirect Location values, including URL
  shorthand; ordinary response body text retains resolution diagnostics.
- Require a resolver for configuration-defined dynamic map/regex hosts, including
  nested dependencies, while preserving catalog-only fallback behavior.

## [0.2.58] - 2026-10-25

### Added
- Layered variable definitions: built-in definitions, vendor files, administrator
  files and explicitly selected directories. Each audit keeps its own catalog,
  with definition locations and filesystem trust checks for automatic system
  policy.
- Conservative bundled `brotli_ratio` recognition, independent of target module
  installation, preserving HTTP-splitting and SSRF analysis.
- `--load-default-vars` / `--no-default-vars`, canonical config/environment
  controls, and isolated library/server defaults.

### Fixed
- Keep quoted drop-in values literal and reject malformed entries without
  erasing valid lower-priority definitions; select exact names and longest prefixes
  deterministically within each layer.
- Keep custom variable definitions separate between audits, pass startup policy
  to server audits, and use the audit catalog in `missing_resolver`.
- Correct `vars-dirs` config examples to comma-separated scalar syntax.

### Changed
- **CLI and documentation**: Point to GetPageSpeed Amplify for continuous Gixy
  scans across every host; the rich console footer suggests NGINX Extras
  builds when the `nginx_cves` check finds a vulnerable NGINX version.

## [0.2.57] - 2026-10-21

### Fixed
- **Checkstyle output**: Group each source file once across multiple audited
  roots, including roots previously encountered as includes, while preserving
  every diagnostic and its source attribution.
- **October NGINX CVE prerequisites**: Correct automatic TLS ticket-key rotation,
  alias/rewrite filename consumers, buffered HTTP/3 proxies, and inherited SSI
  with AIO detection; keep independent servers and locations isolated.

### Changed
- **CLI and documentation**: Link to NGINX Extras packages for RHEL, Debian and
  Ubuntu, and document September/October CVE coverage and detection limitations.

## [0.2.56] - 2026-10-15

### Added
- nginx_cves: the five CVEs fixed in the nginx 1.30.6 / 1.31.7 security
  releases (CVE-2026-15176, CVE-2026-93479, CVE-2026-95101, CVE-2026-97629,
  CVE-2026-97205), with config-aware triggers for alias+rewrite, HTTP/3,
  TLS session ticket key rotation, and SSI with AIO.

## [0.2.55] - 2026-09-29

### Fixed
- **Crash on directives nginx itself would reject**: A directive with an argument count nginx refuses to load — such as the bare `proxy_pass;` that NixOS's `nixosTests.nginx` deliberately generates through `writeNginxConfig` — crashed gixy with `IndexError` in the `ssrf`/`proxy_pass_normalized` plugins (typed directives like `add_header;` failed earlier, at parse time). The parser now validates argument counts against nginx's own arity rules (via the bundled crossplane analyzer) and skips such directives with a warning: nginx would never load that config, so the directive cannot influence runtime behavior. This unblocks the nixpkgs `gixy` 0.2.x upgrade reverted in [NixOS/nixpkgs#568041](https://github.com/NixOS/nixpkgs/pull/568041).

## [0.2.54] - 2026-09-21

### Added
- **`filesystem_root_exposure` check (MEDIUM)**: Flags constant `root` and `alias` paths that resolve to the POSIX filesystem root, including normalized forms such as `/srv/..`. Variable-containing paths are skipped because their runtime value cannot be proven statically.
- **CVE-2026-90439 in the `nginx_cves` database**: Buffer overflow in `ngx_http_v3_module` (vulnerable 1.29.2-1.31.5, fixed in 1.30.5 and 1.31.6). Fires only when HTTP/3 is enabled (`listen ... quic` or `http3 on`), matching the existing HTTP/3 CVE triggers.

### Changed
- **Installation documentation**: Documented the `gixy-ng` conda-forge package and backfilled Homebrew and AUR installation guidance in the Russian and Chinese documentation.

## [0.2.53] - 2026-09-02

### Fixed
- **`add_header_redefinition` inheritance semantics**: `add_header_inherit merge;` now suppresses the dropped-parent-header finding, including when inherited from an enclosing `http`, `server`, `location`, or `if` context. The default `on`, explicit `on`, `off`, and absent cases continue to report because they do not merge parent headers. The equivalent `add_trailer_inherit` behavior is also covered.

### Changed
- **Documentation translations**: Added Russian and Chinese pages for the `ssl_ecdh_curve` and `ssl_stapling_letsencrypt` checks, which shipped English-only in 0.2.52.

## [0.2.52] - 2026-08-29

### Added
- **`ssl_ecdh_curve` check (HIGH)**: Flags post-quantum group names (`X25519MLKEM768`, `SecP256r1MLKEM768`, the `X25519Kyber768*` drafts) used without the `?` prefix. OpenSSL rejects the entire group list when one name is unknown and nginx treats that as `NGX_LOG_EMERG`, so the config that every post-quantum blog post recommends is a startup failure — not a downgrade — on Debian 12, Ubuntu 24.04 and RHEL 9.
- **`ssl_stapling_letsencrypt` check (LOW)**: Flags `ssl_stapling on` for certificates under `/etc/letsencrypt/`. Let's Encrypt stopped publishing OCSP URLs in early 2025 and shut its responders down on 2025-08-06, so stapling there is dead configuration.

### Changed
- **RPM documentation**: Documented the signed `gixy-deep` metapackage as the RPM equivalent of the `gixy-ng[deep]` Python extra across English, Russian, and Chinese installation and ReDoS guides.
- **`weak_ssl_tls`**: The `ssl_prefer_server_ciphers on` finding now names `ssl_conf_command Options PrioritizeChaCha;` as the escape hatch for setups that must keep server cipher preference, and offers it as a fix alongside switching to `off`.
- **No more external DNS in Gixy's own advice**: `missing_resolver` and `ssl_stapling_without_resolver` suggested `resolver 8.8.8.8` / `1.1.1.1`, which Gixy's own `resolver_external` check rates HIGH. All suggestions and the matching docs now recommend a local or provider-internal resolver.

## [0.2.51] - 2026-08-19

### Added
- **Optional deep ReDoS analysis**: `gixy --deep` delegates regex analysis to ReDoctor's hybrid automata and bounded custom-VM engine, reports exponential or polynomial complexity with generated attack templates, and retains Gixy's NGINX-specific extraction, reporting, and structural fallback behavior. Install with `pip install 'gixy-ng[deep]'` or the signed `gixy-deep` RPM.

### Changed
- **ReDoctor remains optional**: Base, RPM, Homebrew, and other normal Gixy installations do not depend on ReDoctor. Requesting `--deep` without the extra exits with an actionable installation message. Runtime recall is disabled, so NGINX-supplied regexes are not executed by Python's backtracking engine.
- **ReDoS documentation**: Replaced the obsolete external recheck-service guidance with local ReDoctor usage and installation instructions in English, Russian, and Chinese.

### Fixed
- **Documentation builds**: Updated the Read the Docs build image and pinned security-scanned CI dependencies so documentation, dependency analysis, and SonarCloud quality gates stay green.

## [0.2.50] - 2026-07-16

### Added
- **`nginx_cves`**: Added **CVE-2026-42533**, a heap buffer overflow when regex `map` captures are evaluated before the map output or a volatile map result changes between script passes. Affects NGINX OSS `0.9.6` through vulnerable 1.30/1.31 releases. Mitigation: upgrade to **1.30.4** (stable) or **1.31.3** (mainline). Advisory: <https://my.f5.com/manage/s/article/K000162097>.
- **`nginx_cves`**: Added **CVE-2026-60005**, uninitialized memory access when unnamed regex captures are used with `slice` or background cache-update subrequests. Affects NGINX OSS `1.15.8` through vulnerable 1.30/1.31 releases. Mitigation: upgrade to **1.30.4** or **1.31.3**. Advisory: <https://my.f5.com/manage/s/article/K000162100>.
- **`nginx_cves`**: Added **CVE-2026-56434**, a use-after-free when SSI processes an unbuffered proxied response. Affects NGINX OSS `0.8.11` through vulnerable 1.30/1.31 releases when `ssi on`, `proxy_buffering off`, and `proxy_pass` are effective together. Mitigation: upgrade to **1.30.4** or **1.31.3**. Advisory: <https://my.f5.com/manage/s/article/K000162098>.

### Fixed
- **`nginx_cves` documentation**: Corrected the check description and examples to reflect config-gated reporting and the database's current location.

## [0.2.49] - 2026-06-18

### Added
- **`nginx_cves`**: New entry **CVE-2026-42530** — use-after-free in `ngx_http_v3_module`. Affects nginx mainline `1.31.0`..`1.31.1` only when HTTP/3 / QUIC is enabled (`listen … quic` or `http3 on`); stable 1.30.x was never exposed. Mitigation: upgrade to **1.31.2**. Advisory: <https://nvd.nist.gov/vuln/detail/CVE-2026-42530>, F5: <https://my.f5.com/manage/s/article/K000161616>.
- **`nginx_cves`**: New entry **CVE-2026-42055** — buffer overflow in `ngx_http_proxy_v2_module` / `ngx_http_grpc_module`. Affects nginx OSS `1.13.10`..`1.31.1` when `grpc_pass` is configured or upstream HTTP/2 proxying is enabled (`proxy_http_version 2.0`). Mitigation: upgrade to **1.30.3** (stable) or **1.31.2** (mainline). Advisory: <https://nvd.nist.gov/vuln/detail/CVE-2026-42055>, F5: <https://my.f5.com/manage/s/article/K000161584>.
- **`nginx_cves`**: New entry **CVE-2026-48142** — buffer overread in `ngx_http_charset_module`. Affects nginx OSS `0.3.50`..`1.31.1` when a non-`off` `charset` directive is configured. Mitigation: upgrade to **1.30.3** (stable) or **1.31.2** (mainline). Advisory: <https://nvd.nist.gov/vuln/detail/CVE-2026-48142>, F5: <https://my.f5.com/manage/s/article/K000161585>.

## [0.2.48] - 2026-06-04

### Fixed
- **Circular `include` directives no longer crash the parser**: nginx configs that contained a cycle (e.g. a file in `/etc/nginx/conf.d/` whose body says `include /etc/nginx/conf.d/*.conf;` — the glob matches the including file itself, or A→B→A across files) sent `gixy/parser/nginx_parser.py` into unbounded recursion. On environments with enough stack budget that surfaced as `RecursionError: maximum recursion depth exceeded` ([#113](https://github.com/dvershinin/gixy/issues/113)); on others the cycle silently inflated the parsed tree with hundreds of duplicated directives. `NginxParser` now tracks the canonical path of every file currently being parsed and skips any include that re-enters one already on the stack, emitting a single `Skipping circular include: …` WARNING per cycle. Applies to both filesystem includes and `nginx -T` dump-mode includes.

## [0.2.47] - 2026-05-23

### Added
- **`nginx_cves`**: New entry **CVE-2026-9256** — heap memory buffer overflow in `ngx_http_rewrite_module` triggered by a configuration with overlapping captures, potentially resulting in arbitrary code execution in a worker process. Affects nginx OSS `0.1.17`..`1.31.0`. Mitigation: upgrade to **1.31.1** (mainline) or **1.30.2** (stable). The check fires purely on `--nginx-version=` match — `--nginx-version=1.31.0` (previously considered patched) now reports this CVE. Advisory: <https://nvd.nist.gov/vuln/detail/CVE-2026-9256>, nginx CHANGES-1.30: <https://nginx.org/en/CHANGES-1.30>. Credit: Mufeed VH of Winfunc Research.

## [0.2.46] - 2026-05-21

### Fixed
- **`origins` false positive on host regexes anchored with `($|/)`**: A regex like `^https?://example\.com($|/)(?P<path>.*)` was reported as matching the bypass `http://example.com$aaaaa.evil.com`, even though that string does not actually match — the `$` in `($|/)` is the end-of-string anchor, not a literal `$`. Root cause was in `gixy/core/regexp.py`: `AtToken.generate()` emitted the raw `^` / `$` characters, and when an end anchor lived inside an alternation whose group had sibling tokens (e.g. the trailing `(?P<path>.*)`), `_gen_combinator` happily produced candidates with `$` stranded mid-string. The `origins` plugin then mutated these impossible-match candidates into bogus bypass URLs. Switched anchors to sentinel characters during generation; candidates with interior anchors are dropped at the top-level yielder before any plugin sees them. Semantically-equivalent regex rewrites now produce identical candidate sets ([#111](https://github.com/dvershinin/gixy/issues/111)).

## [0.2.45] - 2026-05-20

### Fixed
- **Named regex capture groups in `if` blocks**: `gixy` no longer logs a spurious `Can't find variable 'name'` INFO for configs like `if ($http_referer ~ "^https?://example\.com(?P<path>.*)") { set $x $path; }`. Server-scope prepopulate was descending into `IfBlock` to evaluate inner `set` directives before the if's regex capture groups had been registered; the block's own `provide_variables` are now registered before recursion ([#111](https://github.com/dvershinin/gixy/issues/111)).
- **Crash on Python 3.11+ for regexes generating invalid DNS labels**: `gixy/plugins/origins.py` called `candidate_match.encode("idna")` without protection. Python ≥ 3.11 idna codec rejects strings with empty or over-long labels (e.g. a regex containing `\.\.` or a 64+ char run), aborting the entire audit with `UnicodeError: label empty or too long`. The call is now guarded; on failure the raw candidate is used and downstream `parse_url` decides ([#111](https://github.com/dvershinin/gixy/issues/111)).

## [0.2.44] - 2026-05-17

### Fixed
- **Builtin variable table refresh**: Recognize 13 nginx variables that were missing from `gixy/core/builtin_variables.py`, eliminating spurious `[variable] INFO Can't find variable …` log lines. Added: `$http3` (`ngx_http_v3_module`, [#110](https://github.com/dvershinin/gixy/issues/110)), `$proxy_protocol_addr` and `$realip_remote_addr` (previously their doc comments were present but the keys were missing), `$proxy_protocol_server_addr`, `$proxy_protocol_server_port`, `$proxy_protocol_tlv_*` (PROXY protocol v2), `$sent_trailer_*`, `$upstream_trailer_*`, `$connection_time`, `$request_port`, `$is_request_port`, `$limit_conn_status`, `$limit_req_status`. List derived by diffing every `ngx_(http|stream)_variable_t` array in nginx 1.29.5 source against the existing builtin table, excluding entries flagged `NGX_HTTP_VAR_NOHASH` (internal-only, unreachable from configs).

## [0.2.43] - 2026-05-16

### Added
- **New check: `ssl_stapling_without_resolver`**: Flags SSL servers where `ssl_stapling on` is effective (either declared directly or inherited from `http`) but no `resolver` directive is reachable in scope. Without a resolver nginx cannot fetch the OCSP response and stapling silently fails — clients fall back to making their own OCSP queries, adding handshake latency and defeating the point of stapling. The check skips non-SSL servers, servers that override with `ssl_stapling off`, and any configuration where a `resolver` is visible in the server or an enclosing scope.
- **`nginx_cves` database expansion**: The CVE advisor now ships every nginx Open Source CVE listed on [nginx.org/en/security_advisories.html](https://nginx.org/en/security_advisories.html) — 50 entries spanning 2009 through 2026, up from a single entry in `0.2.42`. Config-pattern triggers cover the mp4, HTTP/2, HTTP/3/QUIC, resolver, SSL session reuse, dav, scgi/uwsgi, charset, mail, stream-OCSP, SPDY, and SSL/TLS directives; pure binary-level bugs (e.g. CVE-2013-2028 chunked parser, CVE-2009-2629 URI buffer underflow) fire from the version match alone. The CVE table lives in `gixy/plugins/_nginx_cves_db.py` and is automatically post-processed at import time to remove per-branch post-fix tails — users on patched stable branches (e.g. `1.26.3` with CVE-2025-23419, `1.22.1` with CVE-2022-41741, `1.16.1` with CVE-2019-9511) are no longer flagged for CVEs their version actually patches.

### Changed
- **`nginx_cves` gating semantics**: A CVE with a config-pattern trigger now fires *only* when the trigger is present. Previously the check would still emit a version-only issue when the binary fell in the affected range, even if the offending directive (e.g. `mp4`, `resolver`) wasn't configured. The narrower behaviour matches what users actually need to act on — if you never load the mp4 module, an mp4-module CVE is not exploitable on your server. Pure binary-level CVEs (no config trigger) continue to fire whenever the version matches.

### Fixed
- **Variable scope tracking**: Recognize `set`-like directives (`set`, `auth_request_set`, `perl_set`, `set_by_lua`, `root`) across block scopes regardless of source order. Variables defined later in a `server {}` (or any parent) block are now visible to nested `location {}` blocks that reference them, matching nginx's parse-time variable registration. Eliminates false `Can't find variable` INFO logs ([#100](https://github.com/dvershinin/gixy/issues/100)).

## [0.2.42] - 2026-05-15

### Added
- **New check: `nginx_cves`**: Unified nginx CVE advisor. Pass `--nginx-version=X.Y.Z` to enable the check; every CVE whose affected range covers your installed version is reported with the upgrade target. CVEs that also have a config-trigger pattern enrich the report with the offending directives. Without `--nginx-version`, the check stays silent (gixy is config-static and has no view of the binary). First database entry: **CVE-2026-42945 ("NGINX Rift")** — heap overflow in `ngx_http_rewrite_module` triggered by an unnamed PCRE backreference + `?` in a `rewrite` replacement followed by another `rewrite`, `if`, or `set` in the same context. Affects nginx OSS `0.6.27`..`1.30.0`; mitigation: switch to named captures (`(?<name>...)` with `${name}`), or upgrade to 1.30.1 / 1.31.0 / Plus R32 P6 / R36 P4.

## [0.2.41] - 2026-04-11

### Added
- **New check: `regex_exact_match`**: Detects regex locations like `location ~ ^/path$` that can be replaced with exact-match `location = /path` for better performance. Includes quick-fix support for IDE integrations.

## [0.2.40] - 2026-03-18

### Fixed
- **`weak_ssl_tls`**: Suppress `ssl_prefer_server_ciphers on` warning when `ssl_conf_command Options PrioritizeChaCha` is configured — OpenSSL's `SSL_OP_PRIORITIZE_CHACHA` already addresses the underlying concern ([#107](https://github.com/dvershinin/gixy/issues/107)).

## [0.2.39] - 2026-03-17

### Fixed
- **`quic_bpf_reuseport`**: Detect `quic_bpf` directive in the main context (top level) where NGINX docs place it, not only inside `events {}` ([#104](https://github.com/dvershinin/gixy/issues/104)).

## [0.2.38] - 2026-03-17

### Fixed
- **`quic_bpf_reuseport`**: Improved fix description to mention [nginx-mod](https://www.getpagespeed.com/nginx-mod-a-better-faster-nginx-build) as an alternative to disabling `quic_bpf`.

## [0.2.37] - 2026-03-17

### Added
- **New check: `quic_bpf_reuseport`**: Detects dangerous combination of `quic_bpf on` + `reuseport` on QUIC listeners + multiple workers that silently drops ~50% of QUIC connections after `nginx -s reload` ([#104](https://github.com/dvershinin/gixy/issues/104), [nginx/nginx#425](https://github.com/nginx/nginx/issues/425)).

## [0.2.34] - 2026-02-12

### Fixed
- **Documentation**: Fixed malformed Docker command in README and documentation (missing space before `nginx:alpine`).
- **Documentation**: Updated outdated `/plugins/` paths to `/checks/` with kebab-case naming across all README and doc index files.
- **Documentation**: Added missing `status_page_exposed` check to the Access Control section in English documentation index.
- **CI/CD**: Changed PyPI publish workflow trigger from `release: created` to `release: published` for consistency with Docker publish workflow.
- **Code**: Fixed double period typo in `gixy/core/variable.py` docstring.

## [0.2.33] - 2026-02-09

### Fixed
- **`status_page_exposed` false positive**: Servers listening only on Unix sockets (e.g. `listen unix:/run/nginx/status.sock`) no longer trigger the missing IP restrictions warning, since Unix domain sockets are inherently inaccessible from the network (#101).

## [0.2.32] - 2026-02-07

### Fixed
- **HSTS false positive**: `security_headers on;` (ngx_security_headers module) is now recognized as providing HSTS — no longer flags "Missing HSTS header".
- **HSTS false positive**: `more_set_headers` setting `Strict-Transport-Security` is now recognized as providing HSTS.
- **`ssl_prefer_server_ciphers` false positive**: Inverted the check — `on` is now flagged (LOW) instead of `off` (MEDIUM). All authoritative sources (Mozilla, nginx maintainers) recommend `off` for modern cipher lists.

## [0.2.29] - 2026-01-30

### Changed
- **Parser**: Use `parse_string()` API directly instead of temporary file workaround, now that ngxparse supports it.

## [0.2.28] - 2026-01-30

### Changed
- **Dependency**: Switched from `crossplane` to `ngxparse` for NGINX config parsing. ngxparse is a maintained fork with bug fixes and the same API.

### Fixed
- **Parser**: Fixed tokenization of adjacent braced variables like `${var1}${var2}` in map directives (ngxparse 0.5.16).

## [0.2.25] - 2025-12-28

### Changed
- **Terminology**: User-facing documentation now uses "checks" instead of "plugins" for clarity and consistency.
- **CLI**: `--checks` is now the primary flag for selecting checks to run (`--tests` remains as a backward-compatible alias).
- **Configuration**: Config files now prefer `checks = ...` over `tests = ...` (both still work for backward compatibility).
- **Help URLs**: Plugin help URLs are now auto-generated from class names using kebab-case slugs (e.g., `http_splitting` → `/checks/http-splitting/`).
- **Documentation URLs**: All check documentation moved from `/plugins/` to `/checks/` path with kebab-case naming.

### Fixed
- **Pre-commit hooks**: Removed hardcoded filesystem paths; hooks now work in any environment.
- **Documentation front-matter**: Fixed missing/short SEO metadata in Chinese documentation files.

### Developer
- Plugin base class now auto-generates `help_url` property from class name (no manual URL definition needed).
- Plugins can override with `_help_url` class attribute for external documentation links.
- Pre-commit check validates documentation file existence instead of URL format.

## [0.2.24] - 2025-12-25

### Added
- **New plugin: `hsts_header`**: Detects missing or weak `Strict-Transport-Security` (HSTS) configuration on HTTPS servers.
- **New plugin: `http2_misdirected_request`**: Detects `default_server` + HTTP/2 + `ssl_reject_handshake on` setups missing a defensive `location / { return 421; }`.

### Changed
- **`weak_ssl_tls` scope clarified**: HSTS checks were moved out to `hsts_header` (TLS protocols/ciphers and cipher preference remain in `weak_ssl_tls`).

### Fixed
- **HSTS false positives**: HSTS checks now correctly skip `ssl_reject_handshake on;` servers (they cannot emit HTTP response headers).

## [0.2.23] - 2024-12-19

### Added
- **New plugin: `weak_ssl_tls`**: Detects weak SSL/TLS configurations including:
  - Insecure protocols (SSLv2, SSLv3, TLSv1, TLSv1.1)
  - Weak cipher suites (NULL, DES, RC4, EXPORT, etc.)
  - Missing or weak HSTS headers
  - `ssl_prefer_server_ciphers off` configuration
- **Auto-fix mode**: New `--fix` and `--fix-dry-run` CLI options to automatically apply fixes for detected issues. Creates `.bak` backup files by default (disable with `--no-backup`).
- **Python 3.6 pre-commit check**: Full test suite now runs with Python 3.6 on every commit to ensure compatibility with minimum supported version.
- **README overhaul**: Reorganized plugin documentation into categorized table format with links to official docs.

### Changed
- `scripts/test_py36.sh` now runs the full test suite instead of a subset of tests.

### Fixed
- Added missing HSTS header to staging server in `wordpress_production.conf` integration test.

## [0.2.22] - 2024-12-16

### Added
- **Checkstyle XML output format**: New `-f checkstyle` formatter for CI/CD integration. Works natively with Jenkins, GitLab CI, GitHub Actions (reviewdog), Bitbucket Pipelines, and SonarQube. Maps severities: HIGH→error, MEDIUM→warning, LOW→info.
- **Bandit security scanner**: Added to pre-commit for local security scanning before push.
- **Hardcoded IP address check**: Custom pre-commit hook (`check_hardcoded_ips.py`) mirrors SonarCloud rule S1313 for local detection of hardcoded IPs.
- **Path filters for CI**: GitHub Actions workflow now skips tests when only docs/configs change.

### Changed
- Documentation updated (en/ru/zh) to list `checkstyle` as available output format.

### Fixed
- Added `# NOSONAR` and `# nosec` comments to suppress false positives from security scanners (SonarCloud, Bandit) for intentional patterns like test URLs, Jinja2 autoescape for CLI output, and test IP addresses.

## [0.2.21] - 2024-12-12

### Fixed
- Python 3.6 compatibility: Fixed AST parsing in `check_plugin_help_urls.py` to use `ast.Str` (Python 3.6/3.7) instead of `ast.Constant` (Python 3.8+).

## [0.2.20] - 2024-12-12

### Fixed
- Python 3.6 compatibility: Removed type comments that referenced undefined names (`List`, `Tuple`, `Optional`).

### Added
- Pre-commit configuration with Python 3.6 syntax checking using pyenv.
- CI job `py36-compat` to verify scripts work on Python 3.6 minimum version.

## [0.2.19] - 2024-12-12

### Added
- **Quick Fix Support**: Plugins now return machine-readable fix suggestions in JSON output for IDE integration.
  - `Fix` class in `gixy.core.issue` with `title`, `search`, `replace`, and optional `description` fields.
  - Plugins can use `self.make_fix()` helper to create fixes.
  - JSON formatter includes `fixes` array for each issue.
- **Plugin fixes implemented**:
  - `version_disclosure`: Set `server_tokens off`
  - `host_spoofing`: Replace `$http_host` with `$host`
  - `add_header_content_type`: Use `default_type` instead of `add_header Content-Type`
  - `allow_without_deny`: Add `deny all;` after allow directives
  - `valid_referers`: Remove `none` from referers
  - `error_log_off`: Set proper error_log path
  - `resolver_external`: Use internal DNS resolver
  - `low_keepalive_requests`: Increase keepalive_requests to 10000
- **Pre-commit hooks**: Added `.pre-commit-config.yaml` with plugin help_url validation.
- **CI checks**: Enhanced GitHub Actions workflow with plugin validation checks.

### Fixed
- `version_disclosure` plugin no longer double-reports when `server_tokens on` is at http level.
- Plugin help_url validation script now correctly handles edge cases.

### Changed
- All plugin `help_url` attributes now consistently point to `https://gixy.getpagespeed.com/plugins/`.

## [0.2.14] - 2025-12-06

### Added
- **ReDoS detection rewrite**: Complete rewrite of `regex_redos` plugin using Python's built-in `sre_parse` module - no external dependencies required. Detects nested quantifiers (exponential O(2^n)), overlapping alternatives (polynomial O(n²)), and adjacent greedy quantifiers.
- **nginx 1.29.3 support**: `add_header_redefinition` plugin now respects `add_header_inherit on;` directive.
- **Integration testing**: Added comprehensive WordPress production config (~380 lines) as integration test to catch false positives.
- **Documentation**: Added missing `try_files_is_evil_too.md`, updated plugin list in index.md (now 25 plugins).
- **`if` block variable capture**: `if` blocks with regex conditions (`~`, `~*`) now properly expose capture groups as variables with correct boundary inheritance.

### Changed
- ReDoS plugin now covers `location`, `if`, `rewrite`, `server_name`, and `map` directives.
- Documentation updated for `add_header_redefinition` with nginx 1.29.3+ solution.
- Expanded regex_redos.md with detailed vulnerability patterns and examples.

### Fixed
- Code quality improvements: explicit `autoescape=False` for Jinja2 (plain text output), noqa comments for intentional test patterns and random module usage.
- Legacy code cleanup in regexp.py: replaced alternation with character class, merged string concatenation, improved comments.

## [0.2.13] - 2025-12-06

### Added
- **Rich console formatter**: New beautiful terminal output with colors, panels, and progress indicators using the [Rich](https://github.com/Textualize/rich) library. Automatically enabled in TTY when `rich` is installed. Install with `pip install gixy-ng[rich]`.
- **Line numbers in output**: Issues now display the line number and file path where they were detected.
- **Security score**: The rich console formatter shows a security score (0-100) based on issue severity.
- Directives now track `line` and `file` attributes for better error reporting.
- New CLI tests for plugin options, boolean flag parsing, and module invocation.
- Formatter tests for the new rich console output.

### Changed
- Parser refactored: `parse()` method is now an alias for `parse_string()` for backward compatibility.
- Parser internals cleaned up with new `_build_tree_from_parsed()` method that handles both file and dump parsing uniformly.
- Line number propagation through the parser pipeline for accurate issue location reporting.

### Fixed
- README.md now lists all available plugins including `default_server_flag`, `hash_without_default`, and `return_bypasses_allow_deny`.
- Rich console formatter tests now skip gracefully when `rich` library is not installed.
- CLI default formatter selection now correctly checks if `rich_console` is actually registered (all rich submodules available), preventing argparse failures with partial rich installations.
- Lua blocks (`content_by_lua_block`, etc.) now include line number information for accurate issue location reporting.
- Fixed `TypeError: argument of type 'NoneType' is not iterable` in `add_header_multiline` plugin when header value is None ([#35](https://github.com/dvershinin/gixy/issues/35)).

### Dependencies
- Added optional `rich>=13.0.0` dependency for enhanced terminal output.

## [0.2.12] and earlier

See [GitHub Releases](https://github.com/dvershinin/gixy/releases) for previous changelog entries.
