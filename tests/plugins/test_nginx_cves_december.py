"""Check the December 2026 advisories through the real parser/auditor."""

import pytest

from gixy.core.config import Config
from gixy.core.manager import Manager


@pytest.fixture
def audit(tmp_path):
    def run(cve, body, version="1.31.10"):
        path = tmp_path / "nginx.conf"
        path.write_text("events {}\n" + body, encoding="utf-8")
        config = Config(allow_includes=False, plugins=["nginx_cves"])
        config.set_for("nginx_cves", {"version": version})
        with Manager(config=config) as manager:
            with path.open(encoding="utf-8") as source:
                manager.audit(str(path), source)
            return [
                issue
                for issue in manager.auditor.plugins[0].issues
                if issue.reason.startswith(cve + ":")
            ]

    return run


TLS13 = "http { server { listen 443 ssl; ssl_protocols TLSv1.3; } }"
CASES = {
    "CVE-2026-137663": (
        "http { server { location / { mirror /m; } location /m { proxy_pass http://b; } } }",
        "http { server { location / { proxy_pass http://b; } } }",
    ),
    "CVE-2026-141128": (
        TLS13,
        "http { server { listen 443 ssl; ssl_protocols TLSv1.2; } }",
    ),
    "CVE-2026-141132": (
        "http { underscores_in_headers on; server { location / { fastcgi_pass x; } } }",
        "http { underscores_in_headers on; server { location / { proxy_pass http://b; } } }",
    ),
    "CVE-2026-141133": (
        "http { server { root /srv/$host; } }",
        "http { server { root /srv/www; } }",
    ),
    "CVE-2026-141135": (
        "http { server { listen 443 quic; ssl_stapling on; } }",
        "http { server { listen 443 quic; ssl_stapling off; } }",
    ),
    "CVE-2026-141138": (
        "http { server { location /v { mp4; } } }",
        "http { server { location /v { } } }",
    ),
}
IDS = sorted(CASES)


@pytest.mark.parametrize("cve", IDS)
def test_trigger_flagged(audit, cve):
    assert len(audit(cve, CASES[cve][0])) == 1


@pytest.mark.parametrize("cve", IDS)
def test_near_miss_not_flagged(audit, cve):
    assert not audit(cve, CASES[cve][1])


@pytest.mark.parametrize("cve", IDS)
def test_version_gating(audit, cve):
    trigger = CASES[cve][0]
    assert audit(cve, trigger, "1.30.8")
    assert audit(cve, trigger, "1.31.10")
    assert not audit(cve, trigger, "1.30.9")
    assert not audit(cve, trigger, "1.31.11")


@pytest.mark.parametrize(
    "cve,body,version,expected",
    [
        ("CVE-2026-137663", CASES["CVE-2026-137663"][0], "0.8.20", False),
        ("CVE-2026-137663", CASES["CVE-2026-137663"][0], "0.8.21", True),
        ("CVE-2026-141128", TLS13, "1.12.2", False),
        ("CVE-2026-141128", TLS13, "1.13.0", True),
        ("CVE-2026-141132", CASES["CVE-2026-141132"][0], "1.22.1", False),
        ("CVE-2026-141132", CASES["CVE-2026-141132"][0], "1.23.0", True),
        ("CVE-2026-141133", CASES["CVE-2026-141133"][0], "0.7.43", False),
        ("CVE-2026-141133", CASES["CVE-2026-141133"][0], "0.7.44", True),
        ("CVE-2026-141135", CASES["CVE-2026-141135"][0], "1.24.0", False),
        ("CVE-2026-141135", CASES["CVE-2026-141135"][0], "1.25.0", True),
        ("CVE-2026-141138", CASES["CVE-2026-141138"][0], "1.21.3", False),
        ("CVE-2026-141138", CASES["CVE-2026-141138"][0], "1.21.4", True),
    ],
)
def test_range_lower_bounds(audit, cve, body, version, expected):
    assert bool(audit(cve, body, version)) is expected


def test_subrequest_features_each_flagged(audit):
    cve = "CVE-2026-137663"
    for feature in (
        "ssi on;",
        "auth_request /a;",
        "add_before_body /b;",
        "add_after_body /b;",
    ):
        assert audit(cve, "http { server { location / { %s } } }" % feature), feature
    assert not audit(cve, "http { server { ssi off; mirror off; } }")


def test_tls13_default_follows_version(audit):
    cve = "CVE-2026-141128"
    body = "http { server { listen 443 ssl; } }"
    assert audit(cve, body, "1.30.8")  # default includes TLS 1.3 since 1.23.4
    assert not audit(cve, body, "1.22.0")


def test_underscores_off_or_unset_not_flagged(audit):
    cve = "CVE-2026-141132"
    backend = "location / { uwsgi_pass x; }"
    assert not audit(cve, "http { server { %s } }" % backend)
    assert not audit(
        cve,
        "http { underscores_in_headers on; server { underscores_in_headers off; %s } }"
        % backend,
    )
    assert audit(
        cve,
        "http { server { underscores_in_headers on; location / { scgi_pass x; } } }",
    )


def test_root_variable_in_alias_and_location(audit):
    cve = "CVE-2026-141133"
    assert audit(cve, "http { server { location /a { alias /d/$uri; } } }")
    assert audit(cve, "http { server { location /a { root /d/${host}; } } }")


def test_http3_ocsp_variants(audit):
    cve = "CVE-2026-141135"
    assert audit(cve, "http { ssl_ocsp leaf; server { listen 443 quic; } }")
    assert audit(cve, "http { server { listen 443 quic; ssl_ocsp on; } }")
    assert not audit(cve, "http { server { listen 443 quic; ssl_ocsp off; } }")
    assert not audit(cve, "http { server { listen 443 ssl; ssl_stapling on; } }")
