"""Identify configuration prerequisites in the December 2026 NGINX advisories.

These checks identify exposure, not runtime exploitability. Request contents,
backend behavior and header values are outside static analysis.
"""

from gixy.plugins._nginx_cves_november import check_tls13_body


def _db():
    """Return the shared helpers after database initialization completes."""
    from gixy.plugins import _nginx_cves_db

    return _nginx_cves_db


_SUBREQUEST_DIRECTIVES = ("mirror", "auth_request", "add_before_body", "add_after_body")
_UNDERSCORE_BACKENDS = ("fastcgi_pass", "uwsgi_pass", "scgi_pass")


def check_body_discard_subrequest(root):
    """Yield HTTP subrequest-issuing features (CVE-2026-137663).

    ``ssi on``, ``mirror``, ``auth_request`` and the addition module's
    ``add_before_body``/``add_after_body`` issue subrequests. Explicit ``off``
    values disable the feature and are not reported.
    """
    for http in root.find("http", flat=False):
        for ssi in http.find_recursive("ssi"):
            if ssi.args == ["on"]:
                yield ssi, ssi
        for name in _SUBREQUEST_DIRECTIVES:
            for directive in http.find_recursive(name):
                if directive.args and directive.args != ["off"]:
                    yield directive, directive


def check_tls13_keepalive(root, version):
    """Yield HTTP TLS listeners that can negotiate TLS 1.3 (CVE-2026-141128).

    Shares the listener logic of CVE-2026-118899, including the 1.23.4+
    default of ``ssl_protocols`` that includes TLS 1.3.
    """
    yield from check_tls13_body(root, version)


def check_underscores_with_backend(root):
    """Yield FastCGI/uwsgi/SCGI passes under ``underscores_in_headers on``.

    Only an effective ``on`` in the server or HTTP context counts; a
    ``proxy_pass`` backend is not part of the advisory.
    """
    for server in _db()._http_servers(root):
        setting = _db()._effective_directive(server, "underscores_in_headers")
        if setting is None or setting.args != ["on"]:
            continue
        for context in _db()._request_contexts(server):
            for name in _UNDERSCORE_BACKENDS:
                for backend in context.find(name, flat=False):
                    yield backend, setting


def check_variable_root(root):
    """Yield ``root`` and ``alias`` directives whose value contains a variable.

    Numeric regex captures (``$1``) are variables too.
    """
    for http in root.find("http", flat=False):
        for name in ("root", "alias"):
            for directive in http.find_recursive(name):
                if any(_db()._variable_refs(arg) for arg in directive.args):
                    yield directive, directive


def check_http3_ocsp(root):
    """Yield QUIC servers that also use OCSP stapling or OCSP verification."""
    for server in _db()._http_servers(root):
        quic = next(
            (d for d in server.find("listen", flat=False) if "quic" in d.args), None
        )
        if quic is None:
            continue
        stapling = _db()._effective_directive(server, "ssl_stapling")
        if stapling is not None and stapling.args == ["on"]:
            yield stapling, quic
            continue
        ocsp = _db()._effective_directive(server, "ssl_ocsp")
        if ocsp is not None and ocsp.args in (["on"], ["leaf"]):
            yield ocsp, quic


def check_mp4(root):
    """Yield ``mp4`` directives (CVE-2026-141138)."""
    yield from _db().check_mp4_module(root)


CHECKERS = {
    "CVE-2026-137663": check_body_discard_subrequest,
    "CVE-2026-141128": check_tls13_keepalive,
    "CVE-2026-141132": check_underscores_with_backend,
    "CVE-2026-141133": check_variable_root,
    "CVE-2026-141135": check_http3_ocsp,
    "CVE-2026-141138": check_mp4,
}
