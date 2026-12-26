import re

import gixy
from gixy.plugins._directive_index import DirectiveIndex, root_of
from gixy.plugins.plugin import Plugin

_REDIRECT_CODES = ("301", "302", "303", "307", "308")
_HTTP_TARGET = re.compile(r"^http://(\[[^\]]*\]|[^/:?#]*)", re.IGNORECASE)


class https_downgrade_redirect(Plugin):
    """
    Insecure example:
        server {
            listen 443 ssl;
            return 301 http://www.example.com$request_uri;
        }
    """

    summary = "HTTPS visitors are redirected to plain HTTP."
    severity = gixy.severity.MEDIUM
    description = (
        "A redirect from HTTPS to an http:// address sends the next request "
        "unencrypted, so anyone on the network path can read or change it. "
        "Redirect to https:// instead."
    )
    directives = ["return", "rewrite"]

    def __init__(self, config):
        super().__init__(config)
        self._index = None

    def audit(self, directive):
        target = _redirect_target(directive)
        if target is None:
            return

        parents = list(directive.parents)
        server = next((block for block in parents if block.name == "server"), None)
        if server is None or any(block.name == "stream" for block in parents):
            return

        root = root_of(directive)
        if self._index is None or self._index.root is not root:
            self._index = _HttpsIndex(root)
        tls_listens, tls_ports = self._index.tls(server)
        if not tls_listens:
            return
        if not self._reached_over_https(directive, parents, tls_ports):
            return

        self.add_issue(
            directive=[directive, tls_listens[0]],
            reason=f'This server accepts HTTPS and redirects to "{target}".',
            fixes=[
                self.make_fix(
                    title="Redirect to https://",
                    search="http://",
                    replace="https://",
                    description="Keep visitors on HTTPS after the redirect",
                )
            ],
        )

    def _reached_over_https(self, directive, parents, tls_ports):
        for block in parents:
            # A condition that cannot be decided counts as plain HTTP.
            if block.name == "if" and _is_https_condition(block, tls_ports) is False:
                return False
            if block.name in ("server", "location"):
                answered = self._index.https_answers(block, tls_ports)
                if any(
                    all(condition is not parent for parent in parents)
                    for condition in answered
                ):
                    # HTTPS requests were already answered there.
                    return False
            if block.name == "server":
                break
        return True


class _HttpsIndex(DirectiveIndex):
    def __init__(self, root):
        super().__init__(root)
        self._tls = {}
        self._answers = {}

    def tls(self, server):
        """Return the listens that accept TLS and their ports."""
        key = id(server)
        if key not in self._tls:
            listens = self.direct(server, "listen")
            if not self._legacy_ssl_on(server):
                listens = [item for item in listens if _is_tls(item)]
            self._tls[key] = listens, {_port(item) for item in listens}
        return self._tls[key]

    def _legacy_ssl_on(self, server):
        """The "ssl" directive, removed in NGINX 1.25.1, covers every listen."""
        for block in (server, *server.parents):
            configured = self.direct(block, "ssl")
            if configured:
                return configured[0].args == ["on"]
        return False

    def https_answers(self, block, tls_ports):
        """Return the first two conditions that redirect or answer HTTPS requests."""
        key = id(block)
        if key not in self._answers:
            answers = []
            for condition in self.direct(block, "if"):
                if _is_https_condition(condition, tls_ports) and (
                    self.direct(condition, "return")
                    or self.direct(condition, "rewrite")
                ):
                    answers.append(condition)
                    if len(answers) == 2:
                        break
            self._answers[key] = answers
        return self._answers[key]


def _redirect_target(directive):
    """Return the http:// address a directive redirects to, or None."""
    args = directive.args
    if directive.name == "return":
        if len(args) == 1:
            target = args[0]
        elif len(args) == 2 and args[0] in _REDIRECT_CODES:
            target = args[1]
        else:
            return None
    elif len(args) >= 2:
        target = args[1]
    else:
        return None

    match = _HTTP_TARGET.match(target)
    if not match:
        return None
    # "http://localhost$request_uri" names the host before the variable.
    if _needs_no_tls(match.group(1).split("$")[0].lower()):
        return None
    return target


def _needs_no_tls(host):
    """Loopback never leaves the machine; Tor encrypts onion services itself."""
    return (
        host in ("localhost", "[::1]")
        or host.startswith("127.")
        or host.endswith((".localhost", ".onion"))
    )


def _is_tls(listen):
    return "ssl" in listen.args[1:] or "quic" in listen.args[1:]


def _port(listen):
    address = listen.args[0] if listen.args else ""
    port = address.rsplit(":", 1)[-1]
    return port if port.isdigit() else "80"


def _is_https_condition(block, tls_ports):
    """True for HTTPS only, False for HTTP only or undecided, None if unrelated."""
    variable = (block.variable or "").replace("{", "").replace("}", "")
    if variable not in ("$scheme", "$https", "$server_port"):
        return None
    if block.operand is None:
        return variable == "$https"
    if block.operand not in ("=", "!="):
        return False

    value = (block.value or "").lower()
    if variable == "$scheme":
        matches_https = value == "https"
    elif variable == "$https":
        matches_https = value == "on"
    else:
        matches_https = value in tls_ports
    return matches_https if block.operand == "=" else not matches_https
