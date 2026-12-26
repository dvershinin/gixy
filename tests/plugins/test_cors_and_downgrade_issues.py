from io import StringIO

from gixy.core.config import Config
from gixy.core.manager import Manager
from gixy.plugins._directive_index import DirectiveIndex


def _issues(plugin, config):
    with Manager(config=Config(plugins=[plugin], allow_includes=False)) as manager:
        manager.audit("<stdin>", StringIO(config), is_stdin=True)
        return [issue for result in manager.results for issue in result.issues]


def test_cors_preflight_and_actual_response_are_separate_issues():
    issues = _issues(
        "cors_reflected_origin",
        """
        server { location / {
          if ($request_method = OPTIONS) {
            add_header Access-Control-Allow-Origin $http_origin;
            add_header Access-Control-Allow-Credentials true;
            return 204;
          }
          add_header Access-Control-Allow-Origin $http_origin;
          add_header Access-Control-Allow-Credentials true;
        } }
        """,
    )

    assert [[item.line for item in issue.directives] for issue in issues] == [
        [4, 5],
        [8, 9],
    ]


def test_downgrade_points_at_the_redirect_it_offers_to_fix():
    (issue,) = _issues(
        "https_downgrade_redirect",
        """
        server {
          listen 443 ssl;
          return 301 http://www.example.com$request_uri;
        }
        """,
    )

    redirect = issue.directives[0]
    assert (redirect.name, redirect.line) == ("return", 4)
    assert issue.fixes[0].search in redirect.args[1]
    assert issue.fixes[0].replace == "https://"


def test_long_variable_chains_end_without_a_recursion_error():
    chain = "".join(f"set $v{i + 1} $v{i};\n" for i in range(3000))
    config = (
        "server { set $v0 $http_origin;\n"
        + chain
        + "add_header Access-Control-Allow-Origin $v3000;"
        "add_header Access-Control-Allow-Credentials true; }"
    )

    assert _issues("cors_reflected_origin", config) == []


def test_variable_cycle_is_not_a_reflected_origin():
    config = """
        server {
          set $a $b;
          set $b $a;
          add_header Access-Control-Allow-Origin $a;
          add_header Access-Control-Allow-Credentials true;
        }
        """

    assert _issues("cors_reflected_origin", config) == []


def test_each_context_is_scanned_once(monkeypatch):
    """Rescanning the server for every location made large configs quadratic."""
    scans = []
    collect = DirectiveIndex._collect

    def counting(self, block, by_name):
        scans.append(id(block))
        collect(self, block, by_name)

    monkeypatch.setattr(DirectiveIndex, "_collect", counting)
    cors = "".join(
        f"location /{i} {{ add_header Access-Control-Allow-Origin $http_origin;"
        " add_header Access-Control-Allow-Credentials true; }\n"
        for i in range(50)
    )
    redirects = "".join(
        f"location /{i} {{ return 301 http://example.com/; }}\n" for i in range(50)
    )

    for plugin, locations in (
        ("cors_reflected_origin", cors),
        ("https_downgrade_redirect", redirects),
    ):
        del scans[:]
        config = "server { listen 443 ssl;\n" + locations + "}"
        assert len(_issues(plugin, config)) == 50
        assert len(scans) == len(set(scans))
