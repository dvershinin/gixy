from io import StringIO

from gixy.core.config import Config
from gixy.core.manager import Manager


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
