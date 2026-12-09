"""The docs site's server-side redirects cover every renamed check."""

import re
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1] / "docs"


def _rules():
    for line in (DOCS / "_redirects").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            yield line.split()


def test_every_renamed_slug_redirects_server_side():
    slug_map = dict(
        re.findall(
            r"'([a-z0-9_]+)': '([a-z0-9-]+)'",
            (DOCS / "extra" / "redirect-en.js").read_text(),
        )
    )
    sources = {source: target for source, target, _ in _rules()}
    for old, new in slug_map.items():
        assert sources[f"/checks/{old}/"] == f"/checks/{new}/"
        # Search Console also listed the separator-less form (regexredos).
        assert sources[f"/en/plugins/{old}/"] == f"/checks/{new}/"
        assert sources[f"/checks/{old.replace('_', '')}/"] == f"/checks/{new}/"


def test_rule_count_within_cloudflare_limit():
    """Cloudflare Pages silently ignores every rule after the 100th."""
    assert len(list(_rules())) <= 100


def test_redirect_targets_are_live_pages():
    live = {path.stem for path in (DOCS / "en" / "checks").glob("*.md")}
    for _, target, status in _rules():
        assert status == "301"
        match = re.fullmatch(r"(?:/:lang)?/checks/([a-z0-9-]+)/", target)
        if match:
            assert match.group(1) in live, target


def test_no_rule_shadows_a_live_check_page():
    live = {path.stem for path in (DOCS / "en" / "checks").glob("*.md")}
    for source, _, _ in _rules():
        match = re.fullmatch(r"(?:/:lang)?/checks/([^/]+)/", source)
        if match:
            assert match.group(1) not in live, source
