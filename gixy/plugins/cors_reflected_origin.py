import re

import gixy
from gixy.directives.block import MapBlock
from gixy.plugins.add_header_redefinition import get_effective_inheritance_mode
from gixy.plugins.plugin import Plugin

ALLOW_ORIGIN = "access-control-allow-origin"
ALLOW_CREDENTIALS = "access-control-allow-credentials"

_VARIABLE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")
_SINGLE_VARIABLE = re.compile(r"^\$(?:\{(\w+)\}|(\w+))$")

# Patterns every Origin value matches, so testing against them validates nothing.
_MATCH_ALL = frozenset(
    ("", ".", ".*", ".+", "^", "^.", "^.*", "^.+", "^.*$", "^.+$")
    + ("(.*)", "(.+)", "^(.*)", "^(.+)", "^(.*)$", "^(.+)$")
)


class cors_reflected_origin(Plugin):
    """
    Insecure example:
        location /api/ {
            add_header Access-Control-Allow-Origin $http_origin;
            add_header Access-Control-Allow-Credentials true;
        }
    """

    summary = "Any website can read authenticated responses (reflected CORS origin)."
    severity = gixy.severity.HIGH
    description = (
        "Copying the request's Origin header into Access-Control-Allow-Origin "
        "while Access-Control-Allow-Credentials is true lets every website read "
        "responses made with the visitor's cookies. Allow only trusted origins, "
        'for example with a "map $http_origin" allowlist whose default is empty.'
    )
    directives = ["add_header", "more_set_headers"]

    def audit(self, directive):
        names = {name.lower() for name in directive.headers}
        if not names & {ALLOW_ORIGIN, ALLOW_CREDENTIALS}:
            return

        context = _context_of(directive)
        allow_origin = _effective_header(context, ALLOW_ORIGIN)
        allow_credentials = _effective_header(context, ALLOW_CREDENTIALS)
        if allow_origin is None or allow_credentials is None:
            return
        if allow_credentials[0].strip() != "true":
            return

        pair = [allow_origin[1]]
        if allow_credentials[1] is not allow_origin[1]:
            pair.append(allow_credentials[1])

        # Both directives are audited; report from the first one set in this context.
        own = [item for item in pair if _context_of(item) is context]
        if not own or own[0] is not directive:
            return

        policy = _OriginPolicy(_root_of(directive))
        if any(policy.is_guarded(item) for item in pair):
            return
        if not policy.reflects(allow_origin[0], allow_origin[1]):
            return

        self.add_issue(
            directive=pair,
            reason=(
                "Access-Control-Allow-Origin repeats whatever Origin the request "
                "sends, and Access-Control-Allow-Credentials is true."
            ),
        )


class _OriginPolicy:
    """Tell a reflected Origin from one the configuration checked first."""

    def __init__(self, root):
        self.maps = [
            block for block in root.find_recursive("map") if isinstance(block, MapBlock)
        ]
        self.sets = [
            item
            for item in root.find_recursive("set")
            if not item.is_block and len(item.args) == 2
        ]
        # Variables whose value depends on a check of the Origin header.
        self.checked = set()
        self._collect_checked()

    def _collect_checked(self):
        changed = True
        while changed:
            changed = False
            for block in self.maps:
                if block.variable in self.checked:
                    continue
                if self._depends_on_origin(block.source) and not self._map_reflects(
                    block, block, frozenset()
                ):
                    self.checked.add(block.variable)
                    changed = True
            for item in self.sets:
                if item.variable in self.checked:
                    continue
                if self._in_checking_if(item) or _names(item.value) & self.checked:
                    self.checked.add(item.variable)
                    changed = True

    def _depends_on_origin(self, text):
        names = _names(text)
        return "http_origin" in names or bool(names & self.checked)

    def _checks_origin(self, block):
        """Whether an if condition accepts only some origins."""
        names = _names(block.variable)
        if names & self.checked:
            return True
        if "http_origin" not in names or block.operand is None:
            return False
        value = block.value or ""
        if block.operand in ("=", "!="):
            return value != ""
        return value not in _MATCH_ALL

    def _in_checking_if(self, directive):
        return any(
            parent.name == "if" and self._checks_origin(parent)
            for parent in directive.parents
        )

    def is_guarded(self, directive):
        """Whether an unwanted Origin never reaches this directive."""
        if self._in_checking_if(directive):
            return True
        for parent in directive.parents:
            for block in _direct(parent, "if"):
                if not self._checks_origin(block):
                    continue
                if any(
                    item.args and item.args[0].startswith("4")
                    for item in block.find_recursive("return")
                ):
                    return True
        return False

    def reflects(self, value, directive, seen=frozenset()):
        """Whether the value can be an arbitrary Origin sent by the client."""
        match = _SINGLE_VARIABLE.match((value or "").strip())
        if not match:
            return False
        name = match.group(1) or match.group(2)
        if name == "http_origin":
            return True
        if name in seen:
            return False
        seen = seen | {name}

        assignments = [
            item
            for item in self.sets
            if item.variable == name and _shares_scope(item, directive)
        ]
        if assignments:
            if any(self._in_checking_if(item) for item in assignments):
                return False
            return any(self.reflects(item.value, item, seen) for item in assignments)

        return any(
            self._map_reflects(block, directive, seen)
            for block in self.maps
            if block.variable == name
        )

    def _map_reflects(self, block, directive, seen):
        checks_origin = self._depends_on_origin(block.source)
        for entry in block.gather_map_directives(block.children):
            if checks_origin and not _matches_everything(entry.src_val):
                continue
            if self.reflects(entry.dest_val, directive, seen | {block.variable}):
                return True
        return False


def _names(text):
    return {braced or plain for braced, plain in _VARIABLE.findall(text or "")}


def _matches_everything(key):
    if key == "default":
        return True
    if not key.startswith("~"):
        return False
    return key[2 if key.startswith("~*") else 1 :] in _MATCH_ALL


def _direct(block, name):
    """Directives set in this context, following includes but not nested blocks."""
    for child in block.children:
        if child.name == name:
            yield child
        elif child.name == "include" and child.is_block:
            yield from _direct(child, name)


def _context_of(directive):
    """Nearest enclosing context; an include is not one."""
    for parent in directive.parents:
        if parent.name != "include":
            return parent
    return None


def _root_of(directive):
    root = directive
    for parent in directive.parents:
        root = parent
    return root


def _shares_scope(assignment, directive):
    """Whether a set directive applies where the other directive is used."""
    for parent in assignment.parents:
        if parent.name not in ("if", "include"):
            return any(parent is scope for scope in directive.parents)
    return False


def _effective_header(context, header):
    """Return the (value, directive) that decides a response header, or None."""
    # more_set_headers accumulates over all levels; the innermost value wins.
    level = context
    while level is not None:
        for directive in reversed(list(_direct(level, "more_set_headers"))):
            for name, value in directive.headers.items():
                if name.lower() == header:
                    return value, directive
        level = _context_of(level)

    # add_header is inherited only by levels without add_header of their own.
    level = context
    while level is not None:
        own = list(_direct(level, "add_header"))
        for directive in own:
            if directive.header == header:
                return directive.value, directive
        mode = get_effective_inheritance_mode(level, "add_header_inherit")
        if mode == "off" or (own and mode != "merge"):
            return None
        level = _context_of(level)
    return None
