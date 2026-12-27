import re

import gixy
from gixy.directives.block import MapBlock
from gixy.plugins._directive_index import DirectiveIndex, context_of, root_of
from gixy.plugins.plugin import Plugin

ALLOW_ORIGIN = "access-control-allow-origin"
ALLOW_CREDENTIALS = "access-control-allow-credentials"

_VARIABLE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")
_SINGLE_VARIABLE = re.compile(r"^\$(?:\{(\w+)\}|(\w+))$")

# Longest chain of set and map variables followed back to the Origin header.
_MAX_DEPTH = 20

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

    def __init__(self, config):
        super().__init__(config)
        self._policy = None

    def audit(self, directive):
        names = {name.lower() for name in directive.headers}
        if not names & {ALLOW_ORIGIN, ALLOW_CREDENTIALS}:
            return

        root = root_of(directive)
        if self._policy is None or self._policy.root is not root:
            self._policy = _OriginPolicy(root)
        policy = self._policy

        context = context_of(directive)
        allow_origin = policy.effective_header(context, ALLOW_ORIGIN)
        allow_credentials = policy.effective_header(context, ALLOW_CREDENTIALS)
        if allow_origin is None or allow_credentials is None:
            return
        if allow_credentials[0].strip() != "true":
            return

        pair = [allow_origin[1]]
        if allow_credentials[1] is not allow_origin[1]:
            pair.append(allow_credentials[1])

        # Both directives are audited; report from the first one set in this context.
        own = [item for item in pair if context_of(item) is context]
        if not own or own[0] is not directive:
            return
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


class _OriginPolicy(DirectiveIndex):
    """Tell a reflected Origin from one the configuration checked first."""

    def __init__(self, root):
        super().__init__(root)
        self._maps = {}
        self._sets = {}
        self._guards = {}
        self._reflects = {}
        # Variables whose value depends on a check of the Origin header.
        self.checked = set()

        maps = [
            item for item in root.find_recursive("map") if isinstance(item, MapBlock)
        ]
        sets = [
            item
            for item in root.find_recursive("set")
            if not item.is_block and len(item.args) == 2
        ]
        for block in maps:
            self._maps.setdefault(block.variable, []).append(block)
        for item in sets:
            key = (item.variable, id(_scope_of(item)))
            self._sets.setdefault(key, []).append(item)
        self._collect_checked(maps, sets)

    def _collect_checked(self, maps, sets):
        dependents = {}
        for item in maps + sets:
            for name in self._inputs(item):
                dependents.setdefault(name, []).append(item)

        pending = maps + sets
        while pending:
            item = pending.pop()
            if item.variable not in self.checked and self._is_checked(item):
                self.checked.add(item.variable)
                pending.extend(dependents.get(item.variable, ()))

    @staticmethod
    def _inputs(item):
        if item.is_block:
            return _names(item.source)
        names = _names(item.value)
        for parent in item.parents:
            if parent.name == "if":
                names |= _names(parent.variable)
        return names

    def _is_checked(self, item):
        if not item.is_block:
            return self._in_checking_if(item) or bool(_names(item.value) & self.checked)
        return self._depends_on_origin(item.source) and not any(
            _matches_everything(entry.src_val)
            and "http_origin" in _names(entry.dest_val)
            for entry in item.gather_map_directives(item.children)
        )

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
        return self._in_checking_if(directive) or any(
            self._rejects_origins(parent) for parent in directive.parents
        )

    def _rejects_origins(self, block):
        """Whether a context answers unwanted origins with a 4xx status."""
        key = id(block)
        if key not in self._guards:
            self._guards[key] = any(
                self._checks_origin(condition)
                and any(
                    item.args and item.args[0].startswith("4")
                    for item in self.direct(condition, "return")
                )
                for condition in self.direct(block, "if")
            )
        return self._guards[key]

    def reflects(self, value, directive, depth=0):
        """Whether the value can be an arbitrary Origin sent by the client."""
        match = _SINGLE_VARIABLE.match((value or "").strip())
        if not match:
            return False
        name = match.group(1) or match.group(2)
        if name == "http_origin":
            return True
        if depth >= _MAX_DEPTH:
            return False

        key = (name, id(_scope_of(directive)))
        if key not in self._reflects:
            self._reflects[key] = False  # Ends a cycle of variables.
            reflects = self._variable_reflects(name, directive, depth + 1)
            self._reflects[key] = reflects
        return self._reflects[key]

    def _variable_reflects(self, name, directive, depth):
        assignments = []
        for parent in directive.parents:
            assignments.extend(self._sets.get((name, id(parent)), ()))
        if assignments:
            if any(self._in_checking_if(item) for item in assignments):
                return False
            return any(self.reflects(item.value, item, depth) for item in assignments)

        for block in self._maps.get(name, ()):
            checks_origin = self._depends_on_origin(block.source)
            for entry in block.gather_map_directives(block.children):
                if checks_origin and not _matches_everything(entry.src_val):
                    continue
                if self.reflects(entry.dest_val, directive, depth):
                    return True
        return False

    def effective_header(self, context, header):
        """Return the (value, directive) that decides a header, or None."""
        # more_set_headers accumulates over all levels; the innermost value wins.
        level = context
        while level is not None:
            for directive in reversed(self.direct(level, "more_set_headers")):
                for name, value in directive.headers.items():
                    if name.lower() == header:
                        return value, directive
            level = context_of(level)

        # add_header is inherited only by levels without add_header of their own.
        level = context
        while level is not None:
            own = self.direct(level, "add_header")
            for directive in own:
                if directive.header == header:
                    return directive.value, directive
            mode = self._inheritance_mode(level)
            if mode == "off" or (own and mode != "merge"):
                return None
            level = context_of(level)
        return None

    def _inheritance_mode(self, level):
        while level is not None:
            for directive in self.direct(level, "add_header_inherit"):
                if directive.args:
                    return directive.args[0].lower()
            level = context_of(level)
        return "on"


def _scope_of(directive):
    """Nearest context that is neither an if nor an include."""
    for parent in directive.parents:
        if parent.name not in ("if", "include"):
            return parent
    return None


def _names(text):
    return {braced or plain for braced, plain in _VARIABLE.findall(text or "")}


def _matches_everything(key):
    if key == "default":
        return True
    if not key.startswith("~"):
        return False
    return key[2 if key.startswith("~*") else 1 :] in _MATCH_ALL
