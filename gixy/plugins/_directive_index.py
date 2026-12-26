"""Memoized lookups over one parsed configuration."""


class DirectiveIndex:
    """Find directives per context without rescanning it for every directive."""

    def __init__(self, root):
        # Keeping the root alive keeps the ids used as cache keys unique.
        self.root = root
        self._direct = {}

    def direct(self, block, name):
        """List directives set in a context, through includes but not blocks."""
        key = id(block)
        if key not in self._direct:
            by_name = {}
            self._collect(block, by_name)
            self._direct[key] = by_name
        return self._direct[key].get(name, ())

    def _collect(self, block, by_name):
        for child in block.children:
            by_name.setdefault(child.name, []).append(child)
            if child.name == "include" and child.is_block:
                self._collect(child, by_name)


def root_of(directive):
    root = directive
    while root.parent is not None:
        root = root.parent
    return root


def context_of(directive):
    """Nearest enclosing context; an include is not one."""
    for parent in directive.parents:
        if parent.name != "include":
            return parent
    return None
