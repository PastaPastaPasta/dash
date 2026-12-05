"""A small HTML builder that escapes every string it is given."""

from html import escape


class Markup(str):
    """Text that is already HTML"""


def render(child, out):
    if child is None or child is False or child is True:
        return
    if isinstance(child, Markup):
        out.append(child)
    elif isinstance(child, (list, tuple)):
        for item in child:
            render(item, out)
    elif hasattr(child, "__next__"):
        for item in child:
            render(item, out)
    else:
        out.append(escape(str(child), quote=False))


VOID = frozenset({"br", "hr", "img", "input", "link", "meta"})


def tag(element, /, *children, **attrs):
    parts = ["<", element]
    for key, value in attrs.items():
        if value is None or value is False:
            continue
        key = key.rstrip("_").replace("_", "-")
        if key == "cls":
            key = "class"
        if value is True:
            parts.append(f" {key}")
        else:
            parts.append(f' {key}="{escape(str(value), quote=True)}"')
    parts.append(">")
    if element not in VOID:
        render(children, parts)
        parts.append(f"</{element}>")
    return Markup("".join(parts))


class Tags:
    def __getattr__(self, element):
        def make(*children, **attrs):
            return tag(element, *children, **attrs)
        return make


H = Tags()


def join(*children):
    out = []
    render(children, out)
    return Markup("".join(out))
