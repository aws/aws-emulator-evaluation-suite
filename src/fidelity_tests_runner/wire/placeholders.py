"""``{{name}}``, ``{{name:N}}``, ``{{$urlencode:name}}`` and ``{{$generated_uuid}}`` substitution.

Bindings are strings except ``generated`` epoch values and ``type: json`` minted values. With
``typed=True`` a string that is exactly one placeholder bound to a non-string becomes that value,
so JSON carries the number, boolean, list or object; inside a longer string it renders as text.
"""

import json
import re
import uuid
from urllib.parse import quote

PLACEHOLDER_RE = re.compile(
    r"\{\{([$]urlencode:)?([a-zA-Z_][a-zA-Z0-9_]*)(?::(\d+))?\}\}"
    r"|\{\{([$]generated_uuid)\}\}"
)


class UnresolvedBinding(Exception):
    pass


def as_text(value) -> str:
    """A bound value as request text.

    A string stays as is, a boolean is ``true``/``false``, a number its digits, a list or object
    compact JSON with sorted keys.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def whole_placeholder(value) -> str | None:
    """The binding family ``value`` names when it is exactly one plain ``{{name}}``."""
    if not isinstance(value, str):
        return None
    whole = PLACEHOLDER_RE.fullmatch(value)
    if whole and whole.group(2) and not whole.group(1) and not whole.group(3):
        return whole.group(2)
    return None


def omit_members(value, names: set[str] | frozenset[str]):
    """``value`` without the object members whose whole value is a placeholder in ``names``."""
    if isinstance(value, dict):
        return {
            k: omit_members(v, names) for k, v in value.items() if whole_placeholder(v) not in names
        }
    if isinstance(value, list):
        return [omit_members(v, names) for v in value]
    return value


def substitute(value, bindings: dict[str, object], strict: bool = True, typed: bool = False):
    """Recursively substitute placeholders in a value (str, dict, or list).

    ``typed`` enables whole-value typed substitution (see the module docstring). It applies to
    values only: a dict key stays a string whatever it is bound to.
    """
    if isinstance(value, str):
        if typed:
            whole = PLACEHOLDER_RE.fullmatch(value)
            if whole and whole.group(2) and not whole.group(1):
                family, member = whole.group(2), whole.group(3)
                key = f"{family}:{member}" if member else family
                resolved = bindings.get(key, bindings.get(family))
                if resolved is not None and not isinstance(resolved, str):
                    return resolved

        def replacer(m):
            if m.group(4):
                return str(uuid.uuid4())
            urlencode = m.group(1) is not None
            family = m.group(2)
            member = m.group(3)
            key = f"{family}:{member}" if member else family
            if key not in bindings:
                if family not in bindings:
                    if strict:
                        raise UnresolvedBinding(key)
                    return m.group(0)
                resolved = bindings[family]
            else:
                resolved = bindings[key]
            resolved = as_text(resolved)
            if urlencode:
                resolved = quote(resolved, safe="")
            return resolved

        return PLACEHOLDER_RE.sub(replacer, value)
    elif isinstance(value, dict):
        return {
            substitute(k, bindings, strict): substitute(v, bindings, strict, typed)
            for k, v in value.items()
        }
    elif isinstance(value, list):
        return [substitute(item, bindings, strict, typed) for item in value]
    return value


def referenced(value) -> set[str]:
    """Binding names ``value`` references, in dict keys and nested values too."""
    if isinstance(value, str):
        return {m.group(2) for m in PLACEHOLDER_RE.finditer(value) if m.group(2)}
    if isinstance(value, dict):
        return set().union(*(referenced(k) | referenced(v) for k, v in value.items()), set())
    if isinstance(value, list):
        return set().union(*(referenced(v) for v in value), set())
    return set()


JSONPATH_RE = re.compile(r"\.([^.\[]+)|\[(\d+)\]")


def jsonpath_get(obj, path: str):
    """Extract a value using the fixture corpus's JSONPath subset ($.foo.bar, $.foo[0])."""
    if not path.startswith("$"):
        return None
    current = obj
    for dot_key, bracket_idx in JSONPATH_RE.findall(path[1:]):
        if current is None:
            return None
        if dot_key:
            if isinstance(current, dict):
                current = current.get(dot_key)
            else:
                return None
        elif bracket_idx:
            idx = int(bracket_idx)
            if isinstance(current, list) and idx < len(current):
                current = current[idx]
            else:
                return None
    return current
