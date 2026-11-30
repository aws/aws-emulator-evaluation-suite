"""A step's ``paginate``: follow the continuation token and grade every page's items as one list.

Each later page is the recorded step re-sent through the same caller with the token put where the
operation's model serializes its input member; the graded body is the first page with each items
list replaced by the lists of all pages in page order and the token as the last page left it.
"""

import copy
import functools
import re
from urllib.parse import parse_qsl, quote, urlencode

import botocore.exceptions

from fidelity_tests_runner.botocore_sessions import MODELS

from .caller import StepResponse, UnknownService, _service_model, botocore_service
from .diff import bare_error_code
from .placeholders import JSONPATH_RE, jsonpath_get

_MEMBER_PATH_RE = re.compile(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*")

#: The protocols whose responses are XML.
XML_PROTOCOLS = frozenset({"query", "ec2", "rest-xml"})
#: The protocols whose error message botocore reads from ``message`` or ``Message``.
JSON_PROTOCOLS = frozenset({"json", "rest-json"})

#: The keys a ``paginate`` object may hold; all are required, so nothing is inferred.
PAGINATE_KEYS = ("input_token", "output_token", "items", "max_pages")


def _as_path(ref: str) -> str:
    """A response reference as a JSONPath: a bare member name is a top-level key."""
    return ref if ref.startswith("$") else f"$.{ref}"


def items_paths(spec: dict) -> list[str]:
    """The JSONPaths of the lists ``spec`` joins, as JSONPaths."""
    items = spec["items"]
    return [_as_path(p) for p in ([items] if isinstance(items, str) else items)]


def spec_defect(step: dict) -> str | None:
    """Why the step's ``paginate`` cannot be followed, or ``None`` when it can (or is absent)."""
    spec = step.get("paginate")
    if spec is None:
        return None
    if not isinstance(spec, dict) or set(spec) != set(PAGINATE_KEYS):
        return f"paginate must hold exactly {list(PAGINATE_KEYS)}"
    for key in ("input_token", "output_token"):
        if not isinstance(spec[key], str) or not spec[key]:
            return f"paginate.{key} must be a non-empty string"
    items = spec["items"]
    if isinstance(items, str):
        items = [items]
    if not isinstance(items, list) or not items or not all(isinstance(p, str) and p for p in items):
        return "paginate.items must be a JSONPath or a non-empty list of them"
    for path in [*items, spec["output_token"]]:
        parts = JSONPATH_RE.findall(_as_path(path)[1:])
        if path.startswith("$headers.") or not parts or not parts[-1][0]:
            return f"paginate path {path!r} must end in a body member"
    pages = spec["max_pages"]
    if not isinstance(pages, int) or isinstance(pages, bool) or pages < 1:
        return "paginate.max_pages must be a positive integer"
    try:
        _token_slot(step, spec["input_token"])
    except UnknownService:
        return None  # an unknown operation is a transport error when the step is sent
    except ValueError as exc:
        return str(exc)
    return None


def _botocore_name(step: dict) -> str:
    inp = step.get("input") or {}
    return botocore_service(
        step.get("service", ""),
        step.get("operation", ""),
        inp.get("path", "/").split("?")[0],
        inp.get("headers") or {},
        inp.get("body"),
    )


def page_token_names(step: dict) -> frozenset[str]:
    """The output member paths botocore's paginator for the step's operation reads as its token.

    An empty one ends the results as an absent one does. A token read from inside a list (S3's
    ``Contents[-1].Key``) is not one; nor is anything for an operation with no paginator.
    """
    try:
        service = _botocore_name(step)
    except UnknownService:
        return frozenset()
    return _page_tokens(service, step.get("operation", ""))


def xml_protocol(step: dict) -> bool:
    """Whether the step's response is XML, where a list of one parses as its item.

    True for a query, ec2 or rest-xml service, and for a step that sends a query form.
    """
    try:
        model = _service_model(_botocore_name(step))
    except UnknownService:
        return False
    return model.protocol in XML_PROTOCOLS or _sends_form(step)


def message_case_free(step: dict, golden, golden_headers, body, headers) -> bool:
    """Whether an SDK reads a JSON error's top-level message alike under either key case.

    botocore reads ``Error.Message`` from ``message`` or ``Message``, and also parses the body into
    the error shape the code names by exact member name: the case shows where the shape of the
    golden's or the answer's code models the golden's key.
    """
    if not _json_protocol(step):
        return False
    keys = {"message", "Message"}.intersection(golden) if isinstance(golden, dict) else set()
    model = _service_model(_botocore_name(step))
    for code in (_error_code(golden, golden_headers), _error_code(body, headers)):
        shape = model.shape_for_error_code(code) if code else None
        if shape is not None and keys & {
            member.serialization.get("name", name) for name, member in shape.members.items()
        }:
            return False
    return True


def _error_code(body, headers) -> str:
    """The bare error code an ``x-amzn-errortype`` header or a body ``__type`` or ``code`` names."""
    header = next((v for k, v in (headers or {}).items() if k.lower() == "x-amzn-errortype"), None)
    fields = body if isinstance(body, dict) else {}
    raw = header or fields.get("__type") or fields.get("code")
    return bare_error_code(raw) if isinstance(raw, str) else ""


def _json_protocol(step: dict) -> bool:
    """Whether the step's response is JSON: a service speaking json or rest-json, no form sent.

    A model may list json beside its first protocol (``metadata.protocols``).
    """
    try:
        model = _service_model(_botocore_name(step))
    except UnknownService:
        return False
    protocols = {model.protocol, *model.metadata.get("protocols", ())}
    return bool(protocols & JSON_PROTOCOLS) and not _sends_form(step)


def _sends_form(step: dict) -> bool:
    """Whether the recorded request's body is a URL-encoded form."""
    headers = (step.get("input") or {}).get("headers") or {}
    return "x-www-form-urlencoded" in next(
        (str(v).lower() for k, v in headers.items() if k.lower() == "content-type"), ""
    )


@functools.cache
def _page_tokens(service: str, operation: str) -> frozenset[str]:
    try:
        config = MODELS.get_paginator_model(service)
        tokens = config.get_paginator(operation)["output_token"]
    except (botocore.exceptions.DataNotFoundError, ValueError, KeyError):
        return frozenset()
    exprs = [tokens] if isinstance(tokens, str) else tokens
    # An expression is a member path, or alternatives joined by ``||``.
    alts = (a.strip() for e in exprs if isinstance(e, str) for a in e.split("||"))
    return frozenset(a for a in alts if _MEMBER_PATH_RE.fullmatch(a))


def _token_slot(step: dict, member: str) -> tuple[str, str]:
    """``(where, name)``: the request part (``query``, ``header``, ``body``) and wire name.

    Read from the operation's model, as botocore would serialize the member; a member it would
    put in the URI or inside an XML body has no slot a recorded request can take.
    """
    service = _botocore_name(step)
    model = _service_model(service)
    op = model.operation_model(step["operation"])
    shape = op.input_shape.members.get(member) if op.input_shape else None
    if shape is None:
        raise ValueError(f"paginate.input_token {member!r} is no input member of {op.name}")
    ser = shape.serialization or {}
    name = ser.get("name", member)
    if ser.get("location") == "querystring":
        return "query", name
    if ser.get("location") == "header":
        return "header", name
    if ser.get("location"):
        raise ValueError(f"paginate.input_token {member!r} is serialized in the {ser['location']}")
    if model.protocol == "ec2":
        return "body", ser.get("queryName") or name[:1].upper() + name[1:]
    if _sends_form(step) or model.protocol == "query":
        return "body", name
    if model.protocol == "rest-xml":
        raise ValueError(f"paginate.input_token {member!r} is serialized inside an XML body")
    return "body", name


def with_token(step: dict, body, member: str, token: str) -> tuple[dict, object]:
    """The step and body to send for the page after ``token``; the recorded rest is unchanged."""
    where, name = _token_slot(step, member)
    inp = dict(step["input"])
    if where == "query":
        path, _, query = inp.get("path", "/").partition("?")
        pairs = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True) if k != name]
        inp["path"] = f"{path}?{urlencode([*pairs, (name, token)], quote_via=quote)}"
    elif where == "header":
        headers = {k: v for k, v in (inp.get("headers") or {}).items() if k.lower() != name.lower()}
        inp["headers"] = {**headers, name: token}
    else:
        if not isinstance(body, dict):
            raise ValueError(f"paginate.input_token {member!r} needs an object body")
        body = {**body, name: token}
    return {**step, "input": inp}, body


def _listed(value) -> list:
    """A page's items as a list: XML gives one item as itself and none as an empty string."""
    if isinstance(value, list):
        return value
    return [] if value in (None, "", {}) else [value]


def _put(body: dict, path: str, value) -> None:
    """Set ``path`` in ``body``, creating missing parents; ``None`` removes the member."""
    parts = JSONPATH_RE.findall(path[1:])
    node = body
    for key, index in parts[:-1]:
        if key:
            if not isinstance(node, dict):
                return
            if not isinstance(node.get(key), dict | list):
                node[key] = {}
            node = node[key]
        else:
            node = node[int(index)] if isinstance(node, list) and int(index) < len(node) else None
        if not isinstance(node, dict | list):
            return
    if not isinstance(node, dict):
        return
    last = parts[-1][0]
    if value is None:
        node.pop(last, None)
    else:
        node[last] = value


def follow(spec: dict, step: dict, body, first: StepResponse, fire) -> tuple:
    """``(response, pages, diffs)``: ``first`` and the pages its token leads to, as one response.

    ``fire(step, body)`` sends one page. A page that fails in transport or answers other than
    2xx is the step's response; a token seen before, or one still present after ``max_pages``,
    is a ``diffs`` entry at the token's path, so no target can make the replay loop.
    """
    token_path = _as_path(spec["output_token"])
    bodies = [first.body]
    seen: dict[str, int] = {}
    diffs: list[tuple[str, str]] = []
    token = jsonpath_get(first.body, token_path) if isinstance(first.body, dict) else None
    while token not in (None, ""):
        token = str(token)
        if token in seen:
            diffs.append(
                (token_path, f"paginate: page {len(bodies)} repeats page {seen[token]}'s token")
            )
            break
        if len(bodies) >= spec["max_pages"]:
            diffs.append((token_path, f"paginate: more than max_pages {spec['max_pages']} pages"))
            break
        seen[token] = len(bodies)
        page_step, page_body = with_token(step, body, spec["input_token"], token)
        page = fire(page_step, page_body)
        if page.transport_error or not 200 <= (page.status or 0) < 300:
            return page, len(bodies) + 1, diffs
        bodies.append(page.body)
        token = jsonpath_get(page.body, token_path) if isinstance(page.body, dict) else None
    if not isinstance(first.body, dict):
        return first, len(bodies), diffs
    joined = copy.deepcopy(first.body)
    for path in items_paths(spec):
        found = [jsonpath_get(b, path) for b in bodies]
        if any(f is not None for f in found):  # a list no page holds stays absent
            _put(joined, path, [i for f in found for i in _listed(f)])
    last = bodies[-1] if isinstance(bodies[-1], dict) else {}
    _put(joined, token_path, jsonpath_get(last, token_path) if not diffs else token)
    return StepResponse(first.status, joined, first.headers, None), len(bodies), diffs
