"""Structural response diff with subset semantics.

Extra keys in the actual response are tolerated, since AWS adds fields over time and SDKs ignore
them; missing keys and wrong values are divergences. ``match.overrides`` set per-path policies,
such as ``expect_absent`` for a key that must not appear.
"""

import functools
import itertools
import json
import math
import re
import string
from collections.abc import Callable, Mapping
from decimal import Decimal
from typing import NamedTuple
from urllib.parse import urlsplit

from fidelity_tests_runner.published import (
    DEFAULT_PORTS,
    ENDPOINT_DOMAINS,
    NOT_IDENTIFIED,
    OwnHosts,
    host_pattern,
    is_ip_literal,
    name_under_ip,
    value_class,
)
from fidelity_tests_runner.target import (
    is_loopback_host,
    is_private_address,
    private_suffix,
    under_partition,
)

from .placeholders import PLACEHOLDER_RE, substitute

#: Fields that pair array elements by identity rather than position, when unique on both sides.
_IDENTITY_FIELDS = (
    "regionName",
    "RegionName",
    "Arn",
    "arn",
    "Name",
    "name",
    "Key",
    "TableName",
    "Id",
    "id",
    "vpcId",
    "subnetId",
    "groupId",
    "routeTableId",
    "networkInterfaceId",
    "instanceId",
    "reservationId",
    "destinationCidrBlock",
    "LogicalResourceId",
    "OutputKey",
    "ParameterKey",
    "FunctionName",
    "key",
    "MessageId",
    "AliasName",
    "activityArn",
    "stateMachineArn",
    "modelId",
    "QuotaCode",
    "instanceType",
)

#: One step of a diff path: ``.key``, ``[index]``, or ``[field=<json value>]`` naming an element.
_PATH_STEP_RE = re.compile(r'\.([^.\[]+)|\[(\d+)\]|\[([^=\]]+)=("(?:[^"\\]|\\.)*"|-?\d+)\]')

#: ``shape:uuid``: an RFC 9562 UUID in its 8-4-4-4-12 hex form.
UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
#: ``shape:arn``: ``arn:<partition>:<service>:<region>:<account>:<resource>``; region and account
#: may be empty.
ARN_RE = re.compile(r"arn:[^:]*:[^:]+:[^:]*:[^:]*:.+")
#: ``shape:hostname``: RFC 1123 labels, at most 253 characters, no trailing dot.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME_RE = re.compile(rf"(?i)(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})*")
#: Identifier policies: compared by shape alone, never graded as a published address.
IDENTIFIER_POLICIES = frozenset({"shape:arn", "shape:hostname", "shape:url"})
#: ``shape:timestamp-iso8601``: date, time, optional fraction and offset.
ISO8601_RE = re.compile(r"\d{4}-\d{2}-\d{2}[ Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:?\d{2})?")

#: Error-type headers whose value may carry a shape-id suffix after ``:``.
_ERROR_TYPE_HEADERS = ("x-amzn-errortype", "x-amzn-query-error")
#: XML media types an SDK parses alike (RFC 7303); AWS answers either for the same protocol.
_XML_MEDIA = {"text/xml": "application/xml"}

#: Policies over a structure, meaningless on a header's scalar value.
_STRUCTURAL_POLICIES = frozenset(
    {
        "shape:array-unordered",
        "shape:array-unordered-exact",
        "shape:array-excludes",
        "shape:list",
        "shape:non-empty-list",
        "shape:json-document",
        "shape:map-exact",
    }
)

#: Policies ``_shape_validates`` checks against a scalar value.
_SCALAR_POLICIES = frozenset(
    {
        "shape:arn",
        "shape:uuid",
        "shape:hostname",
        "shape:url",
        "shape:timestamp-iso8601",
        "shape:timestamp-epoch",
        "shape:timestamp-epoch-ms",
        "shape:integer",
        "shape:number",
        "shape:boolean",
    }
)

#: ``shape:pages-exact:<step>[,<step>...]``: this list, after the same path's list in each named
#: earlier step's response, is exactly the golden set (see ``replay._join_pages``).
PAGES_EXACT_PREFIX = "shape:pages-exact:"
_PAGES_EXACT_RE = re.compile(r"[1-9][0-9]*(,[1-9][0-9]*)*")
#: A serializer's type hint on a nested structure, like ``com.amazonaws.swf.base.model#Event``.
_TYPE_HINT_RE = re.compile(r"[a-z][a-z0-9_]*(?:\.[A-Za-z0-9_]+)+#[A-Za-z0-9_]+")

#: ``shape:array-excludes:<json array>``: no element of this list matches one of the array's, which
#: replaces the golden list as the denylist.
ARRAY_EXCLUDES_PREFIX = "shape:array-excludes:"

#: Policies an absent key satisfies: a list that is not there holds none of the excluded elements.
_ABSENT_PASSES = frozenset({"expect_absent", "shape:array-excludes"})

_SHAPE_ANY = ("any",)
_SHAPE_SCALAR = ("scalar",)


#: A URL: scheme, then the authority (optional userinfo, comma-joined hosts with ports), then
#: everything after it.
_URL_RE = re.compile(
    r"(?i)(https?|wss?|ssh|sftp|tcp|ssl|amqps|jdbc:[a-z0-9]+|postgres(?:ql)?|mysql|mongodb(?:\+srv)?"
    r"|rediss?|[a-z][a-z0-9]*\+(?:ssl|tls))://([^/?#;\s]+)(.*)",
    re.DOTALL,
)
#: A scheme-less address with a path, such as an image URI ``<host>/<repository>``.
_HOST_PATH_RE = re.compile(r"([^/\s]+)(/\S*)")
#: A host under an endpoint domain, or a local one; ``*.`` names every host below it.
_ENDPOINT_NAME_RE = re.compile(
    r"(?i)(?:\*\.)?(?:[a-z0-9-]+\.)*(?:(?<=\.)(?:" + "|".join(ENDPOINT_DOMAINS) + r")|localhost)"
)
#: A name under ``amazonaws.com``, the domain of service principals as well as of endpoints; a
#: wildcard ``*.<host>`` is not one, since no principal is a wildcard.
_AWS_NAME_RE = re.compile(r"(?i)(?:[a-z0-9-]+\.)+amazonaws\.com(?:\.cn)?")
#: ``<name>.amazonaws.com`` under plain ``http``: a URI namespace (``acs.amazonaws.com``), an
#: invariant identifier, since AWS serves no API on plain ``http``.
_AWS_IDENTIFIER_RE = re.compile(r"(?i)[a-z0-9-]+\.amazonaws\.com(\.cn)?")
#: In a ``shape:regex:`` policy, any host with an optional port: the domain is environment.
DOMAIN_TOKEN = "{{$domain}}"
DOMAIN_PATTERN = r"(?:[A-Za-z0-9-]+\.)*[A-Za-z0-9-]+(?::[0-9]{1,5})?"
#: An emulator's own host, with an optional port: ``localhost``, a loopback or an RFC 1918 IPv4
#: address, or a name under one of these, or ``[::1]``; each one ``_is_emulator_authority`` accepts.
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
_LOCAL_IPV4_PATTERN = (
    rf"(?:(?:127|10)(?:\.{_OCTET}){{3}}|192\.168(?:\.{_OCTET}){{2}}"
    rf"|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.{_OCTET}){{2}})"
)
_EMULATOR_HOST_PATTERN = (
    rf"(?:(?:[A-Za-z0-9-]+\.)*(?:localhost|{_LOCAL_IPV4_PATTERN})|\[::1\])(?::[0-9]{{1,5}})?"
)
#: What may follow a host in a pattern: its end, a path, a query or a fragment.
_HOST_END = ("$", "/", "\\/", "\\?", "#", ")")
#: A pattern's anchor and inline flags, which stay ahead of a host that starts the pattern.
_PATTERN_START_RE = re.compile(r"\^?(?:\(\?[a-zA-Z]+\))?\^?")
#: What host labels hold once ``\.``, ``\-``, ``\d`` and ``\w`` are dropped: no other escape.
_HOST_LABEL_CHARS = frozenset(string.ascii_letters + string.digits + ".-_[]^(){},*+?")
#: The plain scheme an emulator may serve a TLS scheme's URL on.
_PLAIN_TO_TLS = {"http": "https", "ws": "wss"}
#: Where a host may start in a pattern: after a scheme, a group's opening or an alternative's bar.
_HOST_START_RE = re.compile(r"://|\(\?:|\(|\|")
#: What a pattern names a signed URL by: a SigV4 or SigV2 query key, or CloudFront's.
_SIGNED_POLICY_RE = re.compile(r"(?i)(?:x-amz-(?:algorithm|credential)|signature)=")
#: Bindings the engine supplies for every run alike, which name no resource.
_REGIONAL_BINDINGS = frozenset({"region", "foreign_region", "az"})
#: The schemes of a URL a customer dials.
_DIALED_SCHEMES = frozenset({"http", "https", "ws", "wss"})
#: A URL a customer dials: an HTTP or WebSocket scheme and a host.
_DIALED_URL_RE = re.compile(r"(?i)(?:https?|wss?)://[^/?#\s]")
#: What a ``{{$domain}}`` host stands for in a pattern graded against an emulator.
_ANY_AUTHORITY = r"[^/?#\s]+"
_ANY_AUTHORITY_AND_PATH = r"[^/?#\s]+(?:/[^/?#\s]+)*?"
#: The words of a field name (``PrivateIpAddress``, ``DNSName``, ``ipv6_address``), once an
#: ``IPv4``/``IPv6`` has been spelled ``Ip`` so the ``v`` does not split it.
_FIELD_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_IP_VERSION_RE = re.compile(r"(?i)ipv(?=[46])")
#: Words, singular, that make a field's bare IP or ``amazonaws.com`` name an address.
_ADDRESS_WORDS = frozenset(
    "ip address addr host hostname endpoint server dns domain url uri image".split()
)
#: The scheme family a URL is graded by.
_SCHEME_FAMILY = {"https": "http", "wss": "ws", "rediss": "redis", "postgres": "postgresql"}
#: Scheme families AWS serves on their default port, so a port there is an emulator's addition.
_PORT_ADDED_SCHEMES = frozenset({"http", "ws", "ssh", "sftp"})
#: Path names that wrap a value rather than name it: XML list members and map entries.
_WRAPPER_NAMES = frozenset({"item", "member", "entry", "key", "value"})
_ENDPOINT_HOST = "{endpoint-host}"
_ENDPOINT_PORT = ":{port}"


def scheme_family(scheme: str) -> str:
    """The family a URL scheme is graded by: ``https`` is ``http``, ``wss`` is ``ws``."""
    return _SCHEME_FAMILY.get(scheme, scheme)


def _is_address_field(field: str) -> bool:
    for word in _FIELD_WORD_RE.findall(_IP_VERSION_RE.sub("Ip_", field)):
        w = word.lower()
        if {w, w.removesuffix("s"), w.removesuffix("es")} & _ADDRESS_WORDS:
            return True
    return False


def _under_address_field(path: str) -> bool:
    """Whether the value at ``path`` sits under a field named with an address word.

    The field is the nearest name that is not an index, an XML list or map wrapper
    (``baseEndpointDnsNameSet.item``, ``Endpoints.entry[0].value``) or a capitalised map key
    (AppSync ``dns.GRAPHQL``).
    """
    for name in reversed(re.findall(r"\.([^.\[]+)", path)):
        if _is_address_field(name):
            return True
        if name not in _WRAPPER_NAMES and not name.isupper():
            return False
    return False


def _is_bare_ip(value: str) -> bool:
    """An unbracketed IP literal: before a path, a CIDR's address."""
    return not value.startswith("[") and is_ip_literal(value)


def _split_port(authority: str) -> tuple[str, str]:
    """``(host, port)`` of ``host``, ``host:port``, ``[v6]`` or ``[v6]:port``."""
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        return host, rest.removeprefix(":")
    if authority.count(":") == 1:
        host, _, port = authority.partition(":")
        return host, port
    return authority, ""


def _is_endpoint(authority: str) -> bool:
    """Whether ``authority`` names where something runs: an endpoint host or IP, any port."""
    host, port = _split_port(authority)
    if port and not port.isdigit():
        return False
    return bool(_ENDPOINT_NAME_RE.fullmatch(host)) or is_ip_literal(host)


def resolve_domain(pattern: str) -> str:
    """A ``shape:regex`` pattern with each ``{{$domain}}`` resolved to ``DOMAIN_PATTERN``.

    Where the first one ends a whole host (after the first ``://``, or from the pattern's start),
    that host may instead be an emulator's own host, whose labels are not AWS's.
    """
    resolved = pattern.replace(DOMAIN_TOKEN, DOMAIN_PATTERN)
    at = pattern.find(DOMAIN_TOKEN)
    if at < 0:
        return resolved
    head, rest = pattern[:at], pattern[at + len(DOMAIN_TOKEN) :]
    scheme = head.find("://")
    start = scheme + 3 if scheme >= 0 else _PATTERN_START_RE.match(head).end()
    labels = head[start:]
    if not _is_host_labels(labels) or not (rest == "" or rest.startswith(_HOST_END)):
        return resolved
    either = f"(?:{labels}{DOMAIN_PATTERN}|{_EMULATOR_HOST_PATTERN})"
    return head[:start] + either + rest.replace(DOMAIN_TOKEN, DOMAIN_PATTERN)


def resolve_own_policy(pattern: str, bindings: dict) -> str:
    """A ``shape:regex`` pattern graded against an emulator, its bindings substituted.

    A ``{{$domain}}`` that ends a whole host (``_domain_hosts``) stands for the value's whole
    authority and, in a URL, any path segments ahead of the rest: which host it names, and whether
    that host names the resource, ``grade_published`` grades. Anywhere else (a certificate
    subject, a URL-encoded redirect) it is ``DOMAIN_PATTERN``. A TLS scheme also takes its plain
    one, as an emulator served over ``http`` answers with its own scheme. A URL pattern with a
    query or a signature also takes any signed URL, so no AWS-internal path or query order is
    required (Published URLs, rule 5).
    """
    out, pos = [], 0
    for token, end, host in _domain_hosts(pattern):
        if host is None:
            out.append(pattern[pos:token] + DOMAIN_PATTERN)
            pos = token + len(DOMAIN_TOKEN)
        else:
            at, url = host
            out.append(pattern[pos:at] + (_ANY_AUTHORITY_AND_PATH if url else _ANY_AUTHORITY))
            pos = end
    plain = ("".join(out) + pattern[pos:]).replace("https://", "https?://")
    escaped = {k: re.escape(str(v)) for k, v in bindings.items()}
    resolved = substitute(plain.replace("wss://", "wss?://"), escaped, strict=False)
    if "://" not in pattern or not (_SIGNED_POLICY_RE.search(pattern) or "\\?" in pattern):
        return resolved
    scheme = "wss?" if re.search(r"(?i)wss?://", pattern) else "https?"
    signed = rf"(?=[^#\s]*[?&](?i:x-amz-signature|signature)=)(?i:{scheme})://\S+"
    flags = re.match(r"\(\?[a-zA-Z]+\)", resolved)  # global flags stay at the start
    head = flags.group() if flags else ""
    return f"{head}(?:{signed}|{resolved[len(head) :]})"


def _domain_hosts(pattern: str):
    """``(token start, end past any AWS port, host)`` per ``{{$domain}}`` in ``pattern``.

    ``host`` is ``(where the host starts, whether in a URL)`` when the token ends a whole host,
    else None.
    """
    pos = 0
    for token in re.finditer(re.escape(DOMAIN_TOKEN), pattern):
        window = pattern[pos : token.start()]
        port = re.match(r":[0-9]+", pattern[token.end() :])
        end = token.end() + (port.end() if port else 0)
        start = _host_start(window, at_start=pos == 0) if _ends_host(pattern[end:]) else None
        host = None if start is None else (pos + start[0], start[1])
        yield token.start(), end, host
        pos = end if host is not None else token.end()


def _ends_host(rest: str) -> bool:
    return rest == "" or rest.startswith((*_HOST_END, "|"))


def _host_start(window: str, *, at_start: bool) -> tuple[int, bool] | None:
    """Where the host before a ``{{$domain}}`` starts in ``window``, and whether a URL's, or None.

    The nearest start whose labels read as host labels: after ``://`` (a URL), a group's opening
    or an alternative's bar, or the pattern's start (a bare host).
    """
    starts = [(m.end(), m.group() == "://") for m in _HOST_START_RE.finditer(window)]
    if at_start:
        starts.insert(0, (_PATTERN_START_RE.match(window).end(), False))
    return next(
        ((at, url) for at, url in reversed(starts) if _is_host_labels(window[at:], groups=True)),
        None,
    )


def _binds_resource(label: str) -> bool:
    """Whether a raw host label holds a binding other than a regional one: the resource's."""
    return any(
        m.group(2) and m.group(2) not in _REGIONAL_BINDINGS for m in PLACEHOLDER_RE.finditer(label)
    )


def _compiles(pattern: str) -> bool:
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


def resource_labels(raw: str, bindings: dict) -> tuple[str, ...]:
    """The labels of a raw golden host that name the resource, with bindings substituted.

    ``{{bucket}}`` in ``https://{{bucket}}.s3.{{region}}.amazonaws.com/k`` or in the bare
    ``{{db}}.c1.{{region}}.rds.amazonaws.com``. None for a host of one label, which names a host
    rather than a resource in it.
    """
    url = re.match(r"[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)", raw)
    authority = url.group(1) if url else re.match(r"[^/?#\s]*", raw).group()
    labels = re.sub(r":[0-9]+$", "", authority.rpartition("@")[2]).split(".")
    if len(labels) < 2:
        return ()
    return tuple(
        str(substitute(label, bindings, strict=False)) for label in labels if _binds_resource(label)
    )


def _is_host_labels(labels: str, *, groups: bool = False) -> bool:
    """Whether a regex fragment reads as host labels alone: it compiles from label characters.

    With ``groups``, non-capturing groups and alternatives among them too.
    """
    chars = _HOST_LABEL_CHARS | {"|"} if groups else _HOST_LABEL_CHARS
    bare = re.sub(r"\(\?:", "(", labels) if groups else labels
    return set(re.sub(r"\\[.\-dw]", "", bare)) <= chars and _compiles(labels)


def _is_emulator_authority(authority: str) -> bool:
    """Whether ``authority`` is an emulator's: loopback, a private address, or a name under one."""
    host = _split_port(authority)[0].lower()
    return is_loopback_host(host) or is_private_address(host) or private_suffix(host) is not None


def _is_address_anywhere(host: str) -> bool:
    """Whether ``host`` is an address in any field: it has a port or is an endpoint name.

    The name is a wildcard or sits under an endpoint domain other than ``amazonaws.com``, where
    no service principal does.
    """
    return bool(
        _split_port(host)[1]
        or (_ENDPOINT_NAME_RE.fullmatch(host) and not _AWS_NAME_RE.fullmatch(host))
    )


def _masked_hosts(authority: str, keep_port: bool) -> str | None:
    """Each of ``authority``'s comma-joined hosts masked, or ``None`` if one is not an endpoint."""
    hosts = authority.split(",")
    if not all(map(_is_endpoint, hosts)):
        return None
    return ",".join(
        _ENDPOINT_HOST + (_ENDPOINT_PORT if keep_port and _split_port(h)[1] else "") for h in hosts
    )


def _masked_address(path: str, value: str) -> str | None:
    """``value`` reduced to its portable part when it is an address, else ``None``.

    A URL is an address, and so is a host or comma-joined host list, with or without a path, whose
    every host has a port, is a wildcard or sits under an AWS domain other than ``amazonaws.com``.
    An ``amazonaws.com`` name or an IP without a scheme or port is one only under an address
    field, and an IP before a path never is: elsewhere these may be a service principal, a role
    path, a version or a CIDR.
    """
    if url := _URL_RE.fullmatch(value):
        scheme = url.group(1).lower()
        family = scheme_family(scheme)
        userinfo, at, authority = url.group(2).rpartition("@")
        if scheme == "http" and _AWS_IDENTIFIER_RE.fullmatch(_split_port(authority)[0]):
            return None
        hosts = _masked_hosts(authority, family not in _PORT_ADDED_SCHEMES)
        return None if hosts is None else f"{family}://{userinfo}{at}{hosts}{url.group(3)}"
    host_path = _HOST_PATH_RE.fullmatch(value)
    hosts, rest = host_path.groups() if host_path else (value, "")
    if (
        all(map(_is_address_anywhere, hosts.split(",")))
        # An IP before a path is a CIDR.
        or (_under_address_field(path) and not (rest and _is_bare_ip(hosts)))
    ):
        masked = _masked_hosts(hosts, keep_port=False)
        return None if masked is None else masked + rest
    return None


def is_address(path: str, value: str) -> bool:
    """Whether ``value`` at ``path`` is an address the diff grades by presence only.

    The one classifier the engine masks by; a path is a diff path such as
    ``$.Endpoint.Address``.
    """
    return _masked_address(path, value) is not None


def _wildcard(path: str) -> str:
    return re.sub(r"\[\d+\]", "[*]", path)


def environment_exempt(overrides) -> frozenset[str]:
    """The paths ``mask_environment`` leaves alone: those with an override policy, any index."""
    return frozenset(_wildcard(p) for p in overrides)


def mask_environment(value, echoed: frozenset[str], exempt: frozenset[str], path: str = "$"):
    """``value`` with every endpoint the test did not send itself reduced to its portable part.

    Where a resource lives depends on where it runs.
    """
    if isinstance(value, dict):
        return {k: mask_environment(v, echoed, exempt, f"{path}.{k}") for k, v in value.items()}
    if isinstance(value, list):
        return [mask_environment(v, echoed, exempt, f"{path}[{i}]") for i, v in enumerate(value)]
    if not isinstance(value, str) or _wildcard(path) in exempt:
        return value
    result = _masked_address(path, value)
    if result is None or any(value in sent for sent in echoed):
        return value
    return result


class Golden(NamedTuple):
    """A golden string at a path: its value once bound, and what grading a published one needs."""

    value: str
    #: The host labels a binding names (``resource_labels``).
    resource: tuple[str, ...]
    #: Whether it is an address, which a published value must name the resource of.
    address: bool
    #: Whether it names no binding: a published value equal to it is AWS's constant.
    constant: bool


def published_goldens(raw, bindings: dict, path: str = "$") -> dict[str, list[Golden]]:
    """``wildcard path -> [Golden]`` for every string a raw golden holds.

    A golden is an address when it is an ``http(s)``/``ws(s)`` URL, or a bare ``host[:port][/path]``
    whose host sits under a partition's DNS suffix in botocore's ``partitions.json`` (any other bare
    host is customer data, a key or a name): decided from the golden, not from masking's domains.
    A bare host under a member naming a principal is an identifier (``_is_aws_host_address``).
    """
    goldens: dict[str, list[Golden]] = {}
    for leaf_path, raw_value in _string_leaves(raw, path):
        value = substitute(raw_value, bindings, strict=False)
        if isinstance(value, str):
            address = bool(_DIALED_URL_RE.match(value)) or _is_aws_host_address(value, leaf_path)
            resource = resource_labels(raw_value, bindings) if address else ()
            golden = Golden(value, resource, address, not PLACEHOLDER_RE.search(raw_value))
            goldens.setdefault(_wildcard(leaf_path), []).append(golden)
    return goldens


#: A member naming a principal (``ServicePrincipals``): its bare host is an identifier.
_PRINCIPAL_MEMBER_RE = re.compile(r"(?i)[.\[][^.\[]*principal")


def _is_aws_host_address(value: str, path: str) -> bool:
    """Whether ``value`` at ``path`` is an address on a host under a partition suffix.

    A bare host with no port under a member naming a principal is a service principal
    (``states.amazonaws.com``), an identifier no customer dials.
    """
    if _PRINCIPAL_MEMBER_RE.search(path) and _HOSTNAME_RE.fullmatch(value):
        return False
    return _is_aws_host_form(value)


def _is_aws_host_form(value: str) -> bool:
    """Whether ``value`` is a bare ``host[:port][/path]`` on a host under a partition suffix."""
    host_path = _HOST_PATH_RE.fullmatch(value)
    host, port = _split_port(host_path.group(1) if host_path else value)
    return (
        (not port or port.isdigit())
        and bool(_HOSTNAME_RE.fullmatch(host))
        and under_partition(host)
    )


_HOST_PIECE_RE = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::\d+)?")


def _hosts(address: str) -> list[str]:
    """The hosts of a URL, or of a bare ``host[:port]`` list with or without a path.

    A value whose pieces are not all host-shaped (a JSON document, prose) names no host: ``[]``.
    """
    url = _URL_RE.fullmatch(address)
    if url:
        authority = url.group(2).rpartition("@")[2]
    else:
        host_path = _HOST_PATH_RE.fullmatch(address)
        authority = host_path.group(1) if host_path else address
        if not all(_HOST_PIECE_RE.fullmatch(h) for h in authority.split(",")):
            return []
    return [_split_port(h)[0] for h in authority.split(",")]


def grade_published(
    expected,
    actual,
    goldens: Mapping[str, list[Golden]],
    echoed: frozenset[str],
    ignore: list[str],
    own: OwnHosts,
    path: str = "$",
    hosted: frozenset[str] = frozenset(),
    overridden: frozenset[str] = frozenset(),
    minted: frozenset[str] = frozenset(),
) -> tuple[object, list[dict[str, str]]]:
    """``actual`` with each graded address replaced by its golden, and its violations.

    A published address passes on an own host naming an address golden's resource, or equal to a
    constant golden; else it is a ``{field, reason, value_class, host}`` violation.
    """
    violations: list[dict[str, str]] = []

    def violated(at: str, value: str, reason: str) -> None:
        violations.append(
            {
                "field": at,
                "reason": reason,
                "value_class": value_class(value),
                "host": host_pattern(value),
            }
        )

    def grade(value, at: str):
        if isinstance(value, dict):
            return {k: grade(v, f"{at}.{k}") for k, v in value.items()}
        if isinstance(value, list):
            return [grade(v, f"{at}[{i}]") for i, v in enumerate(value)]
        candidates = goldens.get(_wildcard(at), [])
        overridden_at = _names_path(overridden, at)
        echo = isinstance(value, str) and echoes(value, echoed)
        if (
            not isinstance(value, str)
            or _ignored(at, ignore)
            or (echo and value not in minted)
            or not (
                (_DIALED_URL_RE.match(value) and (candidates or not _third_party_page(value)))
                or _names_path(hosted, at)
                or (
                    _is_aws_host_address(value, at)
                    if overridden_at or not candidates
                    else any(g.address for g in candidates) and _address_shaped(value)
                )
                or _unmasked_published(value, own)
            )
            or is_ip_literal(_split_port(value)[0])
        ):
            return value
        if any(g.constant and g.value == value for g in candidates):
            return value
        # An override replaces the comparison with a constant golden (a recorded id), so there a
        # value is held only to the resource of a golden naming a binding.
        addresses = [g for g in candidates if g.address and not (overridden_at and g.constant)]
        aligned = _at(expected, at, addresses[0].value) if addresses else value
        if (problem := own.problem(value)) is not None:
            violated(at, value, problem[0])
            return value if overridden_at else aligned
        if echo or not addresses:
            return value
        family = _family(value)
        for g in addresses:
            if (
                _family(g.value) == family
                and own.identity_problem(g.value, value, g.resource) is None
            ):
                return value if overridden_at else g.value
        if _family(aligned) != family:
            return value  # the diff grades the scheme family, as masking keeps it
        resource = next((g.resource for g in addresses if g.value == aligned), ())
        violated(at, value, own.identity_problem(aligned, value, resource) or NOT_IDENTIFIED)
        return value if overridden_at else aligned

    return grade(actual, path), violations


def echoes(value: str, echoed: frozenset[str]) -> bool:
    """Whether a request sent ``value`` whole: as a string, or as a token inside one."""
    edge = r"[\s\"'<>,;=&?()\[\]{}]"
    token = re.compile(rf"(?:^|(?<={edge})){re.escape(value)}(?=$|{edge})")
    return any(value == sent or token.search(sent) for sent in echoed)


def _family(value: str) -> str:
    """The scheme family of a URL (``https`` is ``http``), ``""`` for a bare host."""
    url = _URL_RE.fullmatch(value)
    return scheme_family(url.group(1).lower()) if url else ""


def _address_shaped(value: str) -> bool:
    """Whether ``value`` is a URL or names only hostnames and IPs, each with at most a numeric port.

    An ARN, an account id or a ``name:tag`` is not; a hostname's last label holds a letter.
    """
    if _URL_RE.fullmatch(value):
        return True
    host_path = _HOST_PATH_RE.fullmatch(value)
    for host, port in map(_split_port, (host_path.group(1) if host_path else value).split(",")):
        name = host.removeprefix("*.")
        hostname = _HOSTNAME_RE.fullmatch(name) and not name.rpartition(".")[2].isdigit()
        if (port and not port.isdigit()) or not (hostname or is_ip_literal(host)):
            return False
    return True


#: Top-level labels of special-use names (RFC 6761, RFC 8375, ICANN's ``internal``): no third
#: party's public page sits under one.
_SPECIAL_USE_TLDS = frozenset(
    {"localhost", "local", "internal", "test", "invalid", "example", "arpa"}
)


def _third_party_page(url: str) -> bool:
    """Whether a URL is a third party's public page: no address an emulator publishes for itself.

    Its every host is a public DNS name (two labels or more, a top-level label of letters, not a
    special-use one) on the scheme's default port, and not one masking takes for an AWS endpoint.
    """
    url_match = _URL_RE.fullmatch(url)
    if not url_match:
        return False
    default = str(DEFAULT_PORTS.get(url_match.group(1).lower()))
    for host, port in map(_split_port, url_match.group(2).rpartition("@")[2].split(",")):
        labels = host.lower().rstrip(".").split(".")
        if (
            port not in ("", default)
            or len(labels) < 2
            or not labels[-1].isalpha()
            or labels[-1] in _SPECIAL_USE_TLDS
            or _is_endpoint(host)
            or under_partition(host)
        ):
            return False
    return True


def _names_path(paths: frozenset[str], at: str) -> bool:
    """Whether an override path in ``paths`` names ``at``: its own index, or any one as ``[*]``."""
    return at in paths or any(matcher.fullmatch(at) for matcher in _wild_paths(frozenset(paths)))


@functools.lru_cache(maxsize=64)
def _wild_paths(paths: frozenset[str]) -> tuple[re.Pattern, ...]:
    """The ``[*]`` paths among ``paths`` as matchers, built once per set rather than per value."""
    return tuple(_wild_re(p) for p in paths if "[*]" in p)


def _unmasked_published(value: str, own: OwnHosts) -> bool:
    """Whether masking skips ``value`` though it is published: on an own name or a name under an IP.

    A URL, or a bare ``host[:port]`` with or without a path; masking takes neither for an address.
    """
    hosts = _hosts(value)
    return all(hosts) and any(name_under_ip(h) or own.owns(h) for h in hosts)


def _ignored(path: str, ignore: list[str]) -> bool:
    """Whether ``path`` or a path above it is ignored (``ignored``)."""
    cuts = [m.start() for m in re.finditer(r"[.\[]", path)][1:] + [len(path)]
    return any(ignored(path[:cut], ignore) for cut in cuts)


def _string_leaves(value, path: str):
    """``(path, value)`` for every string below ``value``."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _string_leaves(item, f"{path}.{key}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _string_leaves(item, f"{path}[{i}]")
    elif isinstance(value, str):
        yield path, value


def _at(value, path: str, default: str) -> str:
    """The string at ``path`` (``$.a[0].b``) in ``value``, else ``default``."""
    for key, index in re.findall(r"\.([^.\[]+)|\[(\d+)\]", path.removeprefix("$")):
        if index and isinstance(value, list) and int(index) < len(value):
            value = value[int(index)]
        elif key and isinstance(value, dict) and key in value:
            value = value[key]
        else:
            return default
    return value if isinstance(value, str) else default


class UnknownPolicy(ValueError):
    """A wire fidelity test names a match policy the engine does not implement: a test defect."""


def policy_defect(path: str, policy) -> str | None:
    """Why the engine cannot apply ``policy`` at ``path``, or ``None`` when it can."""
    if policy == "expect_absent" and path.startswith("$headers.") and "*" in path:
        if _ABSENT_HEADER_RE.fullmatch(path):
            return None
        return f"expect_absent header path {path!r} may end in one '*', after a name character"
    if policy in ("ignore", "type", "expect_absent") or policy in _SCALAR_POLICIES:
        return None
    if policy in _STRUCTURAL_POLICIES:
        if path.startswith("$headers."):
            return f"match policy {policy!r} does not apply to header {path}"
        return None
    if pages_exact_steps(policy) is not None:
        if path.startswith("$headers."):
            return f"match policy {policy!r} does not apply to header {path}"
        return None
    if isinstance(policy, str) and policy.startswith(PAGES_EXACT_PREFIX):
        return f"match policy {policy!r} must name earlier steps as <index>[,<index>...]"
    if isinstance(policy, str) and policy.startswith(ARRAY_EXCLUDES_PREFIX):
        if array_excludes_elements(policy) is None:
            return (
                f"match policy {policy!r} must list excluded elements as a non-empty JSON array "
                f"of values holding no null and no empty object or list, which match anything"
            )
        if path.startswith("$headers."):
            return f"match policy {policy!r} does not apply to header {path}"
        return None
    if isinstance(policy, str) and policy.startswith("shape:regex:") and policy != "shape:regex:":
        try:
            re.compile(resolve_domain(policy[len("shape:regex:") :]))
        except re.error as e:
            return f"invalid regex in match policy {policy!r}: {e}"
        return None
    return f"unknown match policy {policy!r}"


def array_excludes_elements(policy) -> list | None:
    """The elements a ``shape:array-excludes:<json array>`` policy excludes, or None otherwise."""
    if not isinstance(policy, str) or not policy.startswith(ARRAY_EXCLUDES_PREFIX):
        return None
    try:
        elements = json.loads(policy[len(ARRAY_EXCLUDES_PREFIX) :])
    except ValueError:
        return None
    if not isinstance(elements, list) or not elements or not all(map(_definite, elements)):
        return None
    return elements


def _definite(element) -> bool:
    """Whether an excluded element names something: no null, ``{}`` or ``[]`` anywhere in it.

    Elements match by subset, so an empty collection matches every element of its kind, and a
    null member matches an element lacking the key.
    """
    if isinstance(element, dict):
        return bool(element) and all(_definite(v) for v in element.values())
    if isinstance(element, list):
        return bool(element) and all(_definite(v) for v in element)
    return element is not None


def _absent_passes(policy) -> bool:
    return policy in _ABSENT_PASSES or array_excludes_elements(policy) is not None


def _is_array_excludes(policy) -> bool:
    return policy == "shape:array-excludes" or array_excludes_elements(policy) is not None


@functools.cache
def _wild_re(pattern: str) -> re.Pattern:
    return re.compile(re.escape(pattern).replace(r"\[\*\]", r"\[\d+\]"))


_PATH_SEGMENT_RE = re.compile(r"\.[^.\[]+|\[(?:\d+|\*)\]")


def _wild_overrides(overrides: dict) -> list[tuple[re.Pattern, object]]:
    """The denylist and ``expect_absent`` policies whose path holds ``[*]``, in policy order."""
    return [
        (_wild_re(pattern), policy)
        for pattern, policy in overrides.items()
        if "[*]" in pattern and (_is_array_excludes(policy) or policy == "expect_absent")
    ]


def _actual_only_prefixes(overrides: dict) -> list[re.Pattern]:
    """Each proper prefix path of a policy that grades the actual alone, as a matcher."""
    prefixes = []
    for pattern, policy in overrides.items():
        if _grades_actual_only(policy):
            segments = _PATH_SEGMENT_RE.findall(pattern[1:])
            prefixes.extend(_wild_re("$" + "".join(segments[:k])) for k in range(1, len(segments)))
    return prefixes


class _Policies(dict):
    """A wire fidelity test's ``path -> policy`` map, its wildcard lookups built once.

    A large list's policy names every element, so scanning the map on each lookup is quadratic.
    The map is read-only once built.
    """

    def __init__(self, overrides: list[dict]):
        super().__init__((o["path"], o["policy"]) for o in overrides)
        self.wild = _wild_overrides(self)
        self.actual_only_prefixes = _actual_only_prefixes(self)


def _override(path: str, overrides: dict):
    """``path``'s policy: its own, else a denylist or ``expect_absent`` one matching ``[*]``."""
    if path in overrides:
        return overrides[path]
    if "[" in path:
        wild = overrides.wild if isinstance(overrides, _Policies) else _wild_overrides(overrides)
        for matcher, policy in wild:
            if matcher.fullmatch(path):
                return policy
    return None


def _grades_actual_only(policy) -> bool:
    """Whether ``policy`` grades the actual alone: ``expect_absent`` or an argument denylist."""
    return policy == "expect_absent" or array_excludes_elements(policy) is not None


def _actual_only_below(path: str, overrides: dict) -> bool:
    """Whether a path whose policy grades the actual alone lies strictly below ``path``."""
    if isinstance(overrides, _Policies):
        prefixes = overrides.actual_only_prefixes
    else:
        prefixes = _actual_only_prefixes(overrides)
    return any(matcher.fullmatch(path) for matcher in prefixes)


def pages_exact_steps(policy) -> list[int] | None:
    """The earlier step indices a ``shape:pages-exact`` policy names, or None for another policy."""
    if not isinstance(policy, str) or not policy.startswith(PAGES_EXACT_PREFIX):
        return None
    spec = policy[len(PAGES_EXACT_PREFIX) :]
    return [int(i) for i in spec.split(",")] if _PAGES_EXACT_RE.fullmatch(spec) else None


def member_items(value) -> list | None:
    """The items an XML ``{"member": ...}`` list wrapper holds, or ``None`` for another value.

    One member is one item; an absent, ``null``, ``""`` or ``{}`` member holds none.
    """
    if not isinstance(value, dict) or set(value) != {"member"}:
        return None
    inner = value["member"]
    if isinstance(inner, list):
        return inner
    return [] if inner in (None, "", {}) else [inner]


def _pages_list(path: str, value, xml: bool = False) -> tuple[str, object]:
    """``value`` graded as a list, and the path its items sit under.

    An XML wrapper's items sit under ``<path>.member``; one XML item at a ``.member`` path is one.
    In an ``xml`` body any other value is one item, or none when empty; else it is returned as is.
    """
    if path.endswith(".member") and value is not None and not isinstance(value, list):
        return path, member_items({"member": value})
    items = member_items(value)
    if items is not None:
        return f"{path}.member", items
    return (path, member_items({"member": value})) if xml else (path, value)


def _pages_lists(path: str, expected, actual, xml: bool = False) -> tuple[str, object, object]:
    """Both sides as ``_pages_list`` grades them, and the path their items sit under.

    A golden scalar other than ``""`` stays as it is: it is a placeholder, not an item to match.
    """
    scalar = isinstance(expected, str | int | float | bool) and expected != ""
    expected_path, expected = _pages_list(path, expected, xml and not scalar)
    actual_path, actual = _pages_list(path, actual, xml)
    return (expected_path if expected_path != path else actual_path), expected, actual


def bare_error_code(raw: str) -> str:
    """An error code without its ``http://...#`` URL form, ``:`` suffix or ``#`` namespace."""
    raw = raw.strip()
    if raw.lower().startswith(("http://", "https://")):
        return raw.rsplit("#", 1)[1].split(":", 1)[0].strip() if "#" in raw else ""
    return raw.split(":", 1)[0].rsplit("#", 1)[-1].strip()


def diff_bodies(
    expected,
    actual,
    ignore: list[str],
    overrides: list[dict],
    shape_only: bool = False,
    page_tokens: frozenset[str] = frozenset(),
    xml: bool = False,
    message_case_free: bool = False,
) -> list[tuple[str, str]]:
    """``(path, reason)`` for every divergence of ``actual`` from ``expected``.

    Differences an SDK cannot see pass: a top-level ``__type`` naming the same code, a nested
    ``__type`` type hint (``_type_hint``), an absent page token where the golden has ``""``, and
    with ``message_case_free`` the case of the top-level message key, whose text is still graded.
    In an ``xml`` body an unordered, excludes, ``shape:list`` or ``shape``-mode list may be one
    item, or ``""``, ``{}`` or ``null`` for none.
    """
    if _is_empty_body(actual) and not _is_empty_body(expected):
        return [("$", "empty_body")]
    diffs: list[tuple[str, str]] = []
    policies = _Policies(overrides)
    _diff("$", expected, actual, ignore, policies, diffs, shape_only, xml)
    if message_case_free:
        diffs = _message_text_diffs(diffs, expected, actual, ignore, policies, shape_only)
    return [d for d in diffs if not _sdk_invisible(d, expected, actual, page_tokens)]


#: The error message keys botocore's JSON and REST-JSON parsers read: ``message``, else ``Message``.
_MESSAGE_KEYS = {"$.message": "Message", "$.Message": "message"}


def message_key_twin(path: str, body) -> str | None:
    """The other-case path of a top-level ``message``/``Message`` that ``body`` lacks, if it has it.

    Where a JSON or REST-JSON error body holds the message under the other case, the diff grades
    the text there (``diff_bodies``, ``message_case_free``).
    """
    twin = _MESSAGE_KEYS.get(path)
    if twin is None or not isinstance(body, dict) or path[2:] in body or twin not in body:
        return None
    return f"$.{twin}"


def _message_text_diffs(diffs, expected, actual, ignore, policies, shape_only):
    """``diffs`` with a ``missing`` top-level message graded on the text under its other case."""
    graded: list[tuple[str, str]] = []
    for path, reason in diffs:
        twin = message_key_twin(path, actual) if reason == "missing" else None
        if twin is None:
            graded.append((path, reason))
        else:
            _diff(
                path,
                value_at(expected, path),
                value_at(actual, twin),
                ignore,
                policies,
                graded,
                shape_only,
            )
    return graded


def diff_actual_only(
    actual, ignore: list[str], overrides: list[dict], xml: bool = False
) -> list[tuple[str, str]]:
    """``(path, reason)`` for each policy that grades ``actual`` alone, for a step with no golden.

    ``expect_absent`` and ``shape:array-excludes:<json array>`` need no golden value to grade.
    """
    diffs: list[tuple[str, str]] = []
    if isinstance(actual, dict):
        policies = _Policies(overrides)
        for key, value in actual.items():
            _actual_only(f"$.{key}", value, ignore, policies, diffs, False, xml)
    return diffs


def _sdk_invisible(diff: tuple[str, str], expected, actual, page_tokens: frozenset[str]) -> bool:
    path, reason = diff
    if reason == "value_mismatch" and path == "$.__type":
        exp, act = value_at(expected, path), value_at(actual, path)
        return (
            isinstance(exp, str)
            and isinstance(act, str)
            and bare_error_code(exp) == bare_error_code(act) != ""
        )
    if reason == "missing" and path[2:] in page_tokens and path.startswith("$."):
        return value_at(expected, path) == ""
    return False


#: What a failed step diverged on, in the order a step lists them.
DIMENSIONS = ("status", "code", "message", "field", "header", "other")

#: Reasons the replay gives, not the diff: a poll that ended unmet or capped, a spent test
#: budget, a page walk that failed.
_REPLAY_REASON_PREFIXES = ("poll ", "poll:", "wire fidelity test budget ", "paginate:")

#: The diff reason of a body answered where AWS answered an empty one.
UNEXPECTED_BODY = "unexpected_body"
_CODE_LEAVES = frozenset({"__type", "code", "Code", "errorCode", "ErrorCode"})
_MESSAGE_LEAVES = frozenset({"message", "Message", "errorMessage", "ErrorMessage"})
_ERROR_ENVELOPES = frozenset({"Error", "Errors", "ErrorResponse", "Response"})
#: An index or element selector in a diff path.
_SELECTOR_RE = re.compile(r"\[(?:[^\]\"]|\"(?:[^\"\\]|\\.)*\")*\]")


def dimension(path: str, reason: str, *, error_step: bool) -> str:
    """The dimension one ``(path, reason)`` diff diverged on, other than ``status``.

    ``other`` for a replay reason; a header is ``code`` when it names the error type, else
    ``header``; on an ``error_step`` (graded status 300 or more) an error code, a missing or
    empty error envelope, or an error message is ``code`` or ``message``; the rest, including an
    unexpected body, is ``field``.
    """
    if reason.startswith(_REPLAY_REASON_PREFIXES):
        return "other"
    if path.startswith("$headers."):
        return "code" if path[len("$headers.") :].lower() in _ERROR_TYPE_HEADERS else "header"
    if not error_step or reason == UNEXPECTED_BODY:
        return "field"
    names = _SELECTOR_RE.sub("", path).split(".")
    leaf = names[-1]
    if leaf in _CODE_LEAVES or all(name in _ERROR_ENVELOPES for name in names[1:]):
        return "code"
    if leaf == "Type" and _ERROR_ENVELOPES.intersection(names):
        return "code"
    return "message" if leaf in _MESSAGE_LEAVES else "field"


def bodiless_status(status: int | None) -> bool:
    """Is ``status`` one whose Content-Length grades nothing (1xx, 204, 304)?

    RFC 9110 §8.6: a server must not send Content-Length on a 1xx or 204 answer, and on a 304
    it may send the length the 200 would have had, or nothing.
    """
    return isinstance(status, int) and (100 <= status < 200 or status in (204, 304))


def diff_headers(
    expected_headers: dict,
    actual_headers: dict[str, str],
    ignore: list[str],
    overrides: list[dict],
    *,
    status: int | None = None,
) -> list[tuple[str, str]]:
    """Diff expected response headers against actual ones (lowercased names).

    On a ``bodiless_status`` (the step's graded ``status``), ``content-length`` is not graded.
    """
    override_map = {o["path"]: o["policy"] for o in overrides}
    expected_absent = header_absence(overrides, ignore)
    diffs = []
    for name, expected in expected_headers.items():
        path = f"$headers.{name}"
        policy = override_map.get(path)
        # A header expected absent is graded by ``_absent_present``, or ignored, in any case.
        if path in ignore or policy in ("ignore", "expect_absent") or expected_absent(name):
            continue
        if name.lower() == "content-length" and bodiless_status(status):
            continue
        actual = actual_headers.get(name.lower())
        if actual is None:
            diffs.append((path, "missing"))
        elif policy == "type":
            if _json_type(expected) != _json_type(actual):
                diffs.append((path, "shape_mismatch"))
        elif policy in _STRUCTURAL_POLICIES or array_excludes_elements(policy) is not None:
            raise UnknownPolicy(f"match policy {policy!r} does not apply to header {path}")
        elif policy:
            if not _shape_validates(policy, actual.strip()):
                diffs.append((path, "shape_mismatch"))
        elif not _header_values_match(name, expected, actual):
            diffs.append((path, "value_mismatch"))
    return diffs + _absent_present(actual_headers, expected_absent)


#: A header ``expect_absent`` path: a name, or a name prefix ending in ``*``.
_ABSENT_HEADER_RE = re.compile(r"\$headers\.[!#$%&'+.^_`|~0-9A-Za-z-]+\*?")


def absent_header_names(overrides: list[dict]) -> list[str]:
    """Lower-cased header names (a trailing ``*`` for a prefix) ``overrides`` expect absent."""
    return [
        o["path"][len("$headers.") :].lower()
        for o in overrides
        if o["policy"] == "expect_absent" and o["path"].startswith("$headers.")
    ]


def header_absence(overrides: list[dict], ignore: list[str]) -> Callable[[str], bool]:
    """Whether a header name is graded as expected absent, in any case.

    Its own override decides, else an ``expect_absent`` prefix ending in ``*``; a name its own
    override or ``ignore`` entry names is never graded absent by a prefix.
    """
    absent = absent_header_names(overrides)
    if not absent:
        return _never
    own = {o["path"].lower(): o["policy"] for o in overrides}
    ignored_names = {p.lower() for p in ignore}

    def expected_absent(name: str) -> bool:
        path = f"$headers.{name.lower()}"
        if path in ignored_names:
            return False
        if path in own:
            return own[path] == "expect_absent"
        return any(a.endswith("*") and name.lower().startswith(a[:-1]) for a in absent)

    return expected_absent


def _never(_name: str) -> bool:
    return False


def diff_absent_headers(
    actual_headers: dict[str, str], ignore: list[str], overrides: list[dict]
) -> list[tuple[str, str]]:
    """Each header the actual response carries that ``header_absence`` expects absent."""
    return _absent_present(actual_headers, header_absence(overrides, ignore))


def _absent_present(
    actual_headers: dict[str, str], expected_absent: Callable[[str], bool]
) -> list[tuple[str, str]]:
    return [
        (f"$headers.{name}", "unexpected_present")
        for name in sorted({k.lower() for k in actual_headers})
        if expected_absent(name)
    ]


def ignored(path: str, ignore: list[str]) -> bool:
    """Exact match, or an entry whose ``[*]`` matches any index."""
    if path in ignore:
        return True
    for pat in ignore:
        if "[*]" in pat and re.match(
            "^" + re.escape(pat).replace(r"\[\*\]", r"\[\d+\]") + "$", path
        ):
            return True
    return False


def _apply_policy(
    path, policy, expected, actual, ignore, overrides, diffs, shape_only, xml=False
) -> None:
    if policy == "ignore" or (expected is None and actual is None):
        return
    if policy in ("shape:array-unordered", "shape:array-unordered-exact"):
        exact = policy == "shape:array-unordered-exact"
        if xml:
            path, expected, actual = _pages_lists(path, expected, actual, xml)
        _diff_array_unordered(
            path, expected, actual, ignore, overrides, diffs, shape_only, exact, xml
        )
    elif pages_exact_steps(policy) is not None:
        items_path, expected, actual = _pages_lists(path, expected, actual)
        _diff_array_unordered(
            items_path, expected, actual, ignore, overrides, diffs, shape_only, True, xml
        )
    elif policy == "shape:array-excludes":
        if xml:
            path, expected, actual = _pages_lists(path, expected, actual, xml)
        _diff_array_excludes(path, expected, actual, ignore, overrides, diffs, shape_only, xml)
    elif (excluded := array_excludes_elements(policy)) is not None:
        if xml:
            path, actual = _pages_list(path, actual, xml)
        _diff_array_excludes(path, excluded, actual, ignore, overrides, diffs, shape_only, xml)
    elif policy == "type":
        if _json_type(expected) != _json_type(actual):
            diffs.append((path, "type_mismatch"))
    elif policy in ("shape:list", "shape:non-empty-list"):
        if xml:
            path, expected, actual = _pages_lists(path, expected, actual, xml)
        _diff_list_shape(path, policy, expected, actual, diffs)
    elif policy == "shape:json-document":
        if not _json_documents_match(expected, actual):
            diffs.append((path, "value_mismatch"))
    elif policy == "expect_absent":
        if actual is not None:  # an SDK reads null as absent; an absent key never recurses here
            diffs.append((path, "unexpected_present"))
    elif policy == "shape:map-exact":
        _diff_map_exact(path, expected, actual, ignore, overrides, diffs, shape_only, xml)
    elif not _shape_validates(policy, actual):
        diffs.append((path, "value_mismatch"))


def _diff(path, expected, actual, ignore, overrides, diffs, shape_only=False, xml=False) -> None:
    if ignored(path, ignore):
        return
    policy = _override(path, overrides)
    if policy is not None:
        _apply_policy(path, policy, expected, actual, ignore, overrides, diffs, shape_only, xml)
        return
    # `[]`, `{}` and `""` are different empties to an SDK caller; only `[]` vs `{"member": []}`
    # (the XML protocols' empty list) is the same value.
    exp_kind = _empty_collection_kind(expected)
    if exp_kind is not None and exp_kind == _empty_collection_kind(actual):
        return
    if shape_only and xml and _xml_list_forms(path, expected, actual):
        items_path, exp_items, act_items = _pages_lists(path, expected, actual, True)
        # A golden scalar placeholder stays a scalar, and keeps its type check below.
        if isinstance(exp_items, list) and isinstance(act_items, list):
            _diff_list(items_path, exp_items, act_items, ignore, overrides, diffs, shape_only, xml)
            return
    if _json_type(expected) != _json_type(actual):
        diffs.append((path, "type_mismatch"))
    elif isinstance(expected, dict):
        _diff_dict(path, expected, actual, ignore, overrides, diffs, shape_only, xml)
    elif isinstance(expected, list):
        _diff_list(path, expected, actual, ignore, overrides, diffs, shape_only, xml)
    elif not shape_only and expected != actual and not _same_json_document(expected, actual):
        diffs.append((path, "value_mismatch"))


def _json_document(value):
    """The JSON object or array a string holds, as an exact comparable form, or ``None``.

    Numbers keep their literal text and a duplicate key, ``NaN``, ``Infinity`` or a document too
    deep to compare is no document.
    """
    if not isinstance(value, str) or not value.lstrip().startswith(("{", "[")):
        return None
    try:
        doc = json.loads(
            value,
            parse_float=Decimal,
            parse_constant=_no_constant,
            object_pairs_hook=_unique_members,
        )
        return _exact(doc) if isinstance(doc, dict | list) else None
    except (ValueError, RecursionError):
        return None


def _no_constant(name: str):
    raise ValueError(f"{name} is not a JSON number")


def _unique_members(pairs: list) -> dict:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate member")
    return dict(pairs)


def _exact(value):
    """``value`` with its JSON type spelled out, so ``1``, ``1.0`` and ``true`` stay distinct."""
    if isinstance(value, dict):
        return ("object", frozenset((k, _exact(v)) for k, v in value.items()))
    if isinstance(value, list):
        return ("array", tuple(_exact(v) for v in value))
    if isinstance(value, Decimal):
        return ("decimal", str(value))
    return (type(value).__name__, value)


def _same_json_document(expected, actual) -> bool:
    """Whether two strings hold one JSON document: AWS compacts or pretty-prints a policy freely."""
    document = _json_document(expected)
    return document is not None and document == _json_document(actual)


def _xml_list_forms(path: str, expected, actual) -> bool:
    """Whether an XML golden list and the actual differ only in form: one item, or an empty wrapper.

    The golden is a list, a ``{"member": ...}`` wrapper or an item at a ``.member`` path, against
    an actual of another JSON type or ``{}``; or it is ``""`` against an actual list or wrapper.
    """
    if expected == "":
        return isinstance(actual, list) or member_items(actual) is not None
    wrapper = member_items(expected) is not None
    if not (
        isinstance(expected, list) or wrapper or (path.endswith(".member") and expected is not None)
    ):
        return False
    return _json_type(expected) != _json_type(actual) or (wrapper and actual == {})


def _type_hint(key: str, value) -> bool:
    """Whether a nested object's ``key`` is a serializer type hint, which no SDK reads."""
    return key == "__type" and isinstance(value, str) and _TYPE_HINT_RE.fullmatch(value) is not None


def _diff_dict(path, expected, actual, ignore, overrides, diffs, shape_only, xml=False) -> None:
    for key, value in expected.items():
        child = f"{path}.{key}"
        if ignored(child, ignore) or (path != "$" and _type_hint(key, value)):
            continue
        if key in actual:
            _diff(child, value, actual[key], ignore, overrides, diffs, shape_only, xml)
        # A golden null and an absent key are equivalent; an absent empty collection is not, since
        # SDK callers then raise KeyError. `expect_absent` is how a test expects absence.
        elif value is not None and not _absent_passes(_override(child, overrides)):
            diffs.append((child, "missing"))
    # `expect_absent` and an argument denylist need no golden value, so they grade a key only the
    # actual has.
    for key in actual:
        if key not in expected:
            _actual_only(f"{path}.{key}", actual[key], ignore, overrides, diffs, shape_only, xml)


def _actual_only(path, actual, ignore, overrides, diffs, shape_only, xml=False) -> None:
    """Apply each actual-only policy at or below ``path``, in a subtree only the actual holds.

    A present ``expect_absent`` key diverges, and so does a denied element.
    """
    if ignored(path, ignore):
        return
    policy = _override(path, overrides)
    if policy == "expect_absent":
        if actual is not None:
            diffs.append((path, "unexpected_present"))
    elif array_excludes_elements(policy) is not None:
        _apply_policy(path, policy, None, actual, ignore, overrides, diffs, shape_only, xml)
    elif _actual_only_below(path, overrides):
        if isinstance(actual, dict):
            for key, value in actual.items():
                _actual_only(f"{path}.{key}", value, ignore, overrides, diffs, shape_only, xml)
        elif isinstance(actual, list):
            for i, value in enumerate(actual):
                _actual_only(f"{path}[{i}]", value, ignore, overrides, diffs, shape_only, xml)


def _diff_list(path, expected, actual, ignore, overrides, diffs, shape_only, xml=False) -> None:
    if shape_only:
        required = _common_element_shape(expected)
        for i, element in enumerate(actual):
            if not _conforms_to_shape(element, required):
                diffs.append((f"{path}[{i}]", "type_mismatch"))
            elif _actual_only_below(f"{path}[{i}]", overrides):
                _actual_only(f"{path}[{i}]", element, ignore, overrides, diffs, shape_only, xml)
        return
    field = _identity_field(path, expected, actual, overrides)
    if field is not None:
        by_id = {_id_key(el[field]): el for el in actual}
        expected_ids = {_id_key(el[field]) for el in expected}
        for i, element in enumerate(expected):
            counterpart = by_id.get(_id_key(element[field]))
            if counterpart is None:
                diffs.append((f"{path}[{i}]", "missing"))
            else:
                _diff(
                    f"{path}[{i}]", element, counterpart, ignore, overrides, diffs, shape_only, xml
                )
        for i, element in enumerate(actual):
            if _id_key(element[field]) not in expected_ids:
                diffs.append((f"{path}[{i}]", "extra"))
        return
    common = min(len(expected), len(actual))
    for i in range(common):
        _diff(f"{path}[{i}]", expected[i], actual[i], ignore, overrides, diffs, shape_only, xml)
    diffs.extend((f"{path}[{i}]", "missing") for i in range(common, len(expected)))
    diffs.extend((f"{path}[{i}]", "extra") for i in range(common, len(actual)))


def _diff_array_unordered(
    path, expected, actual, ignore, overrides, diffs, shape_only=False, exact=False, xml=False
) -> None:
    """Every expected element must match a distinct actual one; ``exact`` also forbids leftovers.

    Matching is a maximum bipartite matching (Kuhn), not greedy: element comparison is subset-based,
    so one expected element can match several actual ones and greedy pairing reports false gaps.
    Pairs are compared on demand, likeliest first (same identity, same JSON, same index).
    """
    if not isinstance(actual, list):
        diffs.append((path, "type_mismatch"))
        return
    if not isinstance(expected, list):
        return
    field = _identity_field(path, expected, actual, overrides)
    by_id = {_id_key(el[field]): j for j, el in enumerate(actual)} if field else {}
    by_json: dict[str, list[int]] = {}
    for j, el in enumerate(actual):
        by_json.setdefault(json.dumps(el, sort_keys=True, default=str), []).append(j)
    matches: dict[tuple[int, int], bool] = {}

    expected_json = [json.dumps(el, sort_keys=True, default=str) for el in expected]
    candidates = _Candidates(actual) if not shape_only else None
    allowed_for: dict[int, set[int] | None] = {}

    def order(i: int):
        """Actual indices for expected ``i``, hinted ones first, each once, produced lazily.

        Indices that cannot match (``_Candidates``) are left out; the rest keep their order.
        """
        hints = by_json.get(expected_json[i], [])
        if field and (j := by_id.get(_id_key(expected[i][field]))) is not None:
            hints = [j, *hints]
        if i not in allowed_for:
            allowed_for[i] = (
                None
                if candidates is None
                else candidates.of(f"{path}[{i}]", expected[i], ignore, overrides)
            )
        allowed = allowed_for[i]
        rest = range(len(actual)) if allowed is None else sorted(allowed)
        given: set[int] = set()
        for j in itertools.chain(hints, [i], rest):
            if j < len(actual) and j not in given and (allowed is None or j in allowed):
                given.add(j)
                yield j

    def match(i: int, j: int) -> bool:
        if (i, j) not in matches:
            trial: list[tuple[str, str]] = []
            _diff(f"{path}[{i}]", expected[i], actual[j], ignore, overrides, trial, shape_only, xml)
            matches[(i, j)] = not trial
        return matches[(i, j)]

    owner: dict[int, int] = {}

    def augment(i: int, seen: set[int]) -> bool:
        for j in order(i):
            if j not in seen and match(i, j):
                seen.add(j)
                if j not in owner or augment(owner[j], seen):
                    owner[j] = i
                    return True
        return False

    unmatched = [i for i in range(len(expected)) if not augment(i, set())]
    free = [j for j in range(len(actual)) if j not in owner]
    # Reporting only: an unmatched element is paired with the free element of the same identity
    # and its field differences shown, rather than one `missing` plus one `extra`. Pass or fail is
    # unchanged, since an element that failed to match always differs from its counterpart.
    free_by_id = {_id_key(actual[j][field]): j for j in free} if field else {}
    for i in unmatched:
        label = _element_path(path, expected[i], i, field)
        j = free_by_id.pop(_id_key(expected[i][field]), None) if field else None
        if j is None:
            diffs.append((label, "missing"))
            continue
        trial: list[tuple[str, str]] = []
        _diff(f"{path}[{i}]", expected[i], actual[j], ignore, overrides, trial, shape_only, xml)
        diffs.extend((label + p[len(f"{path}[{i}]") :], r) for p, r in trial)
    if exact:
        paired = set(free) - set(free_by_id.values()) if field else set()
        diffs.extend(
            (_element_path(path, actual[j], j, field), "extra") for j in free if j not in paired
        )


class _Candidates:
    """The actual elements an expected object can match, from the scalars it holds exactly.

    Outside shape mode, a member with no policy, not ignored, holding a number, a boolean or a
    non-empty string that is no JSON document passes only on an equal value of the same JSON type
    under the same key (``_diff``). So an actual element differing there never matches, and the
    unordered match need not compare it.
    """

    def __init__(self, actual: list):
        self._actual = actual
        self._by_key: dict[str, dict[tuple[str, object], set[int]]] = {}

    def _holding(self, key: str, value) -> set[int]:
        index = self._by_key.get(key)
        if index is None:
            index = self._by_key[key] = {}
            for j, element in enumerate(self._actual):
                if isinstance(element, dict) and _exact_scalar(element.get(key)):
                    index.setdefault((_json_type(element[key]), element[key]), set()).add(j)
        return index.get((_json_type(value), value), set())

    def of(self, at: str, element, ignore: list[str], overrides: dict) -> set[int] | None:
        """The actual indices ``element`` at ``at`` can match, or None when any of them can."""
        if (
            not isinstance(element, dict)
            or _empty_collection_kind(element) is not None
            or ignored(at, ignore)
            or _override(at, overrides) is not None
        ):
            return None
        allowed: set[int] | None = None
        for key, value in element.items():
            child = f"{at}.{key}"
            if (
                not _exact_scalar(value)
                or _type_hint(key, value)
                or ignored(child, ignore)
                or _override(child, overrides) is not None
            ):
                continue
            holding = self._holding(key, value)
            allowed = holding if allowed is None else allowed & holding
            if not allowed:
                break
        return allowed


def _exact_scalar(value) -> bool:
    """Whether ``_diff`` grades ``value`` by equality alone: a number, boolean or plain string."""
    if isinstance(value, str):
        return bool(value) and not value.lstrip().startswith(("{", "["))
    return isinstance(value, bool | int | float)


def _diff_array_excludes(
    path, expected, actual, ignore, overrides, diffs, shape_only, xml=False
) -> None:
    """No actual element may match any expected one: what a test deleted is not listed after.

    A ``null`` list holds nothing, like an absent one. Elements match by value in every mode, so
    shape mode does not turn a denylist into a ban on every element with the same keys.
    """
    if actual is None:
        return
    if not isinstance(actual, list):
        diffs.append((path, "type_mismatch"))
        return
    excluded = expected if isinstance(expected, list) else []
    for j, act_el in enumerate(actual):
        for i, exp_el in enumerate(excluded):
            trial: list[tuple[str, str]] = []
            _diff(f"{path}[{i}]", exp_el, act_el, ignore, overrides, trial, False, xml)
            if not trial:
                diffs.append((f"{path}[{j}]", "unexpected_present"))
                break


def _element_path(path: str, element, index: int, field: str | None) -> str:
    """``path[field=<json>]`` naming the element by identity when there is one, else by index."""
    if field is None:
        return f"{path}[{index}]"
    return f"{path}[{field}={json.dumps(element[field])}]"


def value_at(body, path: str):
    """The value a diff path names, resolving ``[field=<json>]`` element selectors; else None."""
    if not path.startswith("$"):
        return None
    current = body
    for key, index, field, value in _PATH_STEP_RE.findall(path[1:]):
        if key:
            current = current.get(key) if isinstance(current, dict) else None
        elif index:
            i = int(index)
            current = current[i] if isinstance(current, list) and i < len(current) else None
        else:
            wanted = json.loads(value)
            current = (
                next(
                    (e for e in current or [] if isinstance(e, dict) and e.get(field) == wanted),
                    None,
                )
                if isinstance(current, list)
                else None
            )
        if current is None:
            return None
    return current


def _diff_map_exact(
    path, expected, actual, ignore, overrides, diffs, shape_only=False, xml=False
) -> None:
    """A map graded on its exact key set (tags, stage variables); values diff as usual."""
    if not isinstance(actual, dict) or not isinstance(expected, dict):
        diffs.append((path, "type_mismatch"))
        return
    for key, value in expected.items():
        child = f"{path}.{key}"
        if ignored(child, ignore):
            continue
        if key in actual:
            _diff(child, value, actual[key], ignore, overrides, diffs, shape_only, xml)
        elif value is not None:
            diffs.append((child, "missing"))
    for key in actual:
        child = f"{path}.{key}"
        if key not in expected and not ignored(child, ignore):
            diffs.append((child, "extra"))


def _diff_list_shape(path: str, policy: str, expected, actual, diffs: list) -> None:
    if not isinstance(actual, list):
        diffs.append((path, "type_mismatch"))
        return
    if policy == "shape:non-empty-list" and not actual:
        diffs.append((path, "value_mismatch"))
        return
    required = _common_element_shape(expected if isinstance(expected, list) else [])
    for i, element in enumerate(actual):
        if not _conforms_to_shape(element, required):
            diffs.append((f"{path}[{i}]", "value_mismatch"))
            return


def _id_key(value) -> str:
    return f"s:{value}" if isinstance(value, str) else f"i:{value}"


def _has_unique_identities(field: str, elements: list) -> bool:
    keys = []
    for element in elements:
        if not isinstance(element, dict) or field not in element:
            return False
        value = element[field]
        if isinstance(value, bool) or not isinstance(value, str | int):
            return False
        keys.append(_id_key(value))
    return len(set(keys)) == len(keys)


def _identity_field(path: str, expected: list, actual: list, overrides: dict) -> str | None:
    if not expected or not actual:
        return None
    for field in _IDENTITY_FIELDS:
        if (
            _has_unique_identities(field, expected)
            and _has_unique_identities(field, actual)
            and not any(
                f"{path}[{i}].{field}" in overrides for i in range(max(len(expected), len(actual)))
            )
        ):
            return field
    return None


def _json_type(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object"


def _is_empty_body(value) -> bool:
    return value is None or (isinstance(value, dict | list | str) and len(value) == 0)


def _empty_collection_kind(value) -> str | None:
    """``"list"``, ``"map"`` or ``"str"`` for an empty value, else ``None``."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, list | str):
        return None if value else ("list" if isinstance(value, list) else "str")
    if isinstance(value, dict):
        if not value:
            return "map"
        return "list" if len(value) == 1 and value.get("member") == [] else None
    return None


def _shape_validates(policy: str, actual) -> bool:
    """Whether ``actual`` satisfies a scalar shape policy; an unknown policy raises."""
    if policy == "shape:arn":
        return isinstance(actual, str) and bool(ARN_RE.fullmatch(actual))
    if policy == "shape:hostname":
        return isinstance(actual, str) and bool(_HOSTNAME_RE.fullmatch(actual))
    if policy == "shape:url":
        return isinstance(actual, str) and _is_url(actual)
    if policy == "shape:uuid":
        return isinstance(actual, str) and bool(UUID_RE.fullmatch(actual))
    if policy == "shape:timestamp-iso8601":
        return isinstance(actual, str) and bool(ISO8601_RE.fullmatch(actual))
    if policy == "shape:timestamp-epoch":
        return _is_epoch(actual)
    if policy == "shape:timestamp-epoch-ms":
        return _is_epoch(actual) and _fraction_digits(actual) <= 3
    if policy == "shape:integer":
        return _is_integer(actual)
    if policy == "shape:number":
        return _is_number(actual)
    if policy == "shape:boolean":
        return isinstance(actual, bool)
    if policy.startswith("shape:regex:") and policy != "shape:regex:":
        try:
            pattern = re.compile(policy[len("shape:regex:") :])
        except re.error as e:
            raise UnknownPolicy(f"invalid regex in match policy {policy!r}: {e}") from e
        if not isinstance(actual, str):
            return False
        return bool(pattern.fullmatch(actual) or pattern.fullmatch(_as_tls_url(actual)))
    raise UnknownPolicy(f"unknown match policy {policy!r}")


def _is_url(value: str) -> bool:
    """An absolute ``http(s)``/``ws(s)`` URL whose host is a DNS name or an IP literal."""
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises on a malformed port
    except ValueError:
        return False
    host = parts.hostname or ""
    return parts.scheme.lower() in _DIALED_SCHEMES and (
        bool(_HOSTNAME_RE.fullmatch(host)) or is_ip_literal(host)
    )


def _as_tls_url(value: str) -> str:
    """An ``http``/``ws`` URL on an emulator's own host under its TLS scheme, else ``value``.

    An emulator served over plain HTTP answers with its own scheme where AWS answers ``https``.
    """
    scheme, sep, rest = value.partition("://")
    tls = _PLAIN_TO_TLS.get(scheme.lower())
    if (
        not sep
        or tls is None
        or not _is_emulator_authority(re.split(r"[/?#]", rest, maxsplit=1)[0])
    ):
        return value
    return f"{tls}://{rest}"


def _as_float(actual) -> float | None:
    """``actual`` as a float when it is a JSON number or numeric string (never a bool)."""
    if isinstance(actual, bool):
        return None
    if isinstance(actual, int | float):
        return float(actual)
    if isinstance(actual, str):
        try:
            return float(actual)
        except ValueError:
            return None
    return None


def _is_number(actual) -> bool:
    return _as_float(actual) is not None


def _is_integer(actual) -> bool:
    if isinstance(actual, bool | float):
        return False
    if isinstance(actual, int):
        return True
    if isinstance(actual, str):
        try:
            int(actual)
            return True
        except ValueError:
            return False
    return False


def _fraction_digits(actual) -> int:
    """Decimal places a body number's JSON literal (else its repr) carries, trailing zeros aside.

    Called only on a value ``_is_epoch`` accepted, so the literal is a finite number.
    """
    literal = getattr(actual, "literal", None)
    if literal is None:
        literal = actual.strip() if isinstance(actual, str) else repr(actual)
    _, digits, exponent = Decimal(literal).as_tuple()  # exact: no context rounding
    zeros = len(digits) - len("".join(map(str, digits)).rstrip("0"))
    return 0 if zeros == len(digits) else max(0, -exponent - zeros)


def _is_epoch(actual) -> bool:
    value = _as_float(actual)
    return value is not None and math.isfinite(value) and value >= 0.0


def _json_documents_match(expected, actual) -> bool:
    """Whether two values agree as JSON documents, parsing string forms."""

    def as_doc(value):
        if isinstance(value, str):
            try:
                return True, json.loads(value)
            except (ValueError, RecursionError):
                return False, None
        return True, value

    (exp_ok, exp_doc), (act_ok, act_doc) = as_doc(expected), as_doc(actual)
    return exp_doc == act_doc if exp_ok and act_ok else expected == actual


def _shape_of(value):
    if isinstance(value, dict):
        # Only list elements are shaped, never the body root, so every `__type` here is nested.
        # A golden null member equals an absent one, so it requires nothing.
        return (
            "object",
            {k: _shape_of(v) for k, v in value.items() if v is not None and not _type_hint(k, v)},
        )
    if isinstance(value, list):
        return ("array", _common_element_shape(value))
    return _SHAPE_SCALAR


def _merge_shapes(shapes: list):
    if not shapes:
        return _SHAPE_ANY
    kinds = {s[0] for s in shapes}
    if kinds == {"object"}:
        common = set.intersection(*(set(s[1]) for s in shapes))
        return ("object", {k: _merge_shapes([s[1][k] for s in shapes]) for k in common})
    if kinds == {"array"}:
        return ("array", _merge_shapes([s[1] for s in shapes]))
    return _SHAPE_SCALAR if kinds == {"scalar"} else _SHAPE_ANY


def _common_element_shape(elements: list):
    return _merge_shapes([_shape_of(e) for e in elements])


def _conforms_to_shape(value, shape) -> bool:
    kind = shape[0]
    if kind == "any":
        return True
    if kind == "scalar":
        return not isinstance(value, dict | list)
    if kind == "object":
        return isinstance(value, dict) and all(
            key in value and _conforms_to_shape(value[key], sub) for key, sub in shape[1].items()
        )
    return isinstance(value, list) and all(_conforms_to_shape(i, shape[1]) for i in value)


def _parse_media_type(value: str) -> tuple[str, dict[str, str]]:
    head, _, tail = value.partition(";")
    params: dict[str, str] = {}
    for part in tail.split(";") if tail else []:
        raw_name, sep, raw_value = part.strip().partition("=")
        name = raw_name.strip().lower()
        if name:
            param = raw_value.strip().strip('"') if sep else ""
            params[name] = param.lower() if name == "charset" else param
    return head.strip().lower(), params


def _header_values_match(name: str, expected, actual: str) -> bool:
    lower = name.strip().lower()
    if not isinstance(expected, str):
        return expected == actual
    if lower == "content-type":
        (exp_essence, exp_params), (act_essence, act_params) = (
            _parse_media_type(expected),
            _parse_media_type(actual),
        )
        exp_essence, act_essence = (_XML_MEDIA.get(e, e) for e in (exp_essence, act_essence))
        return exp_essence == act_essence and all(
            act_params.get(k) == v for k, v in exp_params.items()
        )
    if lower in _ERROR_TYPE_HEADERS:
        return expected.partition(":")[0].strip() == actual.partition(":")[0].strip()
    return expected.strip() == actual.strip()
