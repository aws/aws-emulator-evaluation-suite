"""Replay ``sim2real-fixture/v3`` documents against an emulator and grade every step."""

import base64
import copy
import dataclasses
import json
import logging
import math
import re
import secrets
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from types import SimpleNamespace

from fidelity_tests_runner.budget import is_positive_seconds
from fidelity_tests_runner.contract.facts import PHASE_ORG, TRUSTED_ACCESS_TAG
from fidelity_tests_runner.prerequisites import declaration_defect, prepare_fixture
from fidelity_tests_runner.published import OwnHosts
from fidelity_tests_runner.target import UNROUTABLE_ERROR_CODES, looks_like_not_up

from .auth import auth_defect, redact_query_auth
from .caller import addressed_region
from .diff import (
    ARRAY_EXCLUDES_PREFIX,
    DOMAIN_TOKEN,
    IDENTIFIER_POLICIES,
    UNEXPECTED_BODY,
    absent_header_names,
    array_excludes_elements,
    bare_error_code,
    diff_absent_headers,
    diff_actual_only,
    diff_bodies,
    diff_headers,
    dimension,
    echoes,
    environment_exempt,
    grade_published,
    mask_environment,
    member_items,
    message_key_twin,
    pages_exact_steps,
    policy_defect,
    published_goldens,
    resolve_domain,
    resolve_own_policy,
    value_at,
)
from .encoding import header_body, is_header_body
from .paginate import (
    follow,
    message_case_free,
    page_token_names,
    spec_defect,
    xml_protocol,
)
from .placeholders import (
    JSONPATH_RE,
    PLACEHOLDER_RE,
    UnresolvedBinding,
    jsonpath_get,
    omit_members,
    referenced,
    substitute,
)
from .scoring import StepVerdict, score_verdicts

logger = logging.getLogger("fidelity_tests_runner.wire.replay")

SCHEMA_V3 = "sim2real-fixture/v3"

#: Emit a progress log line every this many wire fidelity tests (and on the last one).
REPLAY_PROGRESS_EVERY = 25

#: A wire fidelity test's wall budget for its steps on an emulator: authored waits run in full.
FIXTURE_BUDGET_S = 600.0

#: Recorded in place of a streaming body that could not be captured, after an optional recorder
#: prefix. A golden holding it is not an expectation, so such a step is graded on status alone.
STREAMING_BODY_PLACEHOLDER = "streaming-body-placeholder"
_STREAMING_BODY_RE = re.compile(r"(?:[a-z0-9]+-)?" + STREAMING_BODY_PLACEHOLDER)


def is_streaming_placeholder(value) -> bool:
    """Whether ``value`` is the placeholder recorded for an uncaptured streaming body."""
    return isinstance(value, str) and _STREAMING_BODY_RE.fullmatch(value) is not None


#: S3 UploadPart rejects parts under 5 MiB, so a placeholder part body is replaced by one that size.
_MIN_UPLOAD_PART = b"\x00" * (5 * 1024 * 1024 + 1)

_GENERATORS = ("name", "epoch", "uuid")
_EPOCH_UNITS = {"s": 1, "ms": 1000}
_EPOCH_FORMATS = ("number", "iso8601", "date", "year-month")
#: ``strftime`` for the epoch formats that render a UTC calendar date, not an instant.
_DATE_FORMATS = {"date": "%Y-%m-%d", "year-month": "%Y-%m"}
_EPOCH_ALIGNS = ("minute", "hour", "day", "month")

#: The keys a ``poll`` object may hold. ``max_attempts`` and ``delay`` are required, with exactly
#: one stop family: ``until`` (with ``path``, and optionally ``fail_on``), ``until_absent``,
#: ``until_present`` or ``until_count`` (each with ``path``), ``until_status`` or ``until_error``.
POLL_KEYS = (
    "path",
    "until",
    "fail_on",
    "until_absent",
    "until_present",
    "until_count",
    "until_status",
    "until_error",
    "max_attempts",
    "delay",
    "allow_non_read",
)
POLL_STOP_KEYS = (
    "until",
    "until_absent",
    "until_present",
    "until_count",
    "until_status",
    "until_error",
)
#: The stop families that read the value at ``poll.path``.
_POLL_PATH_STOPS = ("until", "until_absent", "until_present", "until_count")
#: The stop families judged only on an answer with the step's graded status: an absent value or
#: an empty list in a throttle or an error body says nothing about the resource.
_POLL_GRADED_STATUS_STOPS = ("until_absent", "until_present", "until_count")
#: The most seconds a poll may wait, ``max_attempts * delay``, on any target.
POLL_MAX_BUDGET = 1800
POLL_MAX_ATTEMPTS = 1000
#: The longest wait between polls in ``fast`` mode, which keeps the attempts and the budget.
_FAST_POLL_DELAY = 0.1
_UNROUTABLE_CODES = frozenset(code.lower() for code in UNROUTABLE_ERROR_CODES)
#: An operation a poll may re-send: its name reads it (``DescribeTable``, ``GetRole``,
#: ``HeadObject``). Smithy's ``@readonly`` is absent from most of these operations' models, so it
#: cannot be the test.
READ_ONLY_VERBS = ("Describe", "Get", "List", "Head", "BatchGet", "Query", "Scan")
_READ_ONLY_RE = re.compile(rf"(?:{'|'.join(READ_ONLY_VERBS)})(?:[A-Z0-9].*)?", re.DOTALL)
#: ``(service, operation)`` pairs without a read verb that a poll may re-send with
#: ``poll.allow_non_read: true``: each only evaluates its request and changes no state.
POLL_NON_READ_OPERATIONS = frozenset(
    {
        ("acm", "SearchCertificates"),
        ("glue", "SearchTables"),
        ("schemas", "SearchSchemas"),
        ("verifiedpermissions", "IsAuthorized"),
        ("verifiedpermissions", "IsAuthorizedWithToken"),
    }
)


class InvalidBinding(ValueError):
    """A wire fidelity test declares a binding the engine cannot resolve: a test defect."""


def _sort_at(obj, path: str, sort_key: str) -> None:
    """Sort, in place, the array at JSONPath ``path`` by ``sort_key`` (``"$"`` = the elements)."""
    parts = JSONPATH_RE.findall(path[1:]) if path.startswith("$") else []
    if not parts:
        return
    parent_path = "$" + "".join(f".{k}" if k else f"[{i}]" for k, i in parts[:-1])
    parent = jsonpath_get(obj, parent_path)
    last_key, last_idx = parts[-1]
    slot = last_key if last_key else int(last_idx)
    if isinstance(parent, dict) and last_key and isinstance(parent.get(slot), list):
        parent[slot] = _sorted_array(parent[slot], sort_key)
    elif isinstance(parent, list) and not last_key and slot < len(parent):
        if isinstance(parent[slot], list):
            parent[slot] = _sorted_array(parent[slot], sort_key)


def _sorted_array(arr: list, sort_key: str) -> list:
    if sort_key == "$":
        return sorted(arr, key=str)
    return sorted(arr, key=lambda x: str(x.get(sort_key, "")) if isinstance(x, dict) else str(x))


def _apply_sort_keys(value, sort_keys: list[dict]):
    """A copy of ``value`` with order-insensitive arrays sorted, for a stable diff."""
    if not sort_keys or not isinstance(value, dict):
        return value
    result = copy.deepcopy(value)
    for directive in sort_keys:
        _sort_at(result, directive.get("path", ""), directive.get("key", "$"))
    return result


def _fixture_region(doc: dict, target_region: str) -> str:
    """What ``{{region}}`` resolves to: the target's, unless a step's service is absent there."""
    for step in doc.get("steps", []):
        if step.get("service") and step.get("region"):
            resolved = addressed_region(step, target_region)
            if resolved != target_region:
                return resolved
    return target_region


def _check_generated(fixture_id: str, b: dict) -> None:
    """Raise :class:`InvalidBinding` unless ``b`` is a well-formed ``generated`` binding."""

    def bad(why: str) -> InvalidBinding:
        return InvalidBinding(f"wire fidelity test {fixture_id!r} binding {b.get('name')!r}: {why}")

    generator = b.get("generator")
    if generator not in _GENERATORS:
        raise bad(f"generated binding needs a generator in {list(_GENERATORS)}, got {generator!r}")
    if generator == "name":
        if not isinstance(b.get("prefix"), str):
            raise bad("generator 'name' requires a string 'prefix'")
        length = b.get("suffix_length", 8)
        if not isinstance(length, int) or isinstance(length, bool) or not 1 <= length <= 64:
            raise bad(f"'suffix_length' must be an int in 1..64, got {length!r}")
    elif generator == "epoch":
        offset = b.get("offset_seconds")
        if not isinstance(offset, int) or isinstance(offset, bool):
            raise bad(f"generator 'epoch' requires an int 'offset_seconds', got {offset!r}")
        if b.get("unit", "s") not in _EPOCH_UNITS:
            raise bad(f"'unit' must be one of {list(_EPOCH_UNITS)}, got {b.get('unit')!r}")
        if b.get("format", "number") not in _EPOCH_FORMATS:
            raise bad(f"'format' must be one of {list(_EPOCH_FORMATS)}, got {b.get('format')!r}")
        if "align" in b and b["align"] not in _EPOCH_ALIGNS:
            raise bad(f"'align' must be one of {list(_EPOCH_ALIGNS)}, got {b['align']!r}")
        months = b.get("offset_months", 0)
        if not isinstance(months, int) or isinstance(months, bool):
            raise bad(f"'offset_months' must be an int, got {months!r}")


def generated_bindings_reason(doc: dict) -> str | None:
    """Why ``doc``'s ``generated`` bindings are malformed, or ``None`` when they are fine."""
    for b in doc.get("bindings", []):
        if b.get("kind") == "generated":
            try:
                _check_generated(str(doc.get("id", "")), b)
            except InvalidBinding as exc:
                return str(exc)
    return None


def _generate(fixture_id: str, b: dict) -> str | int:
    """A fresh value for a ``generated`` binding, drawn once per replay.

    ``name`` gives a unique resource name where a service remembers retired names; ``epoch`` gives
    a timestamp near now (an int, so a body that is exactly ``"{{x}}"`` carries a JSON number);
    ``uuid`` gives a version-4 UUID a request sends and a golden may echo (an idempotency token).
    """
    _check_generated(fixture_id, b)
    if b["generator"] == "name":
        length = b.get("suffix_length", 8)
        return b["prefix"] + secrets.token_hex((length + 1) // 2)[:length]
    if b["generator"] == "uuid":
        return str(uuid.uuid4())
    return _epoch(b, time.time())


def _epoch(b: dict, now: float) -> str | int:
    """``now`` moved by ``offset_seconds`` then ``offset_months``, floored to ``align``, rendered.

    Months are calendar months, so a test can name the start of this or a later month (a
    budget's planned limits are keyed by one); ``format: iso8601`` renders UTC with a ``Z``, and
    ``date`` and ``year-month`` render the UTC date as ``YYYY-MM-DD`` and ``YYYY-MM``.
    """
    scale = _EPOCH_UNITS[b.get("unit", "s")]
    months, align, fmt = b.get("offset_months", 0), b.get("align"), b.get("format", "number")
    if not (months or align or fmt != "number"):
        return int(now * scale) + b["offset_seconds"] * scale
    t = datetime.fromtimestamp(now + b["offset_seconds"], UTC)
    if months:
        month0 = t.year * 12 + t.month - 1 + months
        year, month = divmod(month0, 12)
        t = t.replace(year=year, month=month + 1, day=min(t.day, _month_days(year, month + 1)))
    if align:
        rank = _EPOCH_ALIGNS.index(align)
        floor = {"second": 0, "microsecond": 0}
        for field, zero, coarser in (("minute", 0, 1), ("hour", 0, 2), ("day", 1, 3)):
            if rank >= coarser:
                floor[field] = zero
        t = t.replace(**floor)
    if fmt in _DATE_FORMATS:
        return t.strftime(_DATE_FORMATS[fmt])
    if fmt == "iso8601":
        if scale == 1:
            return t.strftime("%Y-%m-%dT%H:%M:%SZ")
        return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"
    return int(t.timestamp() * scale)


def _month_days(year: int, month: int) -> int:
    nxt = datetime(year + month // 12, month % 12 + 1, 1, tzinfo=UTC)
    return (nxt - datetime(year, month, 1, tzinfo=UTC)).days


#: The registrable name a replay fills ``{{verified_domain}}`` under.
#: Not a reserved name: ACM fails ``example.*`` and ``.test`` at once, so an emulator copying that
#: would disagree with a recorded ISSUED for a reason unrelated to the mock.
REPLAY_DOMAIN_PARENT = "sim2real-replay.net"


def replay_domain() -> str:
    """A fresh domain for one replay."""
    return f"d{secrets.token_hex(6)}.{REPLAY_DOMAIN_PARENT}"


def _input_order(doc: dict) -> list[str]:
    """``input`` binding names, each after the inputs its pinned value names.

    A pinned value naming its own binding keeps that token as literal text (an SES template's
    ``{{name}}``); a cycle through other bindings raises :class:`InvalidBinding`.
    """
    pinned = {
        b["name"]: str(b.get("pinned", ""))
        for b in doc.get("bindings", [])
        if b.get("kind") == "input" and "name" in b
    }
    refs = {
        name: [
            r for m in PLACEHOLDER_RE.finditer(value) if (r := m.group(2)) in pinned and r != name
        ]
        for name, value in pinned.items()
    }
    order: list[str] = []

    def visit(name: str, chain: tuple[str, ...]) -> None:
        if name in order:
            return
        if name in chain:
            cycle = " -> ".join((*chain[chain.index(name) :], name))
            raise InvalidBinding(
                f"wire fidelity test {doc.get('id')!r} input bindings form a cycle: {cycle}"
            )
        for ref in refs[name]:
            visit(ref, (*chain, name))
        order.append(name)

    for name in pinned:
        visit(name, ())
    return order


def _initial_bindings(doc: dict, account: str, region: str) -> dict[str, str | int]:
    """Every binding known before a step is sent; a pinned value resolves the bindings it names."""
    bindings: dict[str, str | int] = {}
    pinned: dict[str, str] = {}
    for b in doc.get("bindings", []):
        if b["kind"] == "env" and b["name"] == "account":
            bindings["account"] = account
        elif b["kind"] == "env" and b["name"] == "verified_domain":
            bindings["verified_domain"] = replay_domain()
        elif b["kind"] == "input":
            pinned[b["name"]] = b.get("pinned", "")
        elif b["kind"] == "generated":
            bindings[b["name"]] = _generate(str(doc.get("id", "")), b)
    fixture_region = _fixture_region(doc, region)
    regional = {
        "region": fixture_region,
        "foreign_region": foreign_region(fixture_region),
        "az": availability_zone(fixture_region),
    }
    bindings.update(regional)
    for name in _input_order(doc):
        if name not in regional:
            bindings[name] = substitute(pinned[name], bindings, strict=False, typed=True)
    return bindings


#: ``{{foreign_region}}`` is ``FOREIGN_REGION``, or the fallback when that is the target region.
FOREIGN_REGION, FOREIGN_REGION_FALLBACK = "us-east-1", "us-west-2"


def foreign_region(region: str) -> str:
    """A fixed aws-partition region other than ``region``, for a step that names a foreign one."""
    return FOREIGN_REGION if region != FOREIGN_REGION else FOREIGN_REGION_FALLBACK


#: ``{{az}}`` is the region's zone with this letter; every commercial region has an ``a`` zone.
AZ_SUFFIX = "a"


def availability_zone(region: str) -> str:
    """The availability zone a step names in ``region``, so it exists whatever the target's."""
    return f"{region}{AZ_SUFFIX}"


def _mint_map(doc: dict) -> dict[tuple[str, int], list[tuple[str, str, dict | None]]]:
    """``(phase, step index) -> [(binding, jsonpath, transform)]`` for every minted binding."""
    mint_map: dict[tuple[str, int], list[tuple[str, str, dict | None]]] = {}
    for b in doc.get("bindings", []):
        if b.get("kind") == "minted" and "origin" in b:
            origin = b["origin"]
            mint_map.setdefault((origin.get("phase", ""), origin["step"]), []).append(
                (b["name"], origin["path"], b.get("transform"))
            )
    return mint_map


def _minted_by(doc: dict) -> dict[tuple[str, int], set[str]]:
    """``(phase, step index) -> names`` of the bindings each step mints."""
    out: dict[tuple[str, int], set[str]] = {}
    for b in doc.get("bindings", []):
        if b.get("kind") == "minted" and "origin" in b:
            origin = b["origin"]
            out.setdefault((origin.get("phase", ""), origin["step"]), set()).add(b["name"])
    return out


def _minted_flagged(doc: dict, field: str, value) -> frozenset[str]:
    """Names of the minted bindings whose ``field`` is ``value`` (``type: json``, ``optional``)."""
    return frozenset(
        b["name"]
        for b in doc.get("bindings", [])
        if b.get("kind") == "minted" and b.get(field) == value
    )


def minted_bindings_reason(doc: dict) -> str | None:
    """Why ``doc``'s ``type`` and ``optional`` binding fields make it unreplayable, else ``None``.

    Both apply to minted bindings only. An optional binding is read by teardown requests alone:
    a value AWS leaves out of a 2xx answer may only shape what a restore sends.
    """
    for b in doc.get("bindings", []):
        name = b.get("name")
        for field in ("type", "optional"):
            if field in b and b.get("kind") != "minted":
                return f"binding {name!r}: {field} applies to minted bindings only"
        if "type" in b and b["type"] not in ("string", "json"):
            return f"binding {name!r}: type must be string or json, not {b['type']!r}"
        if "optional" in b and not isinstance(b["optional"], bool):
            return f"binding {name!r}: optional must be a boolean"
    optional = _minted_flagged(doc, "optional", True)
    if not optional:
        return None
    for step in doc.get("steps", []):
        teardown = step.get("phase") == "teardown"
        for part, value in (
            ("input", step.get("input") if not teardown else None),
            ("endpoint", step.get("endpoint") if not teardown else None),
            ("poll", step.get("poll")),
            ("output", step.get("output")),
            ("match", step.get("match")),
        ):
            if hits := referenced(value) & optional:
                return (
                    f"step {step.get('index')}: optional binding {sorted(hits)} is read in its "
                    f"{part}; only a teardown request may read an optional binding"
                )
    return None


def _condition_unmet(step: dict, bindings: dict) -> str | None:
    """Why a teardown step's ``only_if_minted`` skips it (a name is unbound), else ``None``."""
    if unbound := sorted(n for n in step.get("only_if_minted", ()) if n not in bindings):
        return f"nothing to restore: only_if_minted {unbound} unbound"
    return None


def binding_conditions_reason(doc: dict) -> str | None:
    """Why ``doc``'s ``only_if_minted`` makes it unreplayable, else ``None``.

    It applies to teardown steps only and names minted bindings: a restore with no input to bind,
    such as a toggle, is sent only when the setup read found the setting.
    """
    minted = {b.get("name") for b in doc.get("bindings", []) if b.get("kind") == "minted"}
    for step in doc.get("steps", []):
        if "only_if_minted" not in step:
            continue
        names, index = step["only_if_minted"], step.get("index")
        if step.get("phase") != "teardown":
            return f"step {index}: only_if_minted applies to teardown steps only"
        if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
            return f"step {index}: only_if_minted must be a non-empty list of names"
        if unknown := sorted(set(names) - minted):
            return f"step {index}: only_if_minted names no minted binding {unknown}"
    return None


def _unbound(value, bindings: dict) -> set[str]:
    """Names ``value`` references that ``bindings`` lacks."""
    return referenced(value) - set(bindings)


def replay_fixture(
    doc: dict,
    caller,
    account: str,
    region: str,
    *,
    fast: bool = False,
    poll_cap_s: float | None = None,
    budget_s: float | None = FIXTURE_BUDGET_S,
) -> list[StepVerdict]:
    """Replay one v3 document and return its per-step verdicts, in document phase order.

    ``fast`` skips authored delays and caps authored retries; a poll keeps its wall budget and
    only re-sends more often. ``poll_cap_s`` holds every poll's wall budget to that many seconds
    (see ``poll_attempts``); ``None`` keeps each poll's authored budget.
    ``budget_s`` bounds the steps' wall clock: no wait ends past it, the step that would wait past
    it fails as ``timed_out`` and every later step, teardown included, is blocked unsent.
    ``None`` sets no bound.
    """
    _check_poll_cap(poll_cap_s)
    _check_budget(budget_s)
    with _prepared(doc, caller):
        return _replay_steps(doc, caller, account, region, fast, poll_cap_s, budget_s)


def _prepared(doc: dict, caller):
    """``prepare_fixture`` for ``doc``'s tags; a caller without ``client`` gets no organization."""
    tags = _tags(doc)
    client = getattr(caller, "client", None)
    if not callable(client):
        tags = [t for t in tags if t != PHASE_ORG and not t.startswith(TRUSTED_ACCESS_TAG)]
    return prepare_fixture(tags, client)


def _tags(doc: dict) -> list[str]:
    tags = doc.get("tags")
    return [t for t in tags if isinstance(t, str)] if isinstance(tags, list) else []


def _replay_steps(
    doc: dict,
    caller,
    account: str,
    region: str,
    fast: bool,
    poll_cap_s: float | None,
    budget_s: float | None = None,
) -> list[StepVerdict]:
    """``replay_fixture`` after its account setup: every step, in phase order."""
    started = time.monotonic()
    deadline = None if budget_s is None else started + budget_s
    spent = False
    bindings = _initial_bindings(doc, account, region)
    mint_map = _mint_map(doc)
    minted_by = _minted_by(doc)
    declared_minted = frozenset().union(*minted_by.values())
    json_typed = _minted_flagged(doc, "type", "json")
    optional = _minted_flagged(doc, "optional", True)
    phase_order = [p["name"] for p in doc.get("phases", [])]
    steps_by_phase: dict[str, list[dict]] = {p: [] for p in phase_order}
    for step in doc.get("steps", []):
        steps_by_phase.setdefault(step["phase"], []).append(step)
    verdicts: list[StepVerdict] = []
    requests = _request_strings(doc)
    # Bindings an optional step left unminted because it created nothing (it got no 2xx).
    never_created: set[str] = set()
    # Bindings whose graded answer (after retries and poll) was a 2xx: what they name may exist.
    mint_answered: set[str] = set()
    # Optional bindings a 2xx answer left out: the setting they restore was never set.
    absent: set[str] = set()
    # Each sent step's response body, by index, for a later `shape:pages-exact` to join.
    responses: dict[int, object] = {}
    # The strings the requests sent so far carried, and the minted bindings whose value one of
    # them carried before the target answered it: the test's own input, not a published value.
    sent_so_far: set[str] = set()
    fixture_minted: set[str] = set()
    for phase in phase_order:
        for step in steps_by_phase.get(phase, []):
            if spent:
                verdicts.append(_unsent(step, phase, BUDGET_SPENT_BLOCKED))
                continue
            try:
                if deadline is not None and time.monotonic() >= deadline:
                    raise _BudgetSpent
                v = _run_step(
                    step,
                    phase,
                    caller,
                    bindings,
                    mint_map,
                    fast,
                    never_created,
                    responses,
                    _sent_strings(requests, bindings),
                    declared_minted - mint_answered,
                    poll_cap_s,
                    frozenset(absent),
                    json_typed,
                    deadline,
                    minted=_minted_values(bindings, declared_minted - fixture_minted),
                    started=started,
                )
            except _BudgetSpent:
                spent = True
                verdicts.append(_timed_out(step, phase, budget_s))
                continue
            mints = minted_by.get((phase, step["index"]), set()) | minted_by.get(
                ("", step["index"]), set()
            )
            sent_so_far.update(_strings(v.request_body, v.request_path, v.request_headers))
            carried = frozenset(sent_so_far)
            fixture_minted |= {
                n
                for n in mints
                if n in bindings and all(echoes(s, carried) for s in _texts(bindings[n]))
            }
            if 200 <= (v.status or 0) < 300:
                mint_answered |= mints
                absent |= (mints & optional) - set(bindings)
            elif step.get("optional"):
                never_created |= mints - set(bindings)
            verdicts.append(v)
    return verdicts


class _BudgetSpent(Exception):
    """A wait would end past the wire fidelity test's deadline."""


#: The ``blocked_reason`` of a step left unsent because the wire fidelity test's budget was spent.
BUDGET_SPENT_BLOCKED = "wire fidelity test budget spent"


def budget_spent_reason(budget_s: float) -> str:
    """The diff reason of the step during which the wire fidelity test's ``budget_s`` was spent."""
    return f"wire fidelity test budget {budget_s:g}s spent"


def _wait(seconds: float, deadline: float | None) -> None:
    """Sleep ``seconds``, or raise ``_BudgetSpent`` when that would end past ``deadline``."""
    if deadline is not None and time.monotonic() + seconds > deadline:
        raise _BudgetSpent
    time.sleep(seconds)


def _timed_out(step: dict, phase: str, budget_s: float) -> StepVerdict:
    """The failed verdict of the step during which the wire fidelity test's budget was spent."""
    v = StepVerdict(step["index"], phase, step["service"], step["operation"])
    v.timed_out = True
    v.diffs.append(("$", budget_spent_reason(budget_s)))
    v.diff_details = _describe_diffs(v)
    return v


def _unsent(step: dict, phase: str, reason: str) -> StepVerdict:
    """A blocked verdict for a step the replay did not send."""
    v = StepVerdict(step["index"], phase, step["service"], step["operation"])
    v.blocked, v.blocked_reason = True, reason
    return v


def _apply_binding_transform(transform: dict | None, value):
    """Reshape a captured value (a minted binding's ``transform``).

    ``after_last`` keeps the text after the last ``sep``, ``base64`` encodes the UTF-8 text as a
    blob member takes it, and ``json_escape`` escapes it for a JSON string inside a longer one.
    """
    if not transform or not isinstance(value, str):
        return value
    op = transform.get("op")
    if op == "after_last":
        return value.rsplit(transform.get("sep", "/"), 1)[-1]
    if op == "base64":
        return base64.b64encode(value.encode()).decode("ascii")
    if op == "json_escape":
        return json.dumps(value, ensure_ascii=False)[1:-1]
    return value


def _capture_minted(
    step: dict,
    phase: str,
    response,
    bindings: dict,
    mint_map: dict,
    json_typed: frozenset[str] = frozenset(),
) -> None:
    """Bind the values this step mints, for later steps to reference.

    A ``type: json`` binding keeps the JSON value as captured; every other binding is its text.
    """
    entries = mint_map.get((phase, step["index"])) or mint_map.get(("", step["index"]), [])
    for name, path, transform in entries:
        if path.startswith("$headers."):
            captured = (response.headers or {}).get(path[len("$headers.") :].lower())
        elif isinstance(response.body, dict) and response.body:
            captured = jsonpath_get(response.body, path)
        else:
            captured = None
        if captured is not None:
            value = captured if name in json_typed else str(captured)
            bindings[name] = _apply_binding_transform(transform, value)


def _match_spec(
    step: dict, bindings: dict, own: OwnHosts | None = None
) -> tuple[list[str], list[dict]]:
    """The step's ``match.ignore`` and ``match.overrides``, with placeholders resolved."""
    match = step.get("match", {})
    ignore = [substitute(p, bindings, strict=False) for p in match.get("ignore", [])]
    overrides = [
        {
            "path": substitute(o["path"], bindings, strict=False),
            "policy": resolve_policy(o["policy"], bindings, own),
        }
        for o in match.get("overrides", [])
    ]
    return ignore, overrides


def _unbound_policies(step: dict, bindings: dict) -> set[str]:
    """Names a ``shape:array-excludes:`` argument references that ``bindings`` lacks.

    An excluded element left unresolved names nothing an actual list holds, so its denylist would
    pass vacuously; the step is blocked instead, as a request needing that binding is.
    """
    overrides = (step.get("match") or {}).get("overrides", [])
    return set().union(
        *(_unbound(array_excludes_elements(o.get("policy")), bindings) for o in overrides), set()
    )


def resolve_policy(policy: str, bindings: dict, own: OwnHosts | None = None) -> str:
    """``policy`` with its placeholders resolved; regex and array-excludes policies only.

    A regex takes a binding as literal text and ``{{$domain}}`` as ``resolve_domain`` resolves it,
    against an emulator (``own``) as ``resolve_own_policy`` does;
    an excluded element takes a binding as a golden does, and every binding it names is bound
    (see ``_unbound_policies``).
    """
    excluded = array_excludes_elements(policy)
    if excluded is not None:
        resolved = substitute(excluded, bindings, strict=True, typed=True)
        return ARRAY_EXCLUDES_PREFIX + json.dumps(resolved)
    if not policy.startswith("shape:regex:"):
        return policy
    if own is not None:
        return "shape:regex:" + resolve_own_policy(policy[len("shape:regex:") :], bindings)
    escaped = {k: re.escape(str(v)) for k, v in bindings.items()}
    resolved = substitute(policy, escaped, strict=False)
    return "shape:regex:" + resolve_domain(resolved[len("shape:regex:") :])


def _fire(step: dict, caller, body, fast: bool, deadline: float | None = None):
    """Fire a step, honouring its authored ``delay_before`` and ``retry_on_status``.

    A retry ends on a status outside ``retry_on_status`` or on an ``unroutable`` answer. A wait
    that would end past ``deadline`` raises ``_BudgetSpent``.
    """
    if not fast and step.get("delay_before", 0) > 0:
        _wait(step["delay_before"], deadline)
    response = caller.fire(step["service"], step, body)
    retry_on = step.get("retry_on_status") or []
    retries = 2 if fast else step.get("retry_max", 10)
    delay = 0.1 if fast else step.get("retry_delay", 1.0)
    for _ in range(retries):
        if response.status not in retry_on or unroutable(response):
            break
        _wait(delay, deadline)
        response = caller.fire(step["service"], step, body)
    return response


def read_only_operation(operation) -> bool:
    """Whether a poll may re-send ``operation``: its name starts with a read verb."""
    return isinstance(operation, str) and _READ_ONLY_RE.fullmatch(operation) is not None


def poll_may_resend(step: dict) -> bool:
    """Whether the step's poll may re-send it.

    A read verb may; so may a listed side-effect-free operation the poll opts into with
    ``allow_non_read: true``.
    """
    spec = step.get("poll")
    if isinstance(spec, dict) and spec.get("allow_non_read") is True:
        return (step.get("service"), step.get("operation")) in POLL_NON_READ_OPERATIONS
    return read_only_operation(step.get("operation"))


def same_scalar(a, b) -> bool:
    """JSON scalar equality: a boolean equals only a boolean, a number only a number."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, int | float) or isinstance(b, int | float):
        return isinstance(a, int | float) and isinstance(b, int | float) and a == b
    return isinstance(a, str) and isinstance(b, str) and a == b


def _one_of(value, values: list) -> bool:
    return not isinstance(value, dict | list | None) and any(same_scalar(value, v) for v in values)


def _scalars(values) -> bool:
    return (
        isinstance(values, list)
        and bool(values)
        and all(isinstance(x, str | int | float | bool) for x in values)
    )


def poll_defect(step: dict) -> str | None:
    """Why the step's ``poll`` cannot be followed, or ``None`` when it can (or is absent)."""
    spec = step.get("poll")
    if spec is None:
        return None
    if not isinstance(spec, dict) or not set(spec) <= set(POLL_KEYS):
        return f"poll may hold only {list(POLL_KEYS)}"
    if reason := _resend_defect(step, spec):
        return reason
    stops = [k for k in POLL_STOP_KEYS if k in spec]
    if len(stops) != 1:
        return f"poll needs exactly one of {list(POLL_STOP_KEYS)}"
    if reason := _stop_defect(spec, stops[0]):
        return reason
    attempts, delay = spec.get("max_attempts"), spec.get("delay")
    if not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 1:
        return "poll.max_attempts must be a positive integer"
    if attempts > POLL_MAX_ATTEMPTS:
        return f"poll.max_attempts must be at most {POLL_MAX_ATTEMPTS}"
    if not isinstance(delay, int | float) or isinstance(delay, bool) or delay < 0:
        return "poll.delay must be a non-negative number of seconds"
    if attempts * delay > POLL_MAX_BUDGET:
        return f"poll.max_attempts * poll.delay must be at most {POLL_MAX_BUDGET} seconds"
    return None


def _resend_defect(step: dict, spec: dict) -> str | None:
    """Why the poll may not re-send its step's operation, or ``None``."""
    operation = step.get("operation")
    if "allow_non_read" not in spec:
        if read_only_operation(operation):
            return None
        return (
            f"poll on {operation!r}, which is not a read-only operation "
            f"({'/'.join(READ_ONLY_VERBS)}): a poll re-sends its step"
        )
    if spec["allow_non_read"] is not True:
        return "poll.allow_non_read must be true"
    if read_only_operation(operation):
        return f"poll.allow_non_read is for an operation without a read verb, not {operation!r}"
    if not poll_may_resend(step):
        listed = sorted(f"{service} {op}" for service, op in POLL_NON_READ_OPERATIONS)
        return (
            f"poll.allow_non_read on {step.get('service')} {operation!r}, which is not one of "
            f"the side-effect-free operations {listed}"
        )
    return None


def _stop_defect(spec: dict, stop: str) -> str | None:
    if stop not in _POLL_PATH_STOPS and "path" in spec:
        return "poll.path goes with poll.until, until_absent, until_present or until_count only"
    if stop != "until" and "fail_on" in spec:
        return "poll.fail_on goes with poll.until only"
    if stop == "until_status":
        codes = spec["until_status"]
        if (
            not isinstance(codes, list)
            or not codes
            or not all(
                isinstance(c, int) and not isinstance(c, bool) and 100 <= c <= 599 for c in codes
            )
        ):
            return "poll.until_status must be a non-empty list of HTTP statuses"
        return None
    if stop == "until_error":
        codes = spec["until_error"]
        if (
            not isinstance(codes, list)
            or not codes
            or not all(isinstance(c, str) and c and not {"#", ":"} & set(c) for c in codes)
        ):
            return (
                "poll.until_error must be a non-empty list of error codes, "
                "without a namespace or a suffix"
            )
        return None
    path = spec.get("path")
    if not isinstance(path, str) or not path.startswith("$."):
        return f"poll.path {path!r} must be a JSONPath into the response body"
    if stop in ("until_absent", "until_present"):
        return None if spec[stop] is True else f"poll.{stop} must be true"
    if stop == "until_count":
        count = spec["until_count"]
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            return "poll.until_count must be a non-negative integer"
        return None
    if not _scalars(spec["until"]):
        return "poll.until must be a non-empty list of scalar values"
    if "fail_on" in spec:
        if not _scalars(spec["fail_on"]):
            return "poll.fail_on must be a non-empty list of scalar values"
        if any(_one_of(v, spec["until"]) for v in spec["fail_on"]):
            return "poll.fail_on must not share a value with poll.until"
    if "{{$generated_uuid}}" in json.dumps([spec["until"], spec.get("fail_on")]):
        return "poll.until and poll.fail_on take bindings, not a fresh {{$generated_uuid}}"
    return None


def _poll_bound_values(spec) -> dict:
    """The poll's ``until`` and ``fail_on``, the values that may reference bindings."""
    if not isinstance(spec, dict):
        return {}
    return {k: spec[k] for k in ("until", "fail_on") if k in spec}


def _resolved_poll(spec: dict, bindings: dict) -> dict:
    """``spec`` with the bindings its ``until`` and ``fail_on`` reference resolved.

    They resolve as a golden's do; a spec referencing none is returned unchanged.
    """
    values = _poll_bound_values(spec)
    if not referenced(values):
        return spec
    return {**spec, **substitute(values, bindings, strict=True, typed=True)}


def listed_count(value) -> int:
    """The items a list at a poll path holds.

    Absent, ``null``, ``""`` and ``{}`` hold none, an XML ``{"member": ...}`` wrapper holds its
    member's items, and one XML item is one.
    """
    if isinstance(value, dict) and set(value) == {"member"}:
        value = value["member"]
    if isinstance(value, list):
        return len(value)
    return 0 if value in (None, "", {}) else 1


def _status(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value else 0


def expected_status(step: dict) -> int:
    """The status a step is graded against: ``expect_status``, else the recorded one."""
    return _status(step.get("expect_status")) or _status((step.get("output") or {}).get("status"))


def poll_golden_defect(step: dict) -> str | None:
    """Why the step's recorded expectation can never pass behind its poll, or ``None``.

    A golden still holding a transient value, or a pinned status the poll never stops on, fails on
    every target that reaches the terminal state.
    """
    spec = step.get("poll")
    if not isinstance(spec, dict):
        return None
    status = expected_status(step)
    if "until_status" in spec:
        if spec["until_status"] != [status]:
            # Status is graded exactly, so stopping on any other status could only fail the step.
            until = spec["until_status"]
            return f"poll.until_status {until} must be [{status}], the graded status {status}"
        return None
    if "until_error" in spec:
        if status < 300:
            return f"poll.until_error needs an error status to grade, not {status}"
        return None
    graded = step.get("phase") == "task" or step.get("grade_body") is True
    match = step.get("match") or {}
    if not graded or match.get("mode", "golden") != "golden" or "until_present" in spec:
        return None
    path = spec["path"]
    if path in (match.get("ignore") or []):
        return None
    overrides = match.get("overrides", [])
    if any(o.get("path") == path and o.get("policy") != "exact" for o in overrides):
        return None
    golden = (step.get("output") or {}).get("body")
    value = jsonpath_get(golden, path) if isinstance(golden, dict) else None
    if "until_absent" in spec:
        if value is not None:
            return f"the golden {value!r} at poll.path {path} is not absent"
        return None
    if value is None:
        return None
    if "until_count" in spec:
        # A paged golden joins every page; the poll counts the first.
        count = listed_count(value)
        if count != spec["until_count"] and not step.get("paginate"):
            return (
                f"the golden at poll.path {path} holds {count} item(s), "
                f"not poll.until_count {spec['until_count']}"
            )
        return None
    if isinstance(value, dict | list):
        return None
    if isinstance(value, str) and PLACEHOLDER_RE.search(value):
        return None
    if referenced(spec["until"]):
        # A binding resolves only at replay; the golden may be the value it takes.
        return None
    if not _one_of(value, spec["until"]):
        return f"the golden {value!r} at poll.path {path} is not in poll.until {spec['until']}"
    return None


def _xml_error_code(node, depth: int = 0) -> str | None:
    """The ``Code`` of an ``Error`` element at most three levels into a query/XML error body."""
    if not isinstance(node, dict) or depth > 3:
        return None
    error = node.get("Error")
    if isinstance(error, list):
        error = error[0] if error else None
    if isinstance(error, dict) and isinstance(error.get("Code"), str):
        return error["Code"]
    return next(
        (code for value in node.values() if (code := _xml_error_code(value, depth + 1))), None
    )


def error_codes(response) -> list[str]:
    """Every error code ``response`` names, bare, in this order.

    botocore's, ``x-amzn-errortype``, ``__type``, a query/XML ``<Code>`` botocore did not read, and
    a body key that is an unroutable code; a router's envelope may not be the operation's protocol.
    """
    headers = {str(k).lower(): v for k, v in (getattr(response, "headers", None) or {}).items()}
    body = response.body if isinstance(response.body, dict) else {}
    botocore_code = getattr(response, "error_code", None)
    raw = [botocore_code, headers.get("x-amzn-errortype"), body.get("__type")]
    if not botocore_code:
        raw.append(_xml_error_code(body))
    raw.extend(key for key in body if isinstance(key, str) and key.lower() in _UNROUTABLE_CODES)
    codes = (bare_error_code(value) for value in raw if isinstance(value, str))
    return list(dict.fromkeys(code for code in codes if code))


def unroutable(response) -> str | None:
    """``"<status> <code>"`` when ``response`` says the target cannot route the request, else None.

    A 501, or a 4xx other than 429 or a 500 carrying an ``UNROUTABLE_ERROR_CODES`` code. No re-send
    can change such an answer, so it ends a poll and a ``retry_on_status`` loop. A 2xx, a 429 and
    a 502, 503 or 504 never do, whatever code they carry.
    """
    status = response.status
    if not isinstance(status, int):
        return None
    if status != 501 and not (400 <= status < 500 and status != 429 or status == 500):
        return None
    codes = error_codes(response)
    listed = next((code for code in codes if code.lower() in _UNROUTABLE_CODES), None)
    if status != 501 and listed is None:
        return None
    code = listed or next(iter(codes), None)
    return f"{status} {code}" if code else str(status)


def unroutable_status(v: StepVerdict) -> str | None:
    """``unroutable`` of the answer a graded step got, read from its verdict."""
    answer = SimpleNamespace(
        status=v.status, body=v.actual_body, headers=v.actual_headers, error_code=None
    )
    return unroutable(answer) if v.status is not None else None


def _poll_outcome(spec: dict, response, graded_status: int = 0) -> str:
    """``"met"``, ``"failed"`` (a ``fail_on`` value), ``"unroutable"`` or ``"pending"``.

    ``until_absent``, ``until_present`` and ``until_count`` hold only on an answer with
    ``graded_status``, the step's graded status.
    """
    if "until_status" in spec:
        met = response.status in spec["until_status"]
    elif "until_error" in spec:
        code = getattr(response, "error_code", None)
        met = code is not None and code in spec["until_error"]
    else:
        body = response.body
        value = jsonpath_get(body, spec["path"]) if isinstance(body, dict) else None
        if "until" in spec:
            met = _one_of(value, spec["until"])
            if not met and _one_of(value, spec.get("fail_on") or []):
                return "failed"
        elif response.status != graded_status:
            met = False
        elif "until_absent" in spec:
            met = value is None
        elif "until_present" in spec:
            met = value is not None
        else:
            met = listed_count(value) == spec["until_count"]
    if met:
        return "met"
    return "unroutable" if unroutable(response) else "pending"


def _poll_stop(spec: dict) -> str:
    """The poll's stop condition as its diff names it."""
    if "until_status" in spec:
        return f"until_status {spec['until_status']}"
    if "until_error" in spec:
        return f"until_error {spec['until_error']}"
    if "until_absent" in spec:
        return f"until {spec['path']} absent"
    if "until_present" in spec:
        return f"until {spec['path']} present"
    if "until_count" in spec:
        return f"until {spec['path']} holds {spec['until_count']}"
    return f"until {spec['path']} in {spec['until']}"


def _poll_unmet_diff(
    spec: dict, response, attempts: int, outcome: str, graded_status: int = 0
) -> tuple[str, str]:
    """The divergence a poll that ended without meeting its stop condition reports."""
    tries = f"after {attempts} attempt(s)"
    if outcome == "unroutable":
        why = unroutable(response)
        return "$", f"poll ended: {why} cannot satisfy {_poll_stop(spec)} {tries}"
    if "until_status" in spec:
        return "$", f"poll: status {response.status} not in {spec['until_status']} {tries}"
    if "until_error" in spec:
        code = getattr(response, "error_code", None)
        return "$", f"poll: error code {code!r} not in {spec['until_error']} {tries}"
    if any(k in spec for k in _POLL_GRADED_STATUS_STOPS):
        if response.status != graded_status:
            return "$", f"poll: status {response.status}, not the graded {graded_status} {tries}"
        if "until_absent" in spec:
            return spec["path"], f"poll: still present {tries}"
        if "until_present" in spec:
            return spec["path"], f"poll: still absent {tries}"
        count = listed_count(jsonpath_get(response.body, spec["path"]))
        return spec["path"], f"poll: {count} item(s), not {spec['until_count']} {tries}"
    if outcome == "failed":
        value = jsonpath_get(response.body, spec["path"])
        return spec["path"], f"poll: {value!r} is in fail_on {tries}"
    return spec["path"], f"poll: not in {spec['until']} {tries}"


def _check_budget(budget_s: float | None) -> None:
    """Refuse a budget that is not a finite, positive number of seconds; ``None`` means none."""
    if budget_s is not None and not is_positive_seconds(budget_s):
        raise ValueError(f"budget_s must be a positive number of seconds or None, not {budget_s!r}")


def _check_poll_cap(poll_cap_s: float | None) -> None:
    """Refuse a poll cap that is not a finite, positive number of seconds; ``None`` means no cap."""
    if poll_cap_s is not None and not is_positive_seconds(poll_cap_s):
        raise ValueError(
            f"poll_cap_s must be a positive number of seconds or None, not {poll_cap_s!r}"
        )


def poll_capped_reason(poll_cap_s: float) -> str:
    """The diff reason of a step whose poll ended still waiting because of ``poll_cap_s``."""
    return f"poll capped at {poll_cap_s:g}s"


def poll_attempts(spec: dict, poll_cap_s: float | None = None) -> int:
    """The sends a poll may make: ``max_attempts``, held so ``(sends - 1) * delay`` fits the cap."""
    if poll_cap_s is None or spec["delay"] <= 0:
        return spec["max_attempts"]
    return min(spec["max_attempts"], math.floor(poll_cap_s / spec["delay"]) + 1)


def _poll(
    step: dict,
    caller,
    body,
    fast: bool,
    poll_cap_s: float | None = None,
    deadline: float | None = None,
):
    """Fire a step, re-firing it while its ``poll`` stop condition does not yet hold.

    Returns the response that ended the poll, the sends made, and the outcome: ``"met"``,
    ``"failed"`` (a ``fail_on`` value), ``"unroutable"`` (see ``unroutable``),
    ``"pending"`` (the budget is spent), ``"capped"`` (the budget ``poll_cap_s`` shortened is
    spent) or ``"transport"``. Both targets get the wall budget
    ``(poll_attempts - 1) * delay``: ``fast`` waits at most 0.1 s between sends and keeps sending
    until the attempts are made and the budget has passed. A wait past ``deadline`` raises
    ``_BudgetSpent``.
    """
    response = _fire(step, caller, body, fast, deadline)
    spec = step.get("poll")
    if not spec:
        return response, 1, "met"
    attempts, again = 1, {**step, "delay_before": 0}
    graded_status = expected_status(step)
    limit = poll_attempts(spec, poll_cap_s)
    delay = min(spec["delay"], _FAST_POLL_DELAY) if fast else spec["delay"]
    sooner = delay < spec["delay"]
    poll_deadline = time.monotonic() + (limit - 1) * spec["delay"]
    while True:
        if response.transport_error:
            return response, attempts, "transport"
        outcome = _poll_outcome(spec, response, graded_status)
        if outcome != "pending":
            return response, attempts, outcome
        if attempts >= limit and (not sooner or time.monotonic() >= poll_deadline):
            return response, attempts, "capped" if limit < spec["max_attempts"] else outcome
        _wait(delay, deadline)
        response = _fire(again, caller, body, fast, deadline)
        attempts += 1


def _strings(*values) -> list[str]:
    """Every string in ``values``, through their dicts' values and lists' items."""
    found: list[str] = []
    for value in values:
        if isinstance(value, dict):
            found += _strings(*value.values())
        elif isinstance(value, list):
            found += _strings(*value)
        elif isinstance(value, str):
            found.append(value)
    return found


def _request_strings(doc: dict) -> tuple[str, ...]:
    """Every string in the wire fidelity test's requests (bodies, paths, headers), unresolved."""
    found = [
        s
        for step in doc.get("steps", [])
        for part in ("body", "path", "headers")
        for s in _strings((step.get("input") or {}).get(part))
    ]
    return tuple(dict.fromkeys(found))


def _sent_strings(requests: tuple[str, ...], bindings: dict[str, str | int]) -> frozenset[str]:
    """The wire fidelity test's request strings resolved as far as ``bindings`` allow.

    A response value equal to one of them echoes the test's own input, so it is graded exactly
    even when it looks like an endpoint.
    """
    return frozenset(substitute(s, bindings, strict=False) for s in requests)


def _minted_values(bindings: dict, names: frozenset[str]) -> frozenset[str]:
    """The bound text of the minted ``names``: values the target published, not the test."""
    return frozenset(s for n in names if n in bindings for s in _texts(bindings[n]))


def _texts(value) -> list[str]:
    """A binding's text: its strings, a ``type: json`` binding's included, else ``str(value)``."""
    return _strings(value) or [str(value)]


def _run_step(
    step: dict,
    phase: str,
    caller,
    bindings: dict[str, str | int],
    mint_map: dict,
    fast: bool = False,
    never_created: frozenset[str] | set[str] = frozenset(),
    responses: dict[int, object] | None = None,
    sent: frozenset[str] = frozenset(),
    uncreated: frozenset[str] = frozenset(),
    poll_cap_s: float | None = None,
    absent: frozenset[str] = frozenset(),
    json_typed: frozenset[str] = frozenset(),
    deadline: float | None = None,
    *,
    minted: frozenset[str] = frozenset(),
    started: float | None = None,
) -> StepVerdict:
    """Fire one step and grade it.

    Bodies outside the task phase are graded only with ``grade_body: true``: a setup/teardown body
    records incidental recording-host state, and every recorded step carries a ``mode`` anyway.
    A teardown step needing only what a failed optional step did not mint, or a ``skip_if_unminted``
    one needing only ``uncreated`` bindings (minted ones whose minting step never answered 2xx),
    has nothing to tear down: it is skipped, passing unsent. An ``absent`` optional binding is
    a setting never set, so its restore is skipped or leaves it out. A teardown
    step whose ``only_if_minted`` names an unbound binding is skipped. Anywhere
    else an unresolved binding blocks the step, including one a step that answered 2xx failed to
    capture.
    """
    v = StepVerdict(step["index"], phase, step["service"], step["operation"])
    v.optional = step.get("optional", False) is True
    graded_phase = phase == "task" or step.get("grade_body") is True
    overrides = step.get("match", {}).get("overrides", [])
    mode = step.get("match", {}).get("mode", "golden") if graded_phase else "status-only"

    if phase == "teardown" and (reason := _condition_unmet(step, bindings)):
        v.not_needed_reason = reason
        v.passed = v.status_ok = True
        return v
    inp = step["input"]
    skip_if_unminted = step.get("skip_if_unminted") is True
    if phase == "teardown" and absent and not skip_if_unminted and "body" in inp:
        inp = {**inp, "body": omit_members(inp["body"], absent)}
    missing = (
        _unbound(inp, bindings)
        | _unbound(step.get("endpoint"), bindings)
        | _unbound(_poll_bound_values(step.get("poll")), bindings)
    )
    if phase == "teardown" and missing:
        if missing <= never_created:
            v.not_needed_reason = (
                f"nothing to tear down: a failed optional step minted no {sorted(missing)}"
            )
        elif skip_if_unminted and missing <= uncreated:
            v.not_needed_reason = (
                f"nothing to tear down: the step minting {sorted(missing)} answered no 2xx"
            )
        elif skip_if_unminted and missing <= uncreated | absent:
            v.not_needed_reason = (
                f"nothing to restore: {sorted(missing & absent)} absent from a 2xx answer"
            )
        if v.skipped:
            v.passed = v.status_ok = True
            return v
    resolved = {}
    for part, default, typed in (("body", {}, True), ("path", "/", False), ("headers", {}, False)):
        try:
            resolved[part] = substitute(inp.get(part, default), bindings, strict=True, typed=typed)
        except UnresolvedBinding as e:
            v.blocked, v.blocked_reason = True, f"request {part}: {e}"
            return v
    body, path, headers = resolved["body"], resolved["path"], resolved["headers"]

    if (step["service"], step["operation"]) == ("s3", "UploadPart") and (
        is_streaming_placeholder(body)
    ):
        body = _MIN_UPLOAD_PART

    fired = {**step, "input": {**inp, "path": path, "headers": headers}}
    if step.get("region"):
        fired["region"] = substitute(step["region"], bindings, strict=False)
    if step.get("endpoint"):
        try:
            fired["endpoint"] = substitute(step["endpoint"], bindings, strict=True)
        except UnresolvedBinding as e:
            v.blocked, v.blocked_reason = True, f"endpoint: {e}"
            return v
    if mode != "status-only" and (missing := _unbound_policies(step, bindings)):
        v.blocked, v.blocked_reason = True, f"match policy: unbound {sorted(missing)}"
        return v
    if step.get("poll"):
        try:
            fired["poll"] = _resolved_poll(step["poll"], bindings)
        except UnresolvedBinding as e:
            v.blocked, v.blocked_reason = True, f"poll: {e}"
            return v
    response, attempts, outcome = _poll(fired, caller, body, fast, poll_cap_s, deadline)
    if step.get("poll"):
        v.polls, v.poll_unmet = attempts, outcome != "met"
    paging: list[tuple[str, str]] = []
    if (
        step.get("paginate")
        and not v.poll_unmet
        and mode != "status-only"
        and not response.transport_error
        and 200 <= (response.status or 0) < 300
    ):
        later = {**fired, "delay_before": 0}
        response, v.pages, paging = follow(
            step["paginate"],
            later,
            body,
            response,
            lambda s, b: _fire(s, caller, b, fast, deadline),
        )

    if started is not None:
        v.elapsed_ms = round((time.monotonic() - started) * 1000)
    v.status = response.status
    v.error = response.transport_error
    v.request_body, v.request_path, v.request_headers = body, path, headers
    v.actual_body = response.body
    v.actual_headers = dict(response.headers) if response.headers else None
    if responses is not None:
        responses[step["index"]] = response.body

    v.expected_status = expected_status(step)
    v.status_expectation = str(v.expected_status)
    v.status_ok = not response.transport_error and response.status == v.expected_status

    output = step.get("output") or {}
    golden = output.get("body")
    if is_streaming_placeholder(golden):
        golden = None
    v.golden_discarded = mode == "status-only" and isinstance(golden, dict | list) and bool(golden)

    if mode != "status-only" and not response.transport_error:
        graded = grade_output(
            step,
            bindings,
            response.body,
            response.headers,
            sent,
            mode=mode,
            responses=responses,
            own=own_hosts(caller),
            minted=minted,
        )
        v.diffs = graded.diffs
        v.published_url_violations = graded.published_url_violations
        if graded.expected_body is not None:
            v.expected_body, v.actual_body = graded.expected_body, graded.actual_body
        v.expected_headers = graded.expected_headers or v.expected_headers
    elif graded_phase and not response.transport_error and absent_header_names(overrides):
        # A header expected absent is graded in every mode: a bodiless answer is status-only.
        v.diffs = diff_absent_headers(response.headers or {}, *_match_spec(step, bindings))

    v.diffs.extend(paging)
    if outcome == "capped":
        # First, so a test's first failure names the cap rather than the state it cut short.
        v.poll_capped = True
        v.diffs.insert(0, ("$", poll_capped_reason(poll_cap_s)))
    if outcome in ("pending", "failed", "unroutable", "capped"):
        v.diffs.append(
            _poll_unmet_diff(fired["poll"], response, attempts, outcome, v.expected_status)
        )
    # After this step's own diff, so a value minted here can never grade its own response.
    _capture_minted(step, phase, response, bindings, mint_map, json_typed)
    v.diff_details = _describe_diffs(v)
    v.passed = step.get("optional", False) or (
        not response.transport_error and v.status_ok and not v.diffs
    )
    return v


def own_hosts(caller) -> OwnHosts | None:
    """The emulator's own hosts for ``caller``, or ``None`` for a caller that names none."""
    own = getattr(caller, "own_hosts", None)
    return own if isinstance(own, OwnHosts) else None


@dataclass
class GradedOutput:
    """A step's body and header diffs, and the values they compared."""

    diffs: list[tuple[str, str]]
    expected_body: object = None
    actual_body: object = None
    expected_headers: dict | None = None
    #: ``{field, reason, value_class, host}`` per published value the emulator got wrong.
    published_url_violations: list[dict[str, str]] = dataclasses.field(default_factory=list)


def grade_output(
    step: dict,
    bindings: dict,
    body,
    headers: dict | None,
    sent: frozenset[str],
    *,
    mode: str,
    responses: dict[int, object] | None = None,
    own: OwnHosts | None = None,
    minted: frozenset[str] = frozenset(),
) -> GradedOutput:
    """Grade a response ``body`` and ``headers`` against ``step``'s golden and match spec.

    Against an emulator (``own``), each address the golden holds is graded as published
    (``grade_published``, with the values the target ``minted``) before the diff.
    """
    ignore, overrides = _match_spec(step, bindings, own)
    # What no published-URL diff grades: ignored paths, those an ``ignore`` or identifier policy
    # names, and those a regex compares as AWS's constant (``_not_published``).
    raw_overrides = [
        (substitute(o["path"], bindings, strict=False), o["policy"])
        for o in step.get("match", {}).get("overrides", [])
    ]
    unpublished = ignore + [p for p, policy in raw_overrides if _not_published(policy)]
    hosted = frozenset(p for p, policy in raw_overrides if DOMAIN_TOKEN in policy)
    overridden = frozenset(p for p, _ in raw_overrides)
    output = step.get("output") or {}
    golden = None if is_streaming_placeholder(output.get("body")) else output.get("body")
    exempt = environment_exempt(o["path"] for o in overrides)
    graded = GradedOutput([])
    if golden is not None and body is not None:
        sort_keys = step.get("match", {}).get("sort_keys", [])
        expected = _apply_sort_keys(
            substitute(golden, bindings, strict=False, typed=True), sort_keys
        )
        actual = _apply_sort_keys(_join_pages(body, overrides, responses), sort_keys)

        def _diff(actual) -> tuple[list[tuple[str, str]], list[dict[str, str]]]:
            published: list[dict[str, str]] = []
            compared = actual
            if own is not None:
                goldens = published_goldens(golden, bindings)
                compared, published = grade_published(
                    expected,
                    actual,
                    goldens,
                    sent,
                    unpublished,
                    own,
                    hosted=hosted,
                    overridden=overridden,
                    minted=minted,
                )
            diffs = diff_bodies(
                mask_environment(expected, sent, exempt),
                mask_environment(compared, sent, exempt),
                ignore,
                overrides,
                shape_only=mode == "shape",
                page_tokens=page_token_names(step),
                xml=xml_protocol(step),
                message_case_free=expected_status(step) >= 300
                and message_case_free(step, expected, output.get("headers"), actual, headers),
            )
            return diffs + _new(published, diffs), published

        graded.diffs, published = _diff(actual)
        if _header_fields_missing(expected, actual, graded.diffs):
            # AWS sent no body and the target sent one: name the body, grade the fields by header.
            if fields := header_body(headers or {}):
                graded.diffs, published = _diff(fields)
            graded.diffs.insert(0, ("$", UNEXPECTED_BODY))
        graded.published_url_violations += published
        graded.expected_body, graded.actual_body = expected, actual
    elif body is not None:
        graded.diffs = diff_actual_only(
            mask_environment(body, sent, exempt), ignore, overrides, xml_protocol(step)
        )
        if own is not None:
            graded.published_url_violations += grade_published(
                body,
                body,
                {},
                sent,
                unpublished,
                own,
                hosted=hosted,
                overridden=overridden,
                minted=minted,
            )[1]
            graded.diffs += _new(graded.published_url_violations, graded.diffs)
    if output.get("headers"):
        graded.expected_headers = substitute(output["headers"], bindings, strict=False)
        actual_h = headers or {}
        published = []
        if own is not None:
            actual_h = _lower_keys(actual_h)
            goldens = published_goldens(_lower_keys(output["headers"]), bindings, "$headers")
            actual_h, published = grade_published(
                _lower_keys(graded.expected_headers),
                actual_h,
                goldens,
                sent,
                [p.lower() for p in unpublished],
                own,
                "$headers",
                frozenset(p.lower() for p in hosted),
                frozenset(p.lower() for p in overridden),
                minted,
            )
        graded.diffs.extend(
            diff_headers(
                _mask_headers(graded.expected_headers, sent, overrides),
                _mask_headers(actual_h, sent, overrides),
                ignore,
                overrides,
                status=expected_status(step),
            )
        )
        graded.published_url_violations += published
        graded.diffs += _new(published, graded.diffs)
    else:
        graded.diffs.extend(diff_absent_headers(headers or {}, ignore, overrides))
    return graded


#: A URL's host a pattern writes literally (``calculator\.aws``): a constant the test pins.
_LITERAL_HOST_RE = re.compile(r":(?:\\?/){2}(?:[A-Za-z0-9-]|\\\.)+(?=[/:]|\\[/?]|\$|$)")
_SCHEME_RE = re.compile(r":(?:\\?/){2}")


def _header_fields_missing(expected, actual, diffs: list[tuple[str, str]]) -> bool:
    """Whether a golden parsed from an empty body misses its header fields in a non-empty body.

    Such a diff reads as the field gone although its header came back; the divergence is the body.
    """
    if not expected or not is_header_body(expected) or is_header_body(actual):
        return False
    return any((f"$.{field}", "missing") in diffs for field in expected)


def _not_published(policy: str) -> bool:
    """Whether a raw override ``policy`` takes its path out of published-URL grading.

    ``ignore``, an identifier policy (``IDENTIFIER_POLICIES``), or a regex naming no
    ``{{$domain}}`` that names a URL whose every host is written literally: the test compares
    the value as AWS's constant. A regex naming no URL only compares the value; a value there is
    still graded when it is an address (``grade_published``).
    """
    if policy == "ignore" or policy in IDENTIFIER_POLICIES:
        return True
    if not policy.startswith("shape:regex:") or DOMAIN_TOKEN in policy:
        return False
    urls = len(_SCHEME_RE.findall(policy))
    return urls > 0 and urls == len(_LITERAL_HOST_RE.findall(policy))


def _lower_keys(headers: dict) -> dict:
    return {str(k).lower(): v for k, v in headers.items()}


def _new(published: list[dict[str, str]], diffs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """``(field, reason)`` for each violation at a path the diff has none at yet."""
    seen = {_folded(p) for p, _ in diffs}
    found = dict.fromkeys((v["field"], v["reason"]) for v in published)
    return [d for d in found if _folded(d[0]) not in seen]


def _folded(path: str) -> str:
    """A header path lower-cased (a violation names it so, the diff as the golden cases it)."""
    return path.lower() if path.startswith("$headers") else path


def _join_pages(body, overrides: list[dict], responses: dict[int, object] | None):
    """``body`` with each ``shape:pages-exact`` list preceded by the named earlier pages' lists.

    A page that was not sent, or holds no list there, contributes nothing, so the joined set comes
    up short and the step fails. An XML list joins at its ``{"member": ...}`` wrapper, whether the
    path names the wrapper or its ``member``, and one member is one item.
    """
    joins = [(o["path"], pages_exact_steps(o["policy"])) for o in overrides]
    joins = [(path, steps) for path, steps in joins if steps is not None]
    if not joins or not isinstance(body, dict):
        return body
    joined = copy.deepcopy(body)
    for path, steps in joins:
        parts = JSONPATH_RE.findall(path[1:]) if path.startswith("$") else []
        xml = len(parts) > 1 and parts[-1][0] == "member"
        if xml:
            parts = parts[:-1]
        if not parts or not parts[-1][0]:
            continue
        parent_path = "$" + "".join(f".{k}" if k else f"[{i}]" for k, i in parts[:-1])
        list_path = f"{parent_path}.{parts[-1][0]}"
        parent = jsonpath_get(joined, parent_path) if parts[:-1] else joined
        if not isinstance(parent, dict):
            continue
        key = parts[-1][0]
        values = [jsonpath_get((responses or {}).get(i), list_path) for i in steps]
        values.append(parent.get(key))
        xml = xml or any(member_items(value) is not None for value in values)
        items: list = []
        for value in values:
            if isinstance(value, list):
                items.extend(value)
            elif xml and isinstance(value, dict):
                items.extend(member_items({"member": value.get("member")}))
        if not xml:
            parent[key] = items
        elif items or isinstance(parent.get(key), dict):
            own = parent.get(key)
            parent[key] = {**(own if isinstance(own, dict) else {}), "member": items}
    return joined


def _mask_headers(headers: dict, sent: frozenset[str], overrides: list[dict]) -> dict:
    """``headers`` with endpoint values masked as body values are; header names match any case."""
    exempt = environment_exempt(o["path"].lower() for o in overrides)
    return {
        name: mask_environment(value, sent, exempt, f"$headers.{name.lower()}")
        for name, value in headers.items()
    }


def _describe_diffs(v: StepVerdict) -> list[dict]:
    """Each ``(path, reason)`` diff with the values it compared and the dimension it diverged on.

    A message text graded under its other-case key reads its actual value there.
    """
    details = []
    error_step = v.expected_status >= 300
    # Under an unexpected body, the ETag and VersionId fields were graded from the response headers.
    from_headers = (
        header_body(v.actual_headers or {}) if ("$", UNEXPECTED_BODY) in v.diffs else None
    )
    for path, reason in v.diffs:
        if from_headers is not None and path in ("$.ETag", "$.VersionId"):
            expected = value_at(v.expected_body, path)
            actual = value_at(from_headers, path)
        elif path.startswith("$headers."):
            name = path[len("$headers.") :].lower()
            expected_headers = {k.lower(): val for k, val in (v.expected_headers or {}).items()}
            expected = expected_headers.get(name)
            actual = (v.actual_headers or {}).get(name)
        else:
            expected = value_at(v.expected_body, path)
            twin = message_key_twin(path, v.actual_body) if reason != "missing" else None
            actual = value_at(v.actual_body, twin or path)
        details.append(
            {
                "path": path,
                "reason": reason,
                "expected": expected,
                "actual": actual,
                "dimension": dimension(path, reason, error_step=error_step),
            }
        )
    return details


class DocumentOutcome:
    """One document's replay outcome.

    ``unreplayable``: the document could not be replayed at all (a test defect); it stays out of
    the score. ``replay_error``: the replay raised; the target was contacted, so it counts as a
    failed test. ``not_up``: no step got a status back and a failure reads as "nothing was
    listening"; the run is a bootstrap failure, not a fidelity measurement.
    ``timed_out``: a step spent the test's budget; it counts as a failed test.
    """

    __slots__ = (
        "fixture_id",
        "score",
        "verdicts",
        "unreplayable",
        "replay_error",
        "not_up",
        "timed_out",
    )

    def __init__(
        self,
        fixture_id: str,
        score: dict | None = None,
        verdicts: list | None = None,
        unreplayable: str | None = None,
        replay_error: str | None = None,
    ):
        self.fixture_id = fixture_id
        self.score = score or {}
        self.verdicts: list[StepVerdict] = verdicts or []
        self.unreplayable = unreplayable
        self.replay_error = replay_error
        self.timed_out = any(v.timed_out for v in self.verdicts)
        answered = any(v.status is not None for v in self.verdicts)
        self.not_up = not answered and (
            looks_like_not_up(replay_error)
            or any(looks_like_not_up(v.error) for v in self.verdicts)
        )

    @property
    def passed(self) -> bool:
        """Whether the test passed end to end: it replayed and no step failed or was blocked."""
        return (
            not self.unreplayable
            and not self.replay_error
            and bool(self.verdicts)
            and self.score.get("failed", 1) == 0
        )


def replayable_reason(doc: dict) -> str | None:
    """Why ``doc`` cannot be replayed, or ``None`` when it can."""
    if not isinstance(doc, dict) or not doc:
        return "document is empty or not an object"
    if doc.get("schema") != SCHEMA_V3:
        return f"unsupported wire fidelity test schema {doc.get('schema')!r}"
    steps = doc.get("steps")
    if not isinstance(steps, list) or not steps:
        return "document has no steps"
    if reason := declaration_defect(_tags(doc)):
        return reason
    indices = [s.get("index") for s in steps]
    for position, step in enumerate(steps):
        if not expected_status(step):
            return f"step {step.get('index')}: output.status must be the recorded HTTP status"
        if step.get("skip_if_unminted") and step.get("phase") != "teardown":
            return f"step {step.get('index')}: skip_if_unminted applies to teardown steps only"
        if reason := (
            spec_defect(step) or poll_defect(step) or poll_golden_defect(step) or auth_defect(step)
        ):
            return f"step {step.get('index')}: {reason}"
        for o in (step.get("match") or {}).get("overrides", []):
            if reason := policy_defect(o.get("path", ""), o.get("policy")):
                return f"step {step.get('index')}: {reason}"
            if "{{$generated_uuid}}" in json.dumps(array_excludes_elements(o.get("policy"))):
                return (
                    f"step {step.get('index')}: {o['policy']!r} excludes a fresh "
                    f"{{{{$generated_uuid}}}}, which no list can hold"
                )
            for page in pages_exact_steps(o.get("policy")) or []:
                if page not in indices[:position]:
                    return (
                        f"step {step.get('index')}: {o['policy']!r} names step {page}, "
                        f"which is not an earlier step"
                    )
    try:
        _input_order(doc)
    except InvalidBinding as exc:
        return str(exc)
    return (
        generated_bindings_reason(doc)
        or minted_bindings_reason(doc)
        or binding_conditions_reason(doc)
    )


def replay_documents(
    docs: Iterable[tuple[str, dict]],
    caller,
    account: str,
    region: str,
    *,
    fast: bool = False,
    on_outcome: Callable[[DocumentOutcome], None] | None = None,
    poll_cap_s: float | None = None,
    budget_s: float | None = FIXTURE_BUDGET_S,
) -> list[DocumentOutcome]:
    """Replay ``(fixture_id, doc)`` pairs; one outcome per document.

    ``on_outcome`` is called with each outcome as it is produced; its exceptions propagate.
    ``poll_cap_s`` and ``budget_s`` are ``replay_fixture``'s.
    """
    _check_poll_cap(poll_cap_s)
    _check_budget(budget_s)
    doc_list = list(docs)
    outcomes: list[DocumentOutcome] = []
    for index, (fixture_id, doc) in enumerate(doc_list, start=1):
        if index % REPLAY_PROGRESS_EVERY == 0 or index == len(doc_list):
            logger.info(
                "wire replay progress: %d/%d wire fidelity test(s) replayed", index, len(doc_list)
            )
        reason = replayable_reason(doc)
        if reason:
            outcome = DocumentOutcome(fixture_id, unreplayable=reason)
        else:
            try:
                verdicts = replay_fixture(
                    doc,
                    caller,
                    account,
                    region,
                    fast=fast,
                    poll_cap_s=poll_cap_s,
                    budget_s=budget_s,
                )
            except Exception as exc:  # noqa: BLE001 - one document must not end the run
                outcome = DocumentOutcome(
                    fixture_id, replay_error=redact_query_auth(f"{type(exc).__name__}: {exc}")
                )
            else:
                outcome = DocumentOutcome(fixture_id, score_verdicts(verdicts), verdicts)
        outcomes.append(outcome)
        if on_outcome is not None:
            on_outcome(outcome)
    return outcomes
