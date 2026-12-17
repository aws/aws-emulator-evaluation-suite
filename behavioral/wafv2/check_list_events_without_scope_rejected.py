"""list-events-without-scope-rejected."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-events-without-scope-rejected"
GROUP = "api-security-events"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_EVENT_ID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {got!r}")


def _well_formed(page, limit):
    """The event summaries of ``page``, each checked against the filter and Limit that asked for it."""
    events = page["Events"]
    assert isinstance(events, list) and len(events) <= limit, (
        f"Limit {limit} answered {len(events) if isinstance(events, list) else events!r} events"
    )
    for event in events:
        assert _EVENT_ID.match(event.get("EventId", "")), "an event summary carries no well-formed EventId"
        assert event.get("EventCategory") == "API_SECURITY", (
            f"an API_SECURITY filter answered category {event.get('EventCategory')!r}"
        )
    if len(events) < limit:
        assert "NextMarker" not in page, f"a short page of {len(events)} events still carries a NextMarker"
    return [e["EventId"] for e in events]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListEvents requires Scope: a request without it fails ValidationException, while the same
    request with Scope answers well-formed event summaries, the first of which a Limit of 1 repeats.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-api-security-monitoring.html
    """
    wafv2 = ctx.client("wafv2")
    unchecked = ctx.client("wafv2", config=Config(parameter_validation=False))
    request = {"Filters": [{"Name": "EVENT_CATEGORY", "Values": ["API_SECURITY"]}], "Limit": 5}

    listed = _well_formed(wafv2.list_events(Scope=_SCOPE, **request), 5)
    first = _well_formed(wafv2.list_events(Scope=_SCOPE, **{**request, "Limit": 1}), 1)
    assert first == listed[:1], f"Limit 1 answered {len(first)} event(s) unlike the head of Limit 5"

    got = _refusal(lambda: unchecked.list_events(**request))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value null at 'scope' failed to satisfy constraint: "
        "Member must not be null",
    ), f"ListEvents without Scope answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
