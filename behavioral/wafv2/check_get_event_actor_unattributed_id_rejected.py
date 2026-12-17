"""get-event-actor-unattributed-id-rejected."""
from __future__ import annotations

import datetime
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-event-actor-unattributed-id-rejected"
GROUP = "api-security-events"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_ACTOR_ID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_MISSING = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {got!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetEventActor checks EventActorId against its lower-case UUID pattern before any lookup: an id
    no listed actor carries is not found, and the same id in upper case fails validation instead.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-api-security-monitoring.html
    """
    wafv2 = ctx.client("wafv2")
    actor_id = str(uuid.uuid4())

    now = datetime.datetime.now(datetime.timezone.utc)
    window = {"StartTime": now - datetime.timedelta(days=7), "EndTime": now}
    page = wafv2.list_event_actors(Scope=_SCOPE, TimeWindow=window, Limit=10)
    actors = page["EventActors"]
    assert isinstance(actors, list) and len(actors) <= 10, f"Limit 10 answered {len(actors)} actors"
    assert all(_ACTOR_ID.match(a.get("EventActorId", "")) for a in actors), (
        "a listed actor carries no well-formed EventActorId"
    )
    if len(actors) < 10:
        assert "NextMarker" not in page, f"a short page of {len(actors)} actors still carries a NextMarker"

    unknown = _refusal(lambda: wafv2.get_event_actor(Scope=_SCOPE, EventActorId=actor_id))
    assert unknown == ("WAFNonexistentItemException", _MISSING), (
        f"GetEventActor for an id no event names answered {unknown!r}"
    )

    malformed = actor_id.upper()
    bad = _refusal(lambda: wafv2.get_event_actor(Scope=_SCOPE, EventActorId=malformed))
    assert bad == (
        "ValidationException",
        f"1 validation error detected: Value '{malformed}' at 'eventActorId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$",
    ), f"GetEventActor for an upper-case id answered {bad!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
