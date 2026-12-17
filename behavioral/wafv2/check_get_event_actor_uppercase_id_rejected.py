"""get-event-actor-uppercase-id-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-event-actor-uppercase-id-rejected"
GROUP = "api-security-events"
SERVICES = ["wafv2"]

_PATTERN = "^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetEventActor accepts only a lower-case UUID: a lower-case id it never issued is looked up
    and reported missing, while the same id in upper case fails validation before any lookup.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_GetEventActor.html
    """
    waf = ctx.client("wafv2")
    actor = str(uuid.uuid4())

    missing = _refusal(lambda: waf.get_event_actor(Scope="REGIONAL", EventActorId=actor))
    assert missing == (
        "WAFNonexistentItemException",
        "AWS WAF couldn’t perform the operation because your resource doesn’t exist.",
    ), f"an unissued lower-case actor id gave {missing!r}"

    shouted = actor.upper()
    got = _refusal(lambda: waf.get_event_actor(Scope="REGIONAL", EventActorId=shouted))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{shouted}' at 'eventActorId' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_PATTERN}",
    ), f"an upper-case actor id gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
