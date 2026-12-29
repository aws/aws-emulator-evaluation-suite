"""get-internet-event-near-miss-id-rejected."""
from __future__ import annotations

import re

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-internet-event-near-miss-id-rejected"
GROUP = "internet-events"
SERVICES = ["internetmonitor"]

_EVENT_ID = re.compile(r"[a-zA-Z0-9-]{1,255}")


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _near_miss(event_id: str, taken: set) -> str:
    """``event_id`` with its last character replaced so the result still fits the id pattern and
    names no listed event."""
    for ch in "0123456789abcdefghijklmnopqrstuvwxyz":
        candidate = event_id[:-1] + ch
        if candidate != event_id and candidate not in taken and _EVENT_ID.fullmatch(candidate):
            return candidate
    raise AssertionError(f"no near-miss id could be formed from an id of length {len(event_id)}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetInternetEvent serves a listed event by its exact id and refuses an id one character away
    as not found, so an event is matched by its whole id and not by a prefix or a near match.
    """
    im = ctx.client("internetmonitor")
    listed = im.list_internet_events()["InternetEvents"]
    assert listed, "ListInternetEvents with its default window named no internet event"
    real = listed[0]["EventId"]
    assert isinstance(real, str) and _EVENT_ID.fullmatch(real), (
        f"a listed EventId of length {len(str(real))} is not 1-255 letters, digits and hyphens"
    )
    near = _near_miss(real, {e["EventId"] for e in listed})

    served = im.get_internet_event(EventId=real)
    assert served["EventId"] == real, (
        f"GetInternetEvent for a listed id answered an event with a different id ({len(served['EventId'])} chars)"
    )

    code, message = _refusal(lambda: im.get_internet_event(EventId=near))
    assert code == "ResourceNotFoundException", f"an id one character off was refused with {code!r}"
    assert message == f"No item found for eventId={near}", (
        f"an id one character off was refused with message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
