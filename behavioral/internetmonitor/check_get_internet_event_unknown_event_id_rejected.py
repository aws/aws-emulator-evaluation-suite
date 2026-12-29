"""get-internet-event-unknown-event-id-rejected."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-internet-event-unknown-event-id-rejected"
GROUP = "internet-events"
SERVICES = ["internetmonitor"]

# Fields of a resolved internet event that no later read may change.
STABLE_FIELDS = ("EventId", "EventArn", "EventType", "EventStatus", "StartedAt", "ClientLocation")
EVENT_ID = re.compile(r"[a-zA-Z0-9-]{1,255}")


def _first_resolved_event(im, start, end, time_left):
    """Page ListInternetEvents for the window, within the check's time, until it yields an event."""
    token = None
    while (time_left() or 900.0) > 60:
        args = {"StartTime": start, "EndTime": end, "EventStatus": "RESOLVED"}
        if token:
            args["NextToken"] = token
        page = im.list_internet_events(**args)
        if page["InternetEvents"]:
            return page["InternetEvents"][0]
        token = page.get("NextToken")
        if not token:
            break
    raise AssertionError(
        f"ListInternetEvents listed no RESOLVED event that started between {start} and {end}"
    )


def _refused(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call should have been refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetInternetEvent returns a listed resolved event with the fields ListInternetEvents gave it,
    and refuses a well-formed EventId no event carries with ValidationException.

    Reference: https://docs.aws.amazon.com/internet-monitor/latest/api/API_GetInternetEvent.html
    """
    im = ctx.client("internetmonitor")
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(hours=24)

    listed = _first_resolved_event(im, start, end, ctx.time_left)
    event_id = listed["EventId"]
    assert EVENT_ID.fullmatch(event_id), (
        f"the listed EventId of {len(event_id)} characters is outside the documented pattern"
    )
    arn_shape = rf"arn:[a-z-]+:internetmonitor::{re.escape(ctx.account)}:internet-event/{re.escape(event_id)}"
    assert re.fullmatch(arn_shape, listed["EventArn"]), (
        f"the listed EventArn has the shape {listed['EventArn'].split(':')[2:4]!r}, not the "
        f"caller's Region-less internet-event ARN for its EventId"
    )
    assert listed["EventStatus"] == "RESOLVED", (
        f"a RESOLVED-filtered list gave an event with status {listed['EventStatus']!r}"
    )
    fetched = im.get_internet_event(EventId=event_id)
    for field in STABLE_FIELDS:
        assert fetched[field] == listed[field], (
            f"GetInternetEvent {field} is {fetched[field]!r}; the list gave {listed[field]!r}"
        )

    unknown = ctx.unique_name("sim2real-noevent-")
    code, message = _refused(lambda: im.get_internet_event(EventId=unknown))
    assert (code, message) == ("ValidationException", "invalid internet event id"), (
        f"GetInternetEvent for an EventId no event has drew {code!r} {message!r}"
    )

    again = im.get_internet_event(EventId=event_id)
    assert again["EventId"] == event_id, (
        f"after the refusal the listed event reads back as {again.get('EventId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
