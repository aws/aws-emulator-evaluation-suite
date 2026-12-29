"""list-notification-events-start-after-end-rejected."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-notification-events-start-after-end-rejected"
GROUP = "filter"
SERVICES = ["notifications"]


def _refusal(call):
    """The (code, message) a refused call answers; a call that succeeds is a failure."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    resp.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the request to be refused, it answered {resp!r}")


def _stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListNotificationEvents takes a window whose startTime precedes endTime and refuses a window
    whose startTime is after endTime with ValidationException naming both instants.
    """
    # The User Notifications control plane is served from us-east-1 only.
    notif = ctx.client("notifications", region="us-east-1")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    earlier, later = _stamp(now - timedelta(hours=2)), _stamp(now - timedelta(hours=1))

    ordered = notif.list_notification_events(startTime=earlier, endTime=later, maxResults=10)
    events = ordered["notificationEvents"]
    assert isinstance(events, list), f"the ordered window answered {ordered!r}"

    got = _refusal(
        lambda: notif.list_notification_events(startTime=later, endTime=earlier, maxResults=10)
    )
    want = (
        "ValidationException",
        f"Invalid filter values. Start time {later} must be before end time {earlier}",
    )
    assert got == want, f"a reversed window answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
