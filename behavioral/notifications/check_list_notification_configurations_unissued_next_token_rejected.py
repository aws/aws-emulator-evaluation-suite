"""list-notification-configurations-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-notification-configurations-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["notifications"]

_EXPECTED_MESSAGE = "Invalid nextToken"


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListNotificationConfigurations refuses a well-formed nextToken no listing issued; so does
    ListManagedNotificationConfigurations, which accepts its own issued token for the next page."""
    # The User Notifications control plane is served from us-east-1 whatever the caller's Region.
    notif = ctx.client("notifications", region="us-east-1")

    first = notif.list_notification_configurations(maxResults=1)
    listed = first["notificationConfigurations"]
    assert len(listed) <= 1, f"a listing capped at one item returned {len(listed)} items"
    own = re.compile(rf"arn:[a-z-]+:notifications::{ctx.account}:configuration/[a-z0-9]{{27}}")
    for item in listed:
        assert own.fullmatch(item["arn"]), (
            f"a listed configuration ARN is malformed: {item['arn']!r}"
        )

    # A token the managed listing issued is accepted and moves the listing on by one entry.
    head = notif.list_managed_notification_configurations(maxResults=1)
    issued = head["nextToken"]
    assert isinstance(issued, str) and 1 <= len(issued) <= 4096, (
        f"the managed listing issued a nextToken of an unexpected shape: {type(issued).__name__}"
    )
    after = notif.list_managed_notification_configurations(maxResults=1, nextToken=issued)
    first_arns = [c["arn"] for c in head["managedNotificationConfigurations"]]
    next_arns = [c["arn"] for c in after["managedNotificationConfigurations"]]
    assert len(first_arns) == 1 and len(next_arns) == 1, (
        f"pages capped at one item held {len(first_arns)} and {len(next_arns)} items"
    )
    assert first_arns != next_arns, "the issued nextToken served the first page again"

    # Matches the model's token pattern and length bounds, but no listing produced it.
    forged = base64.b64encode(ctx.unique_name("unissued-token-").encode()).decode()
    refused = ("ValidationException", _EXPECTED_MESSAGE)
    got = _refusal(lambda: notif.list_managed_notification_configurations(
        maxResults=1, nextToken=forged
    ))
    assert got == refused, (
        f"the managed listing answered an unissued nextToken with {got!r}, expected {refused!r}"
    )
    got = _refusal(lambda: notif.list_notification_configurations(maxResults=1, nextToken=forged))
    assert got == refused, f"an unissued nextToken got {got!r}, expected {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
