"""list-managed-configurations-channel-identifier-pattern-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-managed-configurations-channel-identifier-pattern-rejected"
GROUP = "validation"
SERVICES = ["notifications"]

_PATTERN_TEXT = (
    "(ACCOUNT_PRIMARY|ACCOUNT_ALTERNATE_BILLING|ACCOUNT_ALTERNATE_OPERATIONS|"
    "ACCOUNT_ALTERNATE_SECURITY|arn:[a-z-]{3,10}:(chatbot|consoleapp|notifications-contacts):"
    "[a-zA-Z0-9-]*:[0-9]{12}:[a-zA-Z0-9-_.@]+/[a-zA-Z0-9/_.@:-]+)"
)
_REFUSAL = (
    "1 validation error detected: Value at 'channelIdentifier' failed to satisfy constraint: "
    f"Member must satisfy regular expression pattern: {_PATTERN_TEXT}"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListManagedNotificationConfigurations refuses a channelIdentifier off its pattern, lists
    nothing for an unassociated chat channel ARN that fits it, and lists one to maxResults of
    the caller's own managed configurations for the ACCOUNT_PRIMARY contact."""
    notif = _client(ctx)
    lowered = _refusal(lambda: notif.list_managed_notification_configurations(
        channelIdentifier="account_primary"))
    assert lowered == ("ValidationException", _REFUSAL), f"lower-case contact answered {lowered!r}"

    topic = f"arn:aws:sns:{ctx.region}:{ctx.account}:topic/{ctx.unique_name('sim2real-chan')}"
    foreign = _refusal(lambda: notif.list_managed_notification_configurations(
        channelIdentifier=topic))
    assert foreign == ("ValidationException", _REFUSAL), f"SNS topic ARN answered {foreign!r}"

    channel = (f"arn:aws:chatbot::{ctx.account}:chat-configuration/"
               f"{ctx.unique_name('sim2real-chan')}")
    unassociated = notif.list_managed_notification_configurations(channelIdentifier=channel)
    listed = unassociated["managedNotificationConfigurations"]
    assert listed == [], f"an unassociated channel listed configurations: {listed!r}"

    primary = notif.list_managed_notification_configurations(
        channelIdentifier="ACCOUNT_PRIMARY", maxResults=5)["managedNotificationConfigurations"]
    assert 1 <= len(primary) <= 5, f"ACCOUNT_PRIMARY with maxResults=5 listed {len(primary)}"
    own = re.compile(
        rf"arn:aws:notifications::{ctx.account}:managed-notification-configuration/.+")
    strays = [c.get("arn") for c in primary if not own.fullmatch(c.get("arn", ""))]
    assert not strays, f"{len(strays)} listed ARNs are not managed configurations of the caller"


def _client(ctx):
    """The User Notifications control plane is served from us-east-1 only."""
    return ctx.client("notifications", region="us-east-1")


def _refusal(call):
    """Return (code, message) of the refused call; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {answer!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
