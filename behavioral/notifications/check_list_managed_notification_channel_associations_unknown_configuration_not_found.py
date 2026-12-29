"""list-managed-notification-channel-associations-unknown-configuration-not-found."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-managed-notification-channel-associations-unknown-configuration-not-found"
GROUP = "read"
SERVICES = ["notifications"]


def _refusal(call):
    """The (code, message) a refused call answers; a call that succeeds is a failure."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    resp.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the request to be refused, it answered {resp!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Channel associations list for a managed configuration the service publishes, and a
    well-formed ARN naming a sub-category that does not exist is refused with ResourceNotFoundException.
    """
    # The User Notifications control plane is served from us-east-1 only.
    notif = ctx.client("notifications", region="us-east-1")
    listed = notif.list_managed_notification_configurations(maxResults=100)
    entries = listed["managedNotificationConfigurations"]
    assert entries, "the first page of managed notification configurations was empty"
    real = entries[0]["arn"]
    form = (
        rf"(arn:[a-z-]{{3,10}}:notifications::{ctx.account}:managed-notification-configuration"
        r"/category/[a-zA-Z0-9\-]{3,64})/sub-category/[a-zA-Z0-9\-]{3,64}"
    )
    parts = re.fullmatch(form, real)
    assert parts, f"a listed managed configuration ARN did not have the modeled form: {real!r}"

    known = notif.list_managed_notification_channel_associations(
        managedNotificationConfigurationArn=real
    )
    assert isinstance(known["channelAssociations"], list), (
        f"the published configuration's associations answered {known!r}"
    )

    absent = f"{parts.group(1)}/sub-category/{ctx.unique_name('sim2real-absent')}"
    assert re.fullmatch(form, absent), f"the absent ARN is not of the modeled form: {absent!r}"
    got = _refusal(
        lambda: notif.list_managed_notification_channel_associations(
            managedNotificationConfigurationArn=absent
        )
    )
    want = ("ResourceNotFoundException", f"ManagedNotificationConfigurationArn with arn {absent} not found")
    assert got == want, f"associations of an absent configuration answered {got!r}, expected {want!r}"

    read = _refusal(lambda: notif.get_managed_notification_configuration(arn=absent))
    want_read = ("ResourceNotFoundException", f"managed notification configuration with arn {absent} not found")
    assert read == want_read, f"reading the absent configuration answered {read!r}, expected {want_read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
