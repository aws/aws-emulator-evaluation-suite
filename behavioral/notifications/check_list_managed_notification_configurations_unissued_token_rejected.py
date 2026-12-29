"""list-managed-notification-configurations-unissued-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-managed-notification-configurations-unissued-token-rejected"
GROUP = "pagination"
SERVICES = ["notifications"]

# Matches the model's nextToken pattern, so only the service can tell it was never issued.
_FORGED_TOKEN = "Zm9yZ2VkLXBhZ2UtY3Vyc29yLTAwMDE="


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListManagedNotificationConfigurations refuses a nextToken it never issued,
    while the token it did issue resumes the listing.
    """
    # The User Notifications control plane is served from us-east-1 for every Region.
    notif = ctx.client("notifications", region="us-east-1")

    first = notif.list_managed_notification_configurations(maxResults=1)
    assert len(first["managedNotificationConfigurations"]) == 1, (
        f"maxResults=1 returned {len(first['managedNotificationConfigurations'])} items"
    )
    issued = first.get("nextToken")
    assert issued, "a one-item page of a multi-item list carried no nextToken"
    assert issued != _FORGED_TOKEN, "the service issued the forged token itself"
    first_arn = first["managedNotificationConfigurations"][0]["arn"]

    resumed = notif.list_managed_notification_configurations(maxResults=1, nextToken=issued)
    resumed_arns = [c["arn"] for c in resumed["managedNotificationConfigurations"]]
    assert len(resumed_arns) == 1 and resumed_arns[0] != first_arn, (
        f"the issued token resumed at {len(resumed_arns)} item(s), repeating page one: "
        f"{first_arn in resumed_arns!r}"
    )

    got = _refusal(
        lambda: notif.list_managed_notification_configurations(
            maxResults=1, nextToken=_FORGED_TOKEN
        )
    )
    assert got == ("ValidationException", "Invalid nextToken"), (
        f"an unissued nextToken was refused with {got!r}"
    )

    again = notif.list_managed_notification_configurations(maxResults=1, nextToken=issued)
    again_arns = [c["arn"] for c in again["managedNotificationConfigurations"]]
    assert again_arns == resumed_arns, (
        "after the refusal the issued token no longer resumed at the same item: "
        f"{len(again_arns)} item(s), same={again_arns == resumed_arns!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
