"""group-membership-add-remove-reflected-in-listing."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "group-membership-add-remove-reflected-in-listing"
GROUP = "state"
SERVICES = ["quicksight"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Adding then removing a user from a group is reflected in ListGroupMemberships."""
    qs = ctx.client("quicksight")
    iam = ctx.client("iam")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    _ensure_quicksight_subscribed(ctx, qs, account_id)
    namespace = "default"
    group_name = ctx.unique_name("s2r-grp-")
    user_name = ctx.unique_name("s2r-usr-")

    qs.create_group(AwsAccountId=account_id, Namespace=namespace, GroupName=group_name)
    ctx.on_cleanup(
        lambda: qs.delete_group(AwsAccountId=account_id, Namespace=namespace, GroupName=group_name)
    )

    iam_user_name = ctx.unique_name("s2r-usr-iam")
    iam.create_user(UserName=iam_user_name)
    ctx.on_cleanup(lambda: iam.delete_user(UserName=iam_user_name))
    iam_arn = iam.get_user(UserName=iam_user_name)["User"]["Arn"]

    registered = _register_iam_user_with_retry(
        qs,
        AwsAccountId=account_id,
        Namespace=namespace,
        IdentityType="IAM",
        IamArn=iam_arn,
        Email=f"{user_name}@example.com",
        UserRole="READER",
    )["User"]
    user_name = registered["UserName"]
    ctx.on_cleanup(
        lambda: qs.delete_user(AwsAccountId=account_id, Namespace=namespace, UserName=user_name)
    )

    qs.create_group_membership(
        AwsAccountId=account_id, Namespace=namespace, GroupName=group_name, MemberName=user_name
    )
    members = qs.list_group_memberships(
        AwsAccountId=account_id, Namespace=namespace, GroupName=group_name
    )["GroupMemberList"]
    assert any(m["MemberName"] == user_name for m in members), members

    qs.delete_group_membership(
        AwsAccountId=account_id, Namespace=namespace, GroupName=group_name, MemberName=user_name
    )
    members_after = qs.list_group_memberships(
        AwsAccountId=account_id, Namespace=namespace, GroupName=group_name
    )["GroupMemberList"]
    assert not any(m["MemberName"] == user_name for m in members_after), members_after


def _register_iam_user_with_retry(qs, timeout_s=60.0, interval_s=3.0, **kwargs):
    """A freshly created IAM user can take a few seconds to propagate to other AWS
    services; retry past QuickSight's transient ResourceNotFoundException for it."""
    import time as _time

    from botocore.exceptions import ClientError

    deadline = _time.monotonic() + timeout_s
    while True:
        try:
            return qs.register_user(**kwargs)
        except ClientError as e:
            if e.response["Error"]["Code"] != "ResourceNotFoundException" or _time.monotonic() >= deadline:
                raise
            _time.sleep(interval_s)


def _ensure_quicksight_subscribed(ctx, qs, account_id) -> None:
    """Subscribe the account to QuickSight when it has none, cancelling that subscription after."""
    # A subscription the account already has is used as is and never cancelled. One this check
    # creates (ENTERPRISE, IAM_ONLY) gets a teardown right after its create; LIFO order runs it
    # after every other teardown, since cancelling deletes all of the account's QuickSight assets.
    # A cancelled subscription's name stays taken for minutes, so each run subscribes under a name
    # of its own, and a create refused because the name is not available is retried with backoff.
    import time

    from botocore.exceptions import ClientError

    status = _quicksight_subscription_status(qs, account_id)
    if status in ("ACCOUNT_CREATED", "ENABLED"):
        return
    if status == "UNSUBSCRIBE_IN_PROGRESS":
        _wait_quicksight_subscription(ctx, qs, account_id, (None, "UNSUBSCRIBED"), 600.0)

    name = ctx.unique_name(f"sim2real-behav-qs-{account_id}-")
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(0.0, min(600.0, left / 3)))
    delay = 2.0
    while True:
        try:
            qs.create_account_subscription(
                AwsAccountId=account_id,
                AccountName=name,
                NotificationEmail="sim2real-probe@example.com",
                AuthenticationMethod="IAM_ONLY",
                Edition="ENTERPRISE",
            )
            break
        except ClientError as e:
            err = e.response["Error"]
            if err["Code"] != "ResourceExistsException":
                raise
            if "name is not available" not in (err.get("Message") or ""):
                # Another subscription exists now; it is not this check's to cancel.
                _wait_quicksight_subscription(
                    ctx, qs, account_id, ("ACCOUNT_CREATED", "ENABLED"), 300.0
                )
                return
            if time.monotonic() + delay > deadline:
                raise AssertionError(f"quicksight account name {name!r} stayed unavailable: {err}")
            time.sleep(delay)
            delay = min(delay * 2, 30.0)
    ctx.on_cleanup(lambda: _cancel_quicksight_subscription(ctx, qs, account_id))

    status = _wait_quicksight_subscription(
        ctx, qs, account_id, ("ACCOUNT_CREATED", "ENABLED", "ACCOUNT_CREATION_FAILED"), 300.0
    )
    if status == "ACCOUNT_CREATION_FAILED":
        raise AssertionError("quicksight account subscription failed: ACCOUNT_CREATION_FAILED")


def _quicksight_subscription_status(qs, account_id):
    """The account's QuickSight subscription status, or None when it has never subscribed."""
    from botocore.exceptions import ClientError

    try:
        info = qs.describe_account_subscription(AwsAccountId=account_id)["AccountInfo"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None
    return info.get("AccountSubscriptionStatus")


def _wait_quicksight_subscription(ctx, qs, account_id, done, timeout_s):
    """Poll until the subscription status is one of ``done``, bounded by the run's budget."""
    # In a teardown ctx.time_left() counts down the teardown's own budget, which the runner starts
    # when teardowns begin, so the cancellation's wait is not cut short by the check body's time.
    import time

    left = ctx.time_left()
    deadline = time.monotonic() + (timeout_s if left is None else min(timeout_s, left))
    status = _quicksight_subscription_status(qs, account_id)
    while status not in done:
        if time.monotonic() >= deadline:
            raise AssertionError(f"quicksight account subscription still {status}")
        time.sleep(2)
        status = _quicksight_subscription_status(qs, account_id)
    return status


def _cancel_quicksight_subscription(ctx, qs, account_id) -> None:
    """Cancel the subscription this check created and wait until the account is UNSUBSCRIBED."""
    # The delete is refused while termination protection is on, so it is turned off first.
    gone = (None, "UNSUBSCRIBED")
    live = ("ACCOUNT_CREATED", "ENABLED")
    settled = (*gone, *live, "ACCOUNT_CREATION_FAILED", "UNSUBSCRIBE_IN_PROGRESS")
    status = _wait_quicksight_subscription(ctx, qs, account_id, settled, 300.0)
    if status in gone:
        return
    if status in live:
        qs.update_account_settings(
            AwsAccountId=account_id, DefaultNamespace="default", TerminationProtectionEnabled=False
        )
    if status != "UNSUBSCRIBE_IN_PROGRESS":
        # A subscription whose creation failed is deleted too, so no record of it stays behind.
        qs.delete_account_subscription(AwsAccountId=account_id)
    _wait_quicksight_subscription(ctx, qs, account_id, gone, 600.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

