"""role-membership-group-lifecycle."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "role-membership-group-lifecycle"
GROUP = "overly-permissive"
SERVICES = ["quicksight"]

_IDENTITY_STORE_DENIAL = "Operation is disabled for identities managed by QuickSight. "


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRoleMembership and ListRoleMemberships fail with AccessDeniedException naming the
    identity store restriction on an IAM_ONLY account, while a group is created, described,
    deleted and then reported gone."""
    qs = ctx.client("quicksight")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    _ensure_quicksight_subscribed(ctx, qs, account_id)
    namespace = "default"
    group_name = ctx.unique_name("s2r-role-grp-")
    role = "READER"

    # positive control: group management itself works on a healthy account/credentials
    qs.create_group(AwsAccountId=account_id, Namespace=namespace, GroupName=group_name)
    ctx.on_cleanup(lambda: _delete_group_if_present(qs, account_id, namespace, group_name))

    list_err = _client_error(
        lambda: qs.list_role_memberships(AwsAccountId=account_id, Namespace=namespace, Role=role)
    )
    assert list_err["Code"] == "AccessDeniedException", (
        f"expected ListRoleMemberships to be denied for an IAM_ONLY identity store, got {list_err}"
    )
    assert list_err["Message"] == _IDENTITY_STORE_DENIAL, (
        f"expected the denial to name the identity-store restriction, not a bare "
        f"permissions denial, got message: {list_err['Message']!r}"
    )

    create_err = _client_error(
        lambda: qs.create_role_membership(
            AwsAccountId=account_id, Namespace=namespace, Role=role, MemberName=group_name
        )
    )
    assert create_err["Code"] == "AccessDeniedException", (
        f"expected CreateRoleMembership to be denied for an IAM_ONLY identity store, got {create_err}"
    )
    assert create_err["Message"] == _IDENTITY_STORE_DENIAL, (
        f"expected the denial to name the identity-store restriction, not a bare "
        f"permissions denial, got message: {create_err['Message']!r}"
    )

    # effect absent: the group itself is unaffected and still describable
    described = qs.describe_group(AwsAccountId=account_id, Namespace=namespace, GroupName=group_name)[
        "Group"
    ]
    assert described["GroupName"] == group_name, (
        f"expected the group untouched by the denied calls, got {described}"
    )

    # the group's own delete: proves gone, and a mutation on the dead id also fails
    qs.delete_group(AwsAccountId=account_id, Namespace=namespace, GroupName=group_name)
    not_found_err = _client_error(
        lambda: qs.describe_group(AwsAccountId=account_id, Namespace=namespace, GroupName=group_name)
    )
    assert not_found_err["Code"] == "ResourceNotFoundException", (
        f"expected a deleted group to be independently unreadable, got {not_found_err}"
    )
    group_gone = (
        f"Group {group_name} does not exist in the namespace {namespace} of account {account_id}. "
        f"AWS account id: {account_id}, groupName: {group_name}. "
    )
    assert not_found_err["Message"] == group_gone, not_found_err
    update_err = _client_error(
        lambda: qs.update_group(
            AwsAccountId=account_id, Namespace=namespace, GroupName=group_name, Description="dead"
        )
    )
    assert update_err["Code"] == "ResourceNotFoundException", (
        f"expected a mutation on the deleted group to also fail not-found, got {update_err}"
    )
    assert update_err["Message"] == group_gone, update_err


def _client_error(fn):
    """Call fn(); return its botocore Error dict. An unexpected SUCCESS raises."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]
    raise AssertionError(f"expected AWS to reject this call, but it SUCCEEDED and returned {result!r}")


def _delete_group_if_present(qs, account_id, namespace, group_name) -> None:
    from botocore.exceptions import ClientError

    try:
        qs.delete_group(AwsAccountId=account_id, Namespace=namespace, GroupName=group_name)
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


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
