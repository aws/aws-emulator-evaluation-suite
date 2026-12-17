"""delete-policy-assignment-stale-revision-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-policy-assignment-stale-revision-rejected"
GROUP = "conditional-write"
SERVICES = ["quicksight"]

_TYPE = "CUSTOM_PERMISSIONS"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _profile(ctx, qs, account: str, label: str) -> str:
    """Create a custom permissions profile the check owns and return its ARN."""
    name = ctx.unique_name(f"sim2real-behav-qs-{label}-")
    arn = qs.create_custom_permissions(
        AwsAccountId=account,
        CustomPermissionsName=name,
        Capabilities={"ExportToExcel": "DENY"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Arn"]
    ctx.on_cleanup(_teardown(
        lambda n=name: qs.delete_custom_permissions(AwsAccountId=account, CustomPermissionsName=n),
        "ResourceNotFoundException",
    ))
    assert arn.startswith(f"arn:aws:quicksight:{ctx.region}:{account}:custompermissions/"), (
        f"custom permissions ARN has an unexpected form: {arn!r}"
    )
    return arn


def _unassign(qs, account: str, principal: str) -> None:
    """Delete whichever custom permissions profile ``principal`` holds now, if any."""
    held = qs.get_policy_assignment(AccountId=account, PolicyType=_TYPE, PrincipalArn=principal)
    if "PolicyArn" in held:
        qs.delete_policy_assignment(
            AccountId=account, PolicyArn=held["PolicyArn"], PrincipalArn=principal,
        )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A delete carrying a revision older than the assignment's is refused and keeps the assignment,
    and the same delete at the current revision removes it.
    """
    qs = ctx.client("quicksight")
    account = ctx.client("sts").get_caller_identity()["Account"]
    _ensure_quicksight_subscribed(ctx, qs, account)
    first = _profile(ctx, qs, account, "cpone")
    second = _profile(ctx, qs, account, "cptwo")

    group_name = ctx.unique_name("sim2real-behav-qs-revgrp-")
    group_arn = qs.create_group(
        AwsAccountId=account, Namespace="default", GroupName=group_name,
        Description="conditional delete principal",
    )["Group"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: qs.delete_group(AwsAccountId=account, Namespace="default", GroupName=group_name),
        "ResourceNotFoundException",
    ))
    assert group_arn == f"arn:aws:quicksight:{ctx.region}:{account}:group/default/{group_name}", (
        f"group ARN has an unexpected form: {group_arn!r}"
    )

    put1 = qs.put_policy_assignment(AccountId=account, PolicyArn=first, PrincipalArn=group_arn)
    ctx.on_cleanup(_teardown(
        lambda: _unassign(qs, account, group_arn), "ResourceNotFoundException",
    ))
    assert put1["PolicyArn"] == first and "ReplacedPolicyArn" not in put1, (
        f"first assignment answered {put1['PolicyArn']!r}, replaced {put1.get('ReplacedPolicyArn')!r}"
    )
    stale = put1["Revision"]

    put2 = qs.put_policy_assignment(AccountId=account, PolicyArn=second, PrincipalArn=group_arn)
    assert put2["PolicyArn"] == second and put2.get("ReplacedPolicyArn") == first, (
        f"replacing assignment answered {put2['PolicyArn']!r}, "
        f"replaced {put2.get('ReplacedPolicyArn')!r}; expected the first profile replaced"
    )
    current = put2["Revision"]
    assert current > stale, f"revision did not advance on replace: {stale!r} -> {current!r}"

    got = _refusal(lambda: qs.delete_policy_assignment(
        AccountId=account, PolicyArn=second, PrincipalArn=group_arn, Revision=stale,
    ))
    assert got == ("ConflictException", "The request conflicts with the current state."), (
        f"a delete at the stale revision was refused with {got!r}"
    )

    held = qs.get_policy_assignment(AccountId=account, PolicyType=_TYPE, PrincipalArn=group_arn)
    assert (held.get("PolicyArn"), held.get("Revision")) == (second, current), (
        f"after the refused delete the assignment reads {held.get('PolicyArn')!r} "
        f"at revision {held.get('Revision')!r}; expected the second profile at {current!r}"
    )

    qs.delete_policy_assignment(
        AccountId=account, PolicyArn=second, PrincipalArn=group_arn, Revision=current,
    )
    gone = qs.get_policy_assignment(AccountId=account, PolicyType=_TYPE, PrincipalArn=group_arn)
    assert "PolicyArn" not in gone and "Revision" not in gone, (
        f"after the delete at the current revision the principal still reads "
        f"{gone.get('PolicyArn')!r} at revision {gone.get('Revision')!r}"
    )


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
