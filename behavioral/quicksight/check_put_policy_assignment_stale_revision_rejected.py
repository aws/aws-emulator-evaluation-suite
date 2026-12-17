"""put-policy-assignment-stale-revision-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'put-policy-assignment-stale-revision-rejected'
GROUP = 'governance-policy'
SERVICES = ['quicksight']

_PROFILE_ARN = re.compile(r"^arn:aws[a-z-]*:quicksight:[a-z0-9-]+:[0-9]{12}:custompermissions/.+$")
_GROUP_ARN = re.compile(r"^arn:aws[a-z-]*:quicksight:[a-z0-9-]+:[0-9]{12}:group/default/.+$")
_CONFLICT = "The request conflicts with the current state."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _unassign(qs, account: str, group_arn: str) -> None:
    """Delete whichever custom permissions profile the group holds."""
    held = qs.get_policy_assignment(AccountId=account, PolicyType="CUSTOM_PERMISSIONS",
                                    PrincipalArn=group_arn).get("PolicyArn")
    if held:
        qs.delete_policy_assignment(AccountId=account, PolicyArn=held, PrincipalArn=group_arn)


def _await_held(ctx, qs, account: str, group_arn: str, expected) -> dict:
    """Poll GetPolicyAssignment until the group's custom permissions profile is ``expected``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, min(120.0, left - 30.0)))
    while True:
        answer = qs.get_policy_assignment(AccountId=account, PolicyType="CUSTOM_PERMISSIONS",
                                          PrincipalArn=group_arn)
        if answer.get("PolicyArn") == expected:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the group holds {answer.get('PolicyArn')!r}; expected {expected!r}"
            )
        time.sleep(2)


def _profile(ctx, qs, account: str, prefix: str, capability: str) -> str:
    name = ctx.unique_name(prefix)
    arn = qs.create_custom_permissions(
        AwsAccountId=account, CustomPermissionsName=name, Capabilities={capability: "DENY"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Arn"]
    ctx.on_cleanup(_teardown(
        lambda n=name: qs.delete_custom_permissions(AwsAccountId=account, CustomPermissionsName=n),
        "ResourceNotFoundException",
    ))
    assert _PROFILE_ARN.match(arn), f"CreateCustomPermissions returned an Arn of the wrong form: {arn!r}"
    return arn


@tags("axis:rejection", "cap:c2", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """An assignment conditioned on a revision older than the current one is refused with a
    conflict and changes nothing; the same request at the current revision then succeeds.
    """
    qs = ctx.client("quicksight")
    account = ctx.account
    _ensure_quicksight_subscribed(ctx, qs, account)
    keep_arn = _profile(ctx, qs, account, "sim2real-behav-qs-rv1-", "PrintReports")
    move_arn = _profile(ctx, qs, account, "sim2real-behav-qs-rv2-", "ShareDashboards")

    group = ctx.unique_name("sim2real-behav-qs-rvg-")
    group_arn = qs.create_group(AwsAccountId=account, Namespace="default", GroupName=group,
                                Description="sim2real revision group")["Group"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda g=group: qs.delete_group(AwsAccountId=account, Namespace="default", GroupName=g),
        "ResourceNotFoundException",
    ))
    assert _GROUP_ARN.match(group_arn), f"CreateGroup returned an Arn of the wrong form: {group_arn!r}"

    first = qs.put_policy_assignment(AccountId=account, PolicyArn=keep_arn, PrincipalArn=group_arn)
    ctx.on_cleanup(_teardown(lambda: _unassign(qs, account, group_arn), "ResourceNotFoundException"))
    stale = first["Revision"]
    moved = qs.put_policy_assignment(AccountId=account, PolicyArn=move_arn, PrincipalArn=group_arn)
    current = moved["Revision"]
    assert current > stale, f"revision went from {stale!r} to {current!r}; it must increase"

    got = _refusal(lambda: qs.put_policy_assignment(
        AccountId=account, PolicyArn=keep_arn, PrincipalArn=group_arn, Revision=stale))
    assert got == ("ConflictException", _CONFLICT), (
        f"an assignment at stale revision {stale!r} answered {got!r}; expected ConflictException "
        f"with {_CONFLICT!r}"
    )

    held = _await_held(ctx, qs, account, group_arn, move_arn)
    assert (held.get("PolicyArn"), held.get("Revision")) == (move_arn, current), (
        f"after the refusal the group holds {held.get('PolicyArn')!r} at revision "
        f"{held.get('Revision')!r}; expected the second profile at {current!r}"
    )

    redo = qs.put_policy_assignment(AccountId=account, PolicyArn=keep_arn, PrincipalArn=group_arn,
                                    Revision=current)
    assert (redo["PolicyArn"], redo.get("ReplacedPolicyArn")) == (keep_arn, move_arn), (
        f"the assignment at the current revision answered PolicyArn {redo['PolicyArn']!r}, "
        f"ReplacedPolicyArn {redo.get('ReplacedPolicyArn')!r}"
    )
    assert redo["Revision"] > current, (
        f"revision went from {current!r} to {redo['Revision']!r} on an accepted change"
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
