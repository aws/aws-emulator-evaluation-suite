"""delete-policy-assignment-naming-unheld-profile-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-policy-assignment-naming-unheld-profile-rejected'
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Deleting a group's assignment while naming a profile the group does not hold is refused as
    a conflict and leaves its profile in place; naming the held profile removes it.
    """
    qs = ctx.client("quicksight")
    account = ctx.account
    _ensure_quicksight_subscribed(ctx, qs, account)
    arns = []
    for prefix, capability in (("sim2real-behav-qs-dlh-", "ExportToExcel"),
                               ("sim2real-behav-qs-dlo-", "CreateAndUpdateThemes")):
        name = ctx.unique_name(prefix)
        arn = qs.create_custom_permissions(
            AwsAccountId=account, CustomPermissionsName=name, Capabilities={capability: "DENY"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Arn"]
        ctx.on_cleanup(_teardown(
            lambda n=name: qs.delete_custom_permissions(AwsAccountId=account,
                                                        CustomPermissionsName=n),
            "ResourceNotFoundException",
        ))
        assert _PROFILE_ARN.match(arn), f"CreateCustomPermissions Arn has the wrong form: {arn!r}"
        arns.append(arn)
    held_arn, other_arn = arns

    group = ctx.unique_name("sim2real-behav-qs-dlg-")
    group_arn = qs.create_group(AwsAccountId=account, Namespace="default", GroupName=group,
                                Description="sim2real delete group")["Group"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda g=group: qs.delete_group(AwsAccountId=account, Namespace="default", GroupName=g),
        "ResourceNotFoundException",
    ))
    assert _GROUP_ARN.match(group_arn), f"CreateGroup returned an Arn of the wrong form: {group_arn!r}"

    qs.put_policy_assignment(AccountId=account, PolicyArn=held_arn, PrincipalArn=group_arn)
    ctx.on_cleanup(_teardown(
        lambda: qs.delete_policy_assignment(AccountId=account, PolicyArn=held_arn,
                                            PrincipalArn=group_arn),
        "ResourceNotFoundException",
    ))
    _await_held(ctx, qs, account, group_arn, held_arn)

    got = _refusal(lambda: qs.delete_policy_assignment(AccountId=account, PolicyArn=other_arn,
                                                       PrincipalArn=group_arn))
    assert got == ("ConflictException", _CONFLICT), (
        f"deleting an assignment of an unheld profile answered {got!r}; expected "
        f"ConflictException with {_CONFLICT!r}"
    )
    after = qs.get_policy_assignment(AccountId=account, PolicyType="CUSTOM_PERMISSIONS",
                                     PrincipalArn=group_arn).get("PolicyArn")
    assert after == held_arn, f"after the refusal the group holds {after!r}, not its own profile"

    qs.delete_policy_assignment(AccountId=account, PolicyArn=held_arn, PrincipalArn=group_arn)
    gone = _await_held(ctx, qs, account, group_arn, None)
    assert "Revision" not in gone, f"an unassigned group still reports a revision: {gone!r}"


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
