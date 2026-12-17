"""batch-delete-policy-assignment-keeps-other-policy-holder."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-policy-assignment-keeps-other-policy-holder"
GROUP = "partial-batch"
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


def _profile(ctx, qs, account: str, label: str) -> str:
    """Create a custom permissions profile the check owns and return its ARN."""
    name = ctx.unique_name(f"sim2real-behav-qs-{label}-")
    arn = qs.create_custom_permissions(
        AwsAccountId=account,
        CustomPermissionsName=name,
        Capabilities={"ShareDashboards": "DENY"},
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


def _group(ctx, qs, account: str, label: str) -> str:
    """Create a group in the default namespace the check owns and return its ARN."""
    name = ctx.unique_name(f"sim2real-behav-qs-{label}-")
    arn = qs.create_group(
        AwsAccountId=account, Namespace="default", GroupName=name, Description="batch principal",
    )["Group"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda n=name: qs.delete_group(AwsAccountId=account, Namespace="default", GroupName=n),
        "ResourceNotFoundException",
    ))
    assert arn == f"arn:aws:quicksight:{ctx.region}:{account}:group/default/{name}", (
        f"group ARN has an unexpected form: {arn!r}"
    )
    return arn


def _held(qs, account: str, principal: str):
    """The custom permissions policy ARN ``principal`` holds, or None."""
    got = qs.get_policy_assignment(AccountId=account, PolicyType=_TYPE, PrincipalArn=principal)
    return got.get("PolicyArn")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A batch delete removes the policy from its holders and reports a principal holding another
    policy of the same type as a per-entry error, leaving that principal's policy in place.
    """
    qs = ctx.client("quicksight")
    account = ctx.client("sts").get_caller_identity()["Account"]
    _ensure_quicksight_subscribed(ctx, qs, account)
    target = _profile(ctx, qs, account, "cptarget")
    other = _profile(ctx, qs, account, "cpother")
    holder = _group(ctx, qs, account, "holder")
    bystander = _group(ctx, qs, account, "bystander")

    for policy, principal in ((target, holder), (other, bystander)):
        qs.put_policy_assignment(AccountId=account, PolicyArn=policy, PrincipalArn=principal)
        ctx.on_cleanup(lambda p=policy, r=principal: qs.delete_policy_assignment(
            AccountId=account, PolicyArn=p, PrincipalArn=r,
        ))
    assert (_held(qs, account, holder), _held(qs, account, bystander)) == (target, other), (
        "the two assignments did not read back as made"
    )

    out = qs.batch_delete_policy_assignment_by_policy(
        AccountId=account, PolicyArn=target, PrincipalArns=[holder, bystander],
    )
    assert out["PolicyArn"] == target, f"batch answered for {out['PolicyArn']!r}"
    succeeded = [s["PrincipalArn"] for s in out["Success"]]
    assert succeeded == [holder], f"successful entries were {len(succeeded)}: {succeeded!r}"
    assert len(out["Errors"]) == 1, f"expected one per-entry error, got {len(out['Errors'])}"
    entry = out["Errors"][0]
    assert entry["PrincipalArn"] == bystander, "the per-entry error names another principal"
    got = (entry["ErrorCode"], entry["ErrorMessage"])
    assert got == ("ConflictException", "The request conflicts with the current state."), (
        f"the principal holding another policy was reported with {got!r}"
    )

    assert _held(qs, account, holder) is None, "the holder still has the policy after the batch"
    assert _held(qs, account, bystander) == other, (
        "the principal holding another policy lost or changed it in the batch"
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
