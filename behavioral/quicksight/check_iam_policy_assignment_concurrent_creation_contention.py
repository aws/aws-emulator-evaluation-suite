"""iam-policy-assignment-concurrent-creation-contention."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from behavioral_harness import tags

CHECK = "iam-policy-assignment-concurrent-creation-contention"
GROUP = "concurrency"
SERVICES = ["quicksight"]

_READ_ONLY_POLICY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Concurrent CreateIAMPolicyAssignment calls in one namespace either succeed or fail with
    ConcurrentUpdatingException, and every assignment reported as created is then describable as
    a DRAFT with the requested policy."""
    qs = ctx.client("quicksight")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    _ensure_quicksight_subscribed(ctx, qs, account_id)
    namespace = "default"
    names = [ctx.unique_name(f"s2r-race-{i}-") for i in range(6)]

    def _create(name: str):
        from botocore.exceptions import ClientError

        try:
            resp = qs.create_iam_policy_assignment(
                AwsAccountId=account_id,
                Namespace=namespace,
                AssignmentName=name,
                AssignmentStatus="DRAFT",
                PolicyArn=_READ_ONLY_POLICY_ARN,
            )
            return name, "success", resp
        except ClientError as e:
            return name, e.response["Error"]["Code"], e.response["Error"].get("Message")

    results = []
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        futures = [pool.submit(_create, n) for n in names]
        for f in as_completed(futures):
            results.append(f.result())

    succeeded = [name for name, outcome, _ in results if outcome == "success"]
    for name in succeeded:
        ctx.on_cleanup(lambda n=name: _delete_assignment_if_present(qs, account_id, namespace, n))

    for name, outcome, message in results:
        if outcome != "success":
            assert outcome == "ConcurrentUpdatingException", (
                f"racer {name} must either succeed or get ConcurrentUpdatingException, got {outcome} {message!r}"
            )

    assert len(succeeded) >= 1, "no racer ever succeeded"

    for name in succeeded:
        described = _poll_iam_policy_assignment(qs, account_id, namespace, name)
        assert described["AssignmentName"] == name, (name, described.get("AssignmentName"))
        assert described["AssignmentStatus"] == "DRAFT", (name, described.get("AssignmentStatus"))
        assert described["PolicyArn"] == _READ_ONLY_POLICY_ARN, (name, described.get("PolicyArn"))

    rejected = [name for name, outcome, _ in results if outcome == "ConcurrentUpdatingException"]
    for name in rejected:
        from botocore.exceptions import ClientError

        try:
            qs.describe_iam_policy_assignment(
                AwsAccountId=account_id, Namespace=namespace, AssignmentName=name
            )
        except ClientError as e:
            assert e.response["Error"]["Code"] == "ResourceNotFoundException", (
                f"rejected racer {name} should leave no assignment behind, "
                f"got describe error {e.response['Error']['Code']} instead"
            )
            assert e.response["Error"]["Message"] == f"Cannot find an assignment named {name}.", (
                e.response["Error"]
            )
        else:
            raise AssertionError(
                f"rejected racer {name} got ConcurrentUpdatingException on create "
                "but describe found it anyway -- the store is corrupted"
            )


def _delete_assignment_if_present(qs, account_id, namespace, name) -> None:
    from botocore.exceptions import ClientError

    try:
        qs.delete_iam_policy_assignment(AwsAccountId=account_id, Namespace=namespace, AssignmentName=name)
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll_iam_policy_assignment(qs, account_id, namespace, name, timeout_s=60.0, interval_s=2.0):
    """CreateIAMPolicyAssignment is eventually consistent -- an immediate Describe can
    race ahead of the write, so poll past a transient ResourceNotFoundException."""
    import time as _time

    from botocore.exceptions import ClientError

    deadline = _time.monotonic() + timeout_s
    while True:
        try:
            return qs.describe_iam_policy_assignment(
                AwsAccountId=account_id, Namespace=namespace, AssignmentName=name
            )["IAMPolicyAssignment"]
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
