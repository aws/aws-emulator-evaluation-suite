"""iam-policy-assignment-status-transitions."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "iam-policy-assignment-status-transitions"
GROUP = "state-machine"
SERVICES = ["quicksight"]

_READ_ONLY_POLICY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"


def _client_error(fn):
    """Call fn(); return its botocore Error dict (Code, Message). An unexpected SUCCESS raises,
    because a target accepting a call real AWS refuses must not read as a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected AWS to reject this call, but it SUCCEEDED and returned {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An IAMPolicyAssignment's AssignmentStatus moves DRAFT -> ENABLED -> DISABLED as
    driven by UpdateIAMPolicyAssignment, and each transition is visible on describe."""
    qs = ctx.client("quicksight")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    _ensure_quicksight_subscribed(ctx, qs, account_id)
    namespace = "default"
    name = ctx.unique_name("s2r-assign-")

    created = qs.create_iam_policy_assignment(
        AwsAccountId=account_id,
        Namespace=namespace,
        AssignmentName=name,
        AssignmentStatus="DRAFT",
        PolicyArn=_READ_ONLY_POLICY_ARN,
    )
    assert created["AssignmentStatus"] == "DRAFT", (
        f"expected CreateIAMPolicyAssignment to echo DRAFT, got {created.get('AssignmentStatus')!r}"
    )
    ctx.on_cleanup(lambda: _delete_assignment_if_present(qs, account_id, namespace, name))

    described = _poll_iam_policy_assignment(qs, account_id, namespace, name)
    assert described["AssignmentStatus"] == "DRAFT", (
        f"expected an independent describe to see DRAFT, got {described.get('AssignmentStatus')!r}"
    )

    enabled = _update_assignment_once_visible(
        ctx,
        qs,
        AwsAccountId=account_id,
        Namespace=namespace,
        AssignmentName=name,
        AssignmentStatus="ENABLED",
    )
    assert enabled["AssignmentStatus"] == "ENABLED", (
        f"expected UpdateIAMPolicyAssignment to echo ENABLED, got {enabled.get('AssignmentStatus')!r}"
    )
    described_enabled = _describe_assignment_until(ctx, qs, account_id, namespace, name, "ENABLED")
    assert described_enabled["AssignmentStatus"] == "ENABLED", (
        f"expected an independent describe to see ENABLED, got {described_enabled.get('AssignmentStatus')!r}"
    )

    disabled = _update_assignment_once_visible(
        ctx,
        qs,
        AwsAccountId=account_id,
        Namespace=namespace,
        AssignmentName=name,
        AssignmentStatus="DISABLED",
    )
    assert disabled["AssignmentStatus"] == "DISABLED", (
        f"expected UpdateIAMPolicyAssignment to echo DISABLED, got {disabled.get('AssignmentStatus')!r}"
    )
    described_disabled = _describe_assignment_until(ctx, qs, account_id, namespace, name, "DISABLED")
    assert described_disabled["AssignmentStatus"] == "DISABLED", (
        f"expected an independent describe to see DISABLED, got {described_disabled.get('AssignmentStatus')!r}"
    )

    qs.delete_iam_policy_assignment(AwsAccountId=account_id, Namespace=namespace, AssignmentName=name)
    _poll_until_not_found(qs, account_id, namespace, name)
    mutation_err = _client_error(
        lambda: qs.update_iam_policy_assignment(
            AwsAccountId=account_id,
            Namespace=namespace,
            AssignmentName=name,
            AssignmentStatus="ENABLED",
        )
    )
    assert mutation_err["Code"] == "ResourceNotFoundException", (
        f"expected a mutation on the deleted assignment to fail not-found, got {mutation_err!r}"
    )
    assert mutation_err["Message"] == f"Cannot find an assignment named {name}.", mutation_err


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


def _poll_until_not_found(qs, account_id, namespace, name, timeout_s=60.0, interval_s=2.0):
    """DeleteIAMPolicyAssignment is eventually consistent too -- an immediate Describe can
    still return the just-deleted assignment, so poll until it genuinely 404s."""
    import time as _time

    from botocore.exceptions import ClientError

    deadline = _time.monotonic() + timeout_s
    while True:
        try:
            qs.describe_iam_policy_assignment(
                AwsAccountId=account_id, Namespace=namespace, AssignmentName=name
            )
            code = None
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return
        if _time.monotonic() >= deadline:
            raise AssertionError(
                f"deleted assignment never read back not-found within {timeout_s}s; last describe code={code!r}"
            )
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



def _update_assignment_once_visible(ctx, qs, **kwargs):
    """UpdateIAMPolicyAssignment, retried while it cannot find the assignment just created."""
    # On a just-created subscription an update can answer ResourceNotFoundException for an
    # assignment a describe already shows; it is retried with backoff, bounded by the run's budget.
    import time

    from botocore.exceptions import ClientError

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left / 3)))
    delay = 2.0
    while True:
        try:
            return qs.update_iam_policy_assignment(**kwargs)
        except ClientError as e:
            if e.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() + delay >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _describe_assignment_until(ctx, qs, account_id, namespace, name, status):
    """DescribeIAMPolicyAssignment, polled until it reads ``status``, bounded; the last answer."""
    import time

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left / 3)))
    while True:
        got = qs.describe_iam_policy_assignment(
            AwsAccountId=account_id, Namespace=namespace, AssignmentName=name
        )["IAMPolicyAssignment"]
        if got.get("AssignmentStatus") == status or time.monotonic() >= deadline:
            return got
        time.sleep(2)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

