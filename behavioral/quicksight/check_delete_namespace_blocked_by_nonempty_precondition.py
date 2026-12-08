"""delete-namespace-blocked-by-nonempty-precondition."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "delete-namespace-blocked-by-nonempty-precondition"
GROUP = "overly-permissive"
SERVICES = ["quicksight"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteNamespace on "default" fails with InvalidParameterValueException ("Cannot delete the
    default namespace.") and leaves it CREATED, while a fresh namespace, once CREATED, is
    deleted and then reported as not found."""
    qs = ctx.client("quicksight")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    _ensure_quicksight_subscribed(ctx, qs, account_id)

    # "default" always exists once the account is subscribed.
    default_info = qs.describe_namespace(AwsAccountId=account_id, Namespace="default")["Namespace"]
    assert default_info["CreationStatus"] == "CREATED", (
        f"expected the default namespace to already be CREATED, got {default_info!r}"
    )

    err = _client_error(
        lambda: qs.delete_namespace(AwsAccountId=account_id, Namespace="default")
    )
    assert err["Code"] == "InvalidParameterValueException", (
        f"expected InvalidParameterValueException deleting the default namespace, got {err!r}"
    )
    assert err["Message"] == "Cannot delete the default namespace.", err

    # effect absent: default namespace is still there, untouched
    still_there = qs.describe_namespace(AwsAccountId=account_id, Namespace="default")["Namespace"]
    assert still_there["CreationStatus"] == "CREATED", (
        f"expected default namespace to remain CREATED, got {still_there['CreationStatus']!r}"
    )

    # positive control: an unrelated, freshly created namespace can be deleted
    namespace = ctx.unique_name("s2rprec")
    qs.create_namespace(
        AwsAccountId=account_id,
        Namespace=namespace,
        IdentityStore="QUICKSIGHT",
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _best_effort_delete_namespace(qs, account_id, namespace))
    _poll_namespace_created(qs, account_id, namespace)

    qs.delete_namespace(AwsAccountId=account_id, Namespace=namespace)
    gone = _poll_namespace_gone(qs, account_id, namespace)
    assert gone, f"expected {namespace!r} to become unreachable after delete, still present"

    # deletes prove gone and unusable: a mutation on the dead id fails specifically
    dead_err = _client_error(
        lambda: qs.delete_namespace(AwsAccountId=account_id, Namespace=namespace)
    )
    assert dead_err["Code"] == "ResourceNotFoundException", (
        f"expected ResourceNotFoundException re-deleting a gone namespace, got {dead_err!r}"
    )
    assert dead_err["Message"] == (
        f"Namespace {namespace} not found Failed to delete namespace {namespace} "
        f"for account {account_id}. "
    ), dead_err


def _client_error(fn):
    """Call fn(); return its botocore Error dict (Code, Message). An unexpected SUCCESS raises,
    because a target accepting a call real AWS refuses must not read as a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]
    raise AssertionError(f"expected AWS to reject this call, but it SUCCEEDED and returned {result!r}")


def _best_effort_delete_namespace(qs, account_id, namespace) -> None:
    try:
        qs.delete_namespace(AwsAccountId=account_id, Namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll_namespace_created(qs, account_id, namespace, timeout_s=180.0, interval_s=5.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        resp = qs.describe_namespace(AwsAccountId=account_id, Namespace=namespace)
        last = resp["Namespace"]
        if last["CreationStatus"] in ("CREATED", "RETRYABLE_FAILURE", "NON_RETRYABLE_FAILURE"):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"namespace never reached a terminal status: {last}")


def _poll_namespace_gone(qs, account_id, namespace, timeout_s=180.0, interval_s=5.0):
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last_status = None
    while time.monotonic() < deadline:
        try:
            resp = qs.describe_namespace(AwsAccountId=account_id, Namespace=namespace)
        except ClientError as e:
            if e.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        last_status = resp["Namespace"]["CreationStatus"]
        time.sleep(interval_s)
    raise AssertionError(
        f"{namespace!r} never became unreachable after delete; last status {last_status!r}"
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
