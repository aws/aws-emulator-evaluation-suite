"""theme-creation-reaches-successful-state."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "theme-creation-reaches-successful-state"
GROUP = "state-machine"
SERVICES = ["quicksight"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTheme's CreationStatus settles on CREATION_SUCCESSFUL and the configured
    color palette round-trips exactly through DescribeTheme."""
    qs = ctx.client("quicksight")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    _ensure_quicksight_subscribed(ctx, qs, account_id)
    theme_id = ctx.unique_name("s2r-theme-")
    colors = ["#1B2631", "#2C3E50", "#154360", "#0B5345", "#7D6608", "#78281F", "#4A235A", "#1B4F72"]

    created = qs.create_theme(
        AwsAccountId=account_id,
        ThemeId=theme_id,
        Name=theme_id,
        BaseThemeId="MIDNIGHT",
        Configuration={"DataColorPalette": {"Colors": colors}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_theme_if_present(qs, account_id, theme_id))

    status = _poll_theme_creation_terminal(qs, account_id, theme_id, timeout_s=120.0)
    assert status == "CREATION_SUCCESSFUL", status
    assert created["ThemeId"] == theme_id, (theme_id, created)

    described = qs.describe_theme(AwsAccountId=account_id, ThemeId=theme_id)["Theme"]
    palette = described["Version"]["Configuration"]["DataColorPalette"]["Colors"]
    assert palette == colors, palette

    qs.delete_theme(AwsAccountId=account_id, ThemeId=theme_id)
    not_found_err = _client_error(
        lambda: qs.describe_theme(AwsAccountId=account_id, ThemeId=theme_id)
    )
    theme_gone = f"Theme arn:aws:quicksight:{ctx.region}:{account_id}:theme/{theme_id} is not found"
    assert not_found_err["Code"] == "ResourceNotFoundException", not_found_err
    assert not_found_err["Message"] == theme_gone, not_found_err
    alias_err = _client_error(
        lambda: qs.create_theme_alias(
            AwsAccountId=account_id, ThemeId=theme_id, AliasName="POSTDELETE", ThemeVersionNumber=1
        )
    )
    assert alias_err["Code"] == "ResourceNotFoundException", alias_err
    assert alias_err["Message"] == theme_gone, alias_err


def _client_error(fn):
    """Call fn(); return its botocore Error dict (Code, Message). An unexpected SUCCESS raises,
    because a target accepting a call real AWS refuses must not read as a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]
    raise AssertionError(f"expected AWS to reject this call, but it SUCCEEDED and returned {result!r}")


def _delete_theme_if_present(qs, account_id, theme_id) -> None:
    from botocore.exceptions import ClientError

    try:
        qs.delete_theme(AwsAccountId=account_id, ThemeId=theme_id)
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll_theme_creation_terminal(qs, account_id, theme_id, timeout_s=120.0, interval_s=3.0):
    deadline = time.monotonic() + timeout_s
    last = None
    terminal = {"CREATION_SUCCESSFUL", "CREATION_FAILED"}
    while time.monotonic() < deadline:
        resp = qs.describe_theme(AwsAccountId=account_id, ThemeId=theme_id)
        last = resp["Theme"]["Version"].get("Status")
        if last in terminal:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"theme never reached a terminal creation status: {last}")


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
