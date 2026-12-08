"""folder-membership-add-remove-reflected-in-listing."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "folder-membership-add-remove-reflected-in-listing"
GROUP = "state"
SERVICES = ["quicksight"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Adding a data source to a folder makes it show up in ListFolderMembers, and
    removing it makes it disappear again."""
    qs = ctx.client("quicksight")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    _ensure_quicksight_subscribed(ctx, qs, account_id)
    role_arn = _ensure_quicksight_service_role(ctx)
    folder_id = ctx.unique_name("s2r-folder-")
    datasource_id = ctx.unique_name("s2r-fmember-src-")

    qs.create_folder(
        AwsAccountId=account_id,
        FolderId=folder_id,
        Name=folder_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: qs.delete_folder(AwsAccountId=account_id, FolderId=folder_id))

    _create_data_source_with_retry(qs, account_id, datasource_id, role_arn, CHECK)
    ctx.on_cleanup(
        lambda: qs.delete_data_source(AwsAccountId=account_id, DataSourceId=datasource_id)
    )

    qs.create_folder_membership(
        AwsAccountId=account_id,
        FolderId=folder_id,
        MemberId=datasource_id,
        MemberType="DATASOURCE",
    )
    members = qs.list_folder_members(AwsAccountId=account_id, FolderId=folder_id)[
        "FolderMemberList"
    ]
    assert any(m["MemberId"] == datasource_id for m in members), members

    qs.delete_folder_membership(
        AwsAccountId=account_id,
        FolderId=folder_id,
        MemberId=datasource_id,
        MemberType="DATASOURCE",
    )
    members_after = qs.list_folder_members(AwsAccountId=account_id, FolderId=folder_id)[
        "FolderMemberList"
    ]
    assert not any(m["MemberId"] == datasource_id for m in members_after), members_after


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


def _create_data_source_with_retry(qs, account_id, datasource_id, role_arn, check_id) -> None:
    """The IAM role handed to AthenaParameters.RoleArn may not have propagated through
    IAM yet when it was just created, so QuickSight can transiently refuse to assume
    it. Retry on that specific error with a bounded deadline; any other error (or a
    deadline miss) is a real failure, never swallowed."""
    import time

    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 60.0
    last: ClientError | None = None
    while time.monotonic() < deadline:
        try:
            qs.create_data_source(
                AwsAccountId=account_id,
                DataSourceId=datasource_id,
                Name=datasource_id,
                Type="ATHENA",
                DataSourceParameters={
                    "AthenaParameters": {"WorkGroup": "primary", "RoleArn": role_arn}
                },
                Tags=[{"Key": "sim2real", "Value": check_id}],
            )
            return
        except ClientError as e:
            if e.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = e
            time.sleep(5.0)
    raise AssertionError(
        f"create_data_source never succeeded after IAM role propagation retries: {last}"
    )


def _ensure_quicksight_service_role(ctx) -> str:
    """CreateDataSource for Athena/S3-backed types needs QuickSight's IAM execution
    role (normally provisioned once via the console's "Security & permissions" flow,
    which the API can't do). Recreate an equivalent role idempotently via IAM and pass
    its ARN through AthenaParameters.RoleArn to override the (missing) account-wide
    default so the account can provision ATHENA data sources through the API
    alone. Returns the role's ARN."""
    iam = ctx.client("iam")
    role_name = "aws-quicksight-service-role-v0"
    trust = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
        '"Principal":{"Service":"quicksight.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
    )
    try:
        role_arn = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=trust,
            Description="sim2real quicksight behavioral checks: default QuickSight execution role",
        )["Role"]["Arn"]
    except iam.exceptions.EntityAlreadyExistsException:
        role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]

    for policy_arn in (
        "arn:aws:iam::aws:policy/service-role/AWSQuicksightAthenaAccess",
        "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
    ):
        try:
            iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
        except Exception:
            pass

    return role_arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
