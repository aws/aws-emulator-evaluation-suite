"""refresh-schedule-quota-exceeded-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "refresh-schedule-quota-exceeded-rejected"
GROUP = "overly-permissive"
SERVICES = ["quicksight"]

# Amazon Quick Sight allows at most five refresh schedules per dataset:
# https://docs.aws.amazon.com/quick/latest/userguide/refreshing-imported-data.html
_MAX_SCHEDULES_PER_DATASET = 5


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A dataset can hold at most five refresh schedules; the sixth CreateRefreshSchedule
    call is rejected with LimitExceededException, no sixth schedule is persisted, and
    freeing up a slot lets a new schedule be created again (positive control)."""
    qs = ctx.client("quicksight")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    if _ensure_quicksight_subscribed(ctx, qs, account_id):
        _enable_spice_auto_purchase(ctx, qs, account_id)
    role_arn = _ensure_quicksight_service_role(ctx)
    datasource_id = ctx.unique_name("s2r-quota-src-")
    dataset_id = ctx.unique_name("s2r-quota-ds-")

    resource_tags = [{"Key": "sim2real-check", "Value": CHECK}]
    src = _create_data_source_with_retry(qs, account_id, datasource_id, role_arn, resource_tags)
    ctx.on_cleanup(
        lambda: qs.delete_data_source(AwsAccountId=account_id, DataSourceId=datasource_id)
    )

    _create_spice_data_set(
        ctx,
        qs,
        AwsAccountId=account_id,
        DataSetId=dataset_id,
        Name=dataset_id,
        ImportMode="SPICE",
        PhysicalTableMap={
            "tbl1": {
                "CustomSql": {
                    "DataSourceArn": src["Arn"],
                    "Name": "q1",
                    "SqlQuery": "SELECT 1 AS col",
                    "Columns": [{"Name": "col", "Type": "INTEGER"}],
                }
            }
        },
        Tags=resource_tags,
    )
    ctx.on_cleanup(lambda: qs.delete_data_set(AwsAccountId=account_id, DataSetId=dataset_id))

    schedules = [
        {
            "ScheduleId": ctx.unique_name("s2r-sch-daily1-"),
            "ScheduleFrequency": {"Interval": "DAILY", "TimeOfTheDay": "01:00", "Timezone": "UTC"},
        },
        {
            "ScheduleId": ctx.unique_name("s2r-sch-daily2-"),
            "ScheduleFrequency": {"Interval": "DAILY", "TimeOfTheDay": "13:00", "Timezone": "UTC"},
        },
        {
            "ScheduleId": ctx.unique_name("s2r-sch-daily3-"),
            "ScheduleFrequency": {"Interval": "DAILY", "TimeOfTheDay": "18:00", "Timezone": "UTC"},
        },
        {
            "ScheduleId": ctx.unique_name("s2r-sch-weekly-"),
            "ScheduleFrequency": {
                "Interval": "WEEKLY",
                "RefreshOnDay": {"DayOfWeek": "MONDAY"},
                "TimeOfTheDay": "02:00",
                "Timezone": "UTC",
            },
        },
        {
            "ScheduleId": ctx.unique_name("s2r-sch-monthly-"),
            "ScheduleFrequency": {
                "Interval": "MONTHLY",
                "RefreshOnDay": {"DayOfMonth": "1"},
                "TimeOfTheDay": "03:00",
                "Timezone": "UTC",
            },
        },
    ]
    assert len(schedules) == _MAX_SCHEDULES_PER_DATASET

    created_ids = []
    for sched in schedules:
        qs.create_refresh_schedule(
            AwsAccountId=account_id,
            DataSetId=dataset_id,
            Schedule={**sched, "RefreshType": "FULL_REFRESH"},
        )
        created_ids.append(sched["ScheduleId"])

    sixth_id = ctx.unique_name("s2r-sch-sixth-")
    err = _client_error(
        lambda: qs.create_refresh_schedule(
            AwsAccountId=account_id,
            DataSetId=dataset_id,
            Schedule={
                "ScheduleId": sixth_id,
                "ScheduleFrequency": {
                    "Interval": "MONTHLY",
                    "RefreshOnDay": {"DayOfMonth": "2"},
                    "TimeOfTheDay": "04:00",
                    "Timezone": "UTC",
                },
                "RefreshType": "FULL_REFRESH",
            },
        )
    )
    assert err["Code"] == "LimitExceededException", err
    dataset_arn = f"arn:aws:quicksight:{ctx.region}:{account_id}:dataset/{dataset_id}"
    assert err["Message"] == (
        f"Reached max limit of {_MAX_SCHEDULES_PER_DATASET} refresh schedules for "
        f"preparedDataSource {dataset_arn}"
    ), err

    # effect absent: the sixth schedule was never persisted
    listed = qs.list_refresh_schedules(AwsAccountId=account_id, DataSetId=dataset_id)[
        "RefreshSchedules"
    ]
    listed_ids = {s["ScheduleId"] for s in listed}
    assert sixth_id not in listed_ids, listed_ids
    assert listed_ids == set(created_ids), listed_ids

    # positive control: free a slot, then creating a new schedule succeeds again
    qs.delete_refresh_schedule(
        AwsAccountId=account_id, DataSetId=dataset_id, ScheduleId=created_ids[0]
    )
    qs.create_refresh_schedule(
        AwsAccountId=account_id,
        DataSetId=dataset_id,
        Schedule={
            "ScheduleId": sixth_id,
            "ScheduleFrequency": {
                "Interval": "MONTHLY",
                "RefreshOnDay": {"DayOfMonth": "2"},
                "TimeOfTheDay": "04:00",
                "Timezone": "UTC",
            },
            "RefreshType": "FULL_REFRESH",
        },
    )
    listed_after = qs.list_refresh_schedules(AwsAccountId=account_id, DataSetId=dataset_id)[
        "RefreshSchedules"
    ]
    assert sixth_id in {s["ScheduleId"] for s in listed_after}


def _client_error(fn):
    """Call fn(); return its botocore Error dict (Code, Message). An unexpected SUCCESS raises,
    because a target accepting a call real AWS refuses must not read as a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as e:
        return e.response["Error"]
    raise AssertionError(f"expected AWS to reject this call, but it SUCCEEDED and returned {result!r}")


def _ensure_quicksight_subscribed(ctx, qs, account_id) -> bool:
    """Subscribe the account to QuickSight when it has none, cancelling that subscription after.

    Returns True when this check made the subscription."""
    # A subscription the account already has is used as is and never cancelled. One this check
    # creates (ENTERPRISE, IAM_ONLY) gets a teardown right after its create; LIFO order runs it
    # after every other teardown, since cancelling deletes all of the account's QuickSight assets.
    # A cancelled subscription's name stays taken for minutes, so each run subscribes under a name
    # of its own, and a create refused because the name is not available is retried with backoff.
    import time

    from botocore.exceptions import ClientError

    status = _quicksight_subscription_status(qs, account_id)
    if status in ("ACCOUNT_CREATED", "ENABLED"):
        return False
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
                return False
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
    return True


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


def _enable_spice_auto_purchase(ctx, qs, account_id) -> None:
    """Let the subscription this check made buy the SPICE capacity its SPICE data set needs."""
    # A subscription made through the API starts with no SPICE capacity and purchase mode MANUAL,
    # so a SPICE data set is refused LimitExceededException "Insufficient SPICE capacity".
    # AUTO_PURCHASE buys capacity as data is stored; cancelling the subscription deletes it. The
    # teardown sets MANUAL back, the mode the subscription started in, before the cancel runs.
    qs.update_spice_capacity_configuration(AwsAccountId=account_id, PurchaseMode="AUTO_PURCHASE")
    ctx.on_cleanup(
        lambda: qs.update_spice_capacity_configuration(
            AwsAccountId=account_id, PurchaseMode="MANUAL"
        )
    )


def _create_spice_data_set(ctx, qs, **kwargs):
    """CreateDataSet with ImportMode=SPICE, retried while capacity bought on demand is not there yet."""
    # Right after AUTO_PURCHASE is turned on the create can still be refused for capacity; the
    # retry is bounded by the run's budget and any other refusal raises at once.
    import time

    from botocore.exceptions import ClientError

    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(0.0, min(300.0, left / 3)))
    delay = 2.0
    while True:
        try:
            return qs.create_data_set(**kwargs)
        except ClientError as e:
            err = e.response["Error"]
            if err["Code"] != "LimitExceededException" or "SPICE capacity" not in (
                err.get("Message") or ""
            ):
                raise
            if time.monotonic() + delay > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)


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


def _create_data_source_with_retry(
    qs, account_id, datasource_id, role_arn, resource_tags, timeout_s=300.0
):
    """CreateDataSource returns synchronously with the data source in
    CREATION_IN_PROGRESS; QuickSight then validates AthenaParameters.RoleArn against IAM
    asynchronously, and a just-created role's trust policy has not always propagated by
    the time that validation runs, landing the data source in CREATION_FAILED. Poll for
    the terminal status with a deadline and, on a trust-propagation failure specifically,
    delete the failed data source and retry the whole create."""
    import time

    deadline = time.monotonic() + timeout_s
    last_error_info = None
    while time.monotonic() < deadline:
        qs.create_data_source(
            AwsAccountId=account_id,
            DataSourceId=datasource_id,
            Name=datasource_id,
            Type="ATHENA",
            DataSourceParameters={
                "AthenaParameters": {"WorkGroup": "primary", "RoleArn": role_arn}
            },
            Tags=resource_tags,
        )
        while time.monotonic() < deadline:
            src = qs.describe_data_source(AwsAccountId=account_id, DataSourceId=datasource_id)[
                "DataSource"
            ]
            status = src["Status"]
            if status == "CREATION_SUCCESSFUL":
                return src
            if status == "CREATION_FAILED":
                break
            time.sleep(2.0)
        else:
            raise AssertionError(f"data source {datasource_id} never reached a terminal status")

        error_info = src.get("ErrorInfo") or {}
        last_error_info = error_info
        message = (error_info.get("Message") or "").lower()
        if "role" in message or "assume" in message or "permission" in message:
            qs.delete_data_source(AwsAccountId=account_id, DataSourceId=datasource_id)
            time.sleep(2.0)
            continue
        raise AssertionError(f"data source creation failed: {error_info}")
    raise AssertionError(
        f"data source never became usable after retrying the service-role trust "
        f"failure: {last_error_info}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
