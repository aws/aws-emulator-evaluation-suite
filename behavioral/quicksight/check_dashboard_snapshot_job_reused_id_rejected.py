"""dashboard-snapshot-job-reused-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dashboard-snapshot-job-reused-id-rejected"
GROUP = "snapshot-export"
SERVICES = ["quicksight"]

_SQL = "SELECT 'north' AS region, 11 AS units UNION ALL SELECT 'south', 4"
_SHEET = "overview"
_PREFIX = "exports/pdf"


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _poll(read, done, what, budget_s):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _build_dashboard(ctx, qs, s3):
    """Bucket, Athena workgroup, QuickSight role, data source, direct-query data set and a
    one-table dashboard, every one registered for deletion. Returns (dashboard_id, bucket)."""
    acct, region = ctx.account, ctx.region
    iam, athena = ctx.client("iam"), ctx.client("athena")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-qsnap-").lower()
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    workgroup = ctx.unique_name("sim2real-qsnap-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=tag,
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    role = ctx.unique_name("sim2real-qsnap-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "quicksight.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": acct}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "athena:*",
             "Resource": f"arn:aws:athena:{region}:{acct}:workgroup/{workgroup}"},
            {"Effect": "Allow", "Resource": "*",
             "Action": ["athena:ListWorkGroups", "athena:ListDataCatalogs", "athena:GetDataCatalog"]},
            {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}/*",
             "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload",
                        "s3:ListMultipartUploadParts"]},
            {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}",
             "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:ListBucketMultipartUploads"]},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="athena-results", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="athena-results"), "NoSuchEntity"))

    source_arn = None
    # A new role is not assumable by QuickSight at once and no API reports when it is: the
    # connection test then fails ACCESS_DENIED, so retry a bounded number of times.
    for attempt in range(7):
        source_id = ctx.unique_name("sim2real-qsnap-src-")
        qs.create_data_source(
            AwsAccountId=acct, DataSourceId=source_id, Name=source_id, Type="ATHENA",
            DataSourceParameters={"AthenaParameters": {"WorkGroup": workgroup, "RoleArn": role_arn}},
            Tags=tag,
        )
        ctx.on_cleanup(_teardown(
            lambda sid=source_id: qs.delete_data_source(AwsAccountId=acct, DataSourceId=sid),
            "ResourceNotFoundException"))
        source = _poll(
            lambda sid=source_id: qs.describe_data_source(AwsAccountId=acct, DataSourceId=sid)["DataSource"],
            lambda d: d["Status"] in ("CREATION_SUCCESSFUL", "CREATION_FAILED"),
            "the Athena data source", 120,
        )
        if source["Status"] == "CREATION_SUCCESSFUL":
            source_arn = source["Arn"]
            break
        if source.get("ErrorInfo", {}).get("Type") != "ACCESS_DENIED":
            raise AssertionError(f"Athena data source failed for a reason other than role readiness: {source!r}")
        time.sleep(2 ** (attempt + 1))
    assert source_arn, f"the Athena data source never connected; last state {source!r}"

    dataset_id = ctx.unique_name("sim2real-qsnap-ds-")
    dataset_arn = qs.create_data_set(
        AwsAccountId=acct, DataSetId=dataset_id, Name=dataset_id, ImportMode="DIRECT_QUERY",
        PhysicalTableMap={"units": {"CustomSql": {
            "DataSourceArn": source_arn, "Name": "units", "SqlQuery": _SQL,
            "Columns": [{"Name": "region", "Type": "STRING"}, {"Name": "units", "Type": "INTEGER"}],
        }}},
        Tags=tag,
    )["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: qs.delete_data_set(AwsAccountId=acct, DataSetId=dataset_id), "ResourceNotFoundException"))

    dashboard_id = ctx.unique_name("sim2real-qsnap-dash-")
    qs.create_dashboard(
        AwsAccountId=acct, DashboardId=dashboard_id, Name=dashboard_id, Tags=tag,
        Definition={
            "DataSetIdentifierDeclarations": [{"Identifier": "units", "DataSetArn": dataset_arn}],
            "Sheets": [{"SheetId": _SHEET, "Name": "Overview", "Visuals": [{"TableVisual": {
                "VisualId": "units-table",
                "ChartConfiguration": {"FieldWells": {"TableUnaggregatedFieldWells": {"Values": [
                    {"FieldId": "region-col", "Column": {"DataSetIdentifier": "units", "ColumnName": "region"}},
                ]}}},
            }}]}],
        },
    )
    ctx.on_cleanup(_teardown(
        lambda: qs.delete_dashboard(AwsAccountId=acct, DashboardId=dashboard_id), "ResourceNotFoundException"))
    version = _poll(
        lambda: qs.describe_dashboard(AwsAccountId=acct, DashboardId=dashboard_id)["Dashboard"]["Version"],
        lambda v: v["Status"] in ("CREATION_SUCCESSFUL", "CREATION_FAILED"),
        "the dashboard", 180,
    )
    assert version["Status"] == "CREATION_SUCCESSFUL", f"dashboard did not build: {version!r}"
    return dashboard_id, bucket


def _job_status(qs, acct, dashboard_id, job_id):
    return qs.describe_dashboard_snapshot_job(
        AwsAccountId=acct, DashboardId=dashboard_id, SnapshotJobId=job_id)["JobStatus"]




def _refusal(fn):
    """(HTTP status, code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reusing a snapshot job id on one dashboard is refused 409 ResourceExistsException: the first job
    keeps its own destination and nothing is delivered, while a fresh id with that request stores the
    destination and delivers one PDF under its prefix.

    Reference: https://docs.aws.amazon.com/quicksight/latest/APIReference/API_StartDashboardSnapshotJob.html
    """
    qs, s3 = ctx.client("quicksight"), ctx.client("s3")
    acct = ctx.account
    _ensure_quicksight_subscribed(ctx, qs, acct)
    dashboard_id, bucket = _build_dashboard(ctx, qs, s3)
    users = {"AnonymousUsers": [{}]}
    first_config = {"FileGroups": [{"Files": [{
        "FormatType": "PDF", "SheetSelections": [{"SheetId": _SHEET, "SelectionScope": "ALL_VISUALS"}],
    }]}]}
    second_config = dict(first_config, DestinationConfiguration={"S3Destinations": [{"BucketConfiguration": {
        "BucketName": bucket, "BucketPrefix": _PREFIX, "BucketRegion": ctx.region}}]})

    job_id = ctx.unique_name("sim2real-qsnap-job-")
    started = qs.start_dashboard_snapshot_job(
        AwsAccountId=acct, DashboardId=dashboard_id, SnapshotJobId=job_id, UserConfiguration=users,
        SnapshotConfiguration=first_config)
    ctx.on_cleanup(lambda: _poll(
        lambda: _job_status(qs, acct, dashboard_id, job_id),
        lambda s: s in ("COMPLETED", "FAILED"), "the snapshot job", 240))
    assert (started["Status"], started["SnapshotJobId"]) == (200, job_id), (
        f"the first start answered status {started['Status']!r} for job id {started['SnapshotJobId']!r}")

    refused = _refusal(lambda: qs.start_dashboard_snapshot_job(
        AwsAccountId=acct, DashboardId=dashboard_id, SnapshotJobId=job_id, UserConfiguration=users,
        SnapshotConfiguration=second_config))
    assert refused == (409, "ResourceExistsException", "Snapshot Job already exist"), (
        f"a second start with a used job id answered {refused!r}")

    status = _poll(lambda: _job_status(qs, acct, dashboard_id, job_id),
                   lambda s: s in ("COMPLETED", "FAILED"), "the snapshot job", 240)
    assert status == "COMPLETED", f"the first snapshot job ended {status!r}"
    described = qs.describe_dashboard_snapshot_job(
        AwsAccountId=acct, DashboardId=dashboard_id, SnapshotJobId=job_id)
    assert described["SnapshotConfiguration"]["DestinationConfiguration"]["S3Destinations"] == [], (
        f"the refused start rewrote the first job's destination: {described['SnapshotConfiguration']!r}")
    stored = [obj["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_PREFIX)
              for obj in page.get("Contents", [])]
    assert stored == [], f"the refused start delivered objects to its destination: {stored!r}"

    other_id = ctx.unique_name("sim2real-qsnap-job-")
    fresh = qs.start_dashboard_snapshot_job(
        AwsAccountId=acct, DashboardId=dashboard_id, SnapshotJobId=other_id, UserConfiguration=users,
        SnapshotConfiguration=second_config)
    ctx.on_cleanup(lambda: _poll(
        lambda: _job_status(qs, acct, dashboard_id, other_id),
        lambda s: s in ("COMPLETED", "FAILED"), "the snapshot job", 240))
    other = _poll(lambda: _job_status(qs, acct, dashboard_id, other_id),
                  lambda s: s in ("COMPLETED", "FAILED"), "the snapshot job", 240)
    assert (fresh["Status"], fresh["SnapshotJobId"]) == (200, other_id), (
        f"the fresh-id start answered status {fresh['Status']!r} for job id {fresh['SnapshotJobId']!r}")
    assert other == "COMPLETED", f"the fresh-id snapshot job ended {other!r}"
    kept = qs.describe_dashboard_snapshot_job(
        AwsAccountId=acct, DashboardId=dashboard_id, SnapshotJobId=other_id)
    assert kept["SnapshotConfiguration"]["DestinationConfiguration"] == second_config["DestinationConfiguration"], (
        f"the fresh-id job stored destination {kept['SnapshotConfiguration'].get('DestinationConfiguration')!r}")
    delivered = [obj["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_PREFIX)
                 for obj in page.get("Contents", [])]
    pdfs = [key for key in delivered if key.endswith(".pdf")]
    assert len(pdfs) == 1 and len(delivered) == 1, (
        f"the fresh-id job should deliver exactly one PDF under {_PREFIX!r}; found {delivered!r}")
    magic = s3.get_object(Bucket=bucket, Key=pdfs[0], Range="bytes=0-4")["Body"].read()
    assert magic == b"%PDF-", f"the fresh-id job delivered an object that is not a PDF: {magic!r}"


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
