"""report-plan-formats-default-to-csv-when-omitted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "report-plan-formats-default-to-csv-when-omitted"
GROUP = "defaults"
SERVICES = ["backup"]


def _guarded(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_plan(backup, name: str) -> None:
    """A new plan can be pending its first execution, which refuses the delete until it ends."""
    for attempt in range(10):
        try:
            backup.delete_report_plan(ReportPlanName=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 15))


def _plan_name(ctx, prefix: str) -> str:
    """Report plan names allow letters, digits and underscores only."""
    return ctx.unique_name(prefix).replace("-", "_")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A report plan created without ReportDeliveryChannel.Formats delivers CSV, while one that
    names JSON keeps JSON; both read back through DescribeReportPlan and ListReportPlans.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/create-report-plan-api.html
    """
    backup = ctx.client("backup")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bkrp-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guarded(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    defaulted = _plan_name(ctx, "sim2real_bkrp_dflt_")
    made = backup.create_report_plan(
        ReportPlanName=defaulted,
        ReportDeliveryChannel={"S3BucketName": bucket},
        ReportSetting={"ReportTemplate": "BACKUP_JOB_REPORT"},
        ReportPlanTags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_guarded(lambda: _drop_plan(backup, defaulted),
                            "ResourceNotFoundException"))
    assert made["ReportPlanName"] == defaulted, f"create answered plan name {made['ReportPlanName']!r}"

    named = _plan_name(ctx, "sim2real_bkrp_json_")
    backup.create_report_plan(
        ReportPlanName=named,
        ReportDeliveryChannel={"S3BucketName": bucket, "Formats": ["JSON"]},
        ReportSetting={"ReportTemplate": "BACKUP_JOB_REPORT"},
        ReportPlanTags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_guarded(lambda: _drop_plan(backup, named),
                            "ResourceNotFoundException"))

    plan = backup.describe_report_plan(ReportPlanName=defaulted)["ReportPlan"]
    channel = plan["ReportDeliveryChannel"]
    assert channel.get("Formats") == ["CSV"], (
        f"a plan created without Formats reads back Formats {channel.get('Formats')!r}, expected ['CSV']"
    )
    assert channel["S3BucketName"] == bucket, f"the plan delivers to {channel['S3BucketName']!r}"
    assert "S3KeyPrefix" not in channel, f"no prefix was sent, yet the plan holds {channel.get('S3KeyPrefix')!r}"

    other = backup.describe_report_plan(ReportPlanName=named)["ReportPlan"]["ReportDeliveryChannel"]
    assert other.get("Formats") == ["JSON"], (
        f"a plan created with Formats ['JSON'] reads back {other.get('Formats')!r}"
    )

    listed = {}
    token = None
    while True:
        page = backup.list_report_plans(**({"NextToken": token} if token else {}))
        for p in page.get("ReportPlans", []):
            if p["ReportPlanName"] in (defaulted, named):
                listed[p["ReportPlanName"]] = p["ReportDeliveryChannel"].get("Formats")
        token = page.get("NextToken")
        if not token:
            break
    assert listed == {defaulted: ["CSV"], named: ["JSON"]}, (
        f"ListReportPlans shows the two plans' formats as {listed!r}"
    )

    _drop_plan(backup, defaulted)
    deadline = time.monotonic() + 120.0
    while True:
        try:
            state = backup.describe_report_plan(ReportPlanName=defaulted)["ReportPlan"]["DeploymentStatus"]
        except ClientError as exc:
            state = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    assert state == (
        "ResourceNotFoundException", f"Report plan {defaulted} not found in account {ctx.account}."
    ), (
        f"the deleted plan still describes with deployment status {state!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
