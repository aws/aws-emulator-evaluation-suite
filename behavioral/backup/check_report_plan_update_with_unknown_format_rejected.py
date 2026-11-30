"""report-plan-update-with-unknown-format-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "report-plan-update-with-unknown-format-rejected"
GROUP = "validation"
SERVICES = ["backup"]

_DEPLOY_WAIT_S = 240


def _budget_s(ctx, cap_s: float) -> float:
    """The smaller of ``cap_s`` and the check's remaining time, keeping a margin for cleanup."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settled_plan(ctx, backup, name: str, want_formats: list[str]) -> dict:
    """Read the plan until its deployment has completed with ``want_formats`` delivered."""
    deadline = time.monotonic() + _budget_s(ctx, _DEPLOY_WAIT_S)
    delay = 1.0
    while True:
        plan = backup.describe_report_plan(ReportPlanName=name)["ReportPlan"]
        status = plan.get("DeploymentStatus")
        assert status != "FAILED", f"report plan deployment failed: {plan!r}"
        formats = plan["ReportDeliveryChannel"].get("Formats")
        if status == "COMPLETED" and formats == want_formats:
            return plan
        if time.monotonic() > deadline:
            raise AssertionError(
                f"report plan never settled on formats {want_formats!r}; last read {plan!r}"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Updating a report plan's delivery to a format other than CSV or JSON is refused and the
    plan keeps its delivery; the same update naming JSON is then applied.
    """
    backup = ctx.client("backup")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-bkrp-")
    plan_name = ctx.unique_name("sim2real_behav_bkrp_").replace("-", "_")

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    backup.create_report_plan(
        ReportPlanName=plan_name,
        ReportDeliveryChannel={"S3BucketName": bucket, "Formats": ["CSV"]},
        ReportSetting={"ReportTemplate": "BACKUP_JOB_REPORT"},
        ReportPlanTags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: backup.delete_report_plan(ReportPlanName=plan_name),
                             "ResourceNotFoundException"))
    before = _settled_plan(ctx, backup, plan_name, ["CSV"])

    bad_format = "XML"
    code, message = _refusal(lambda: backup.update_report_plan(
        ReportPlanName=plan_name,
        ReportDeliveryChannel={"S3BucketName": bucket, "Formats": [bad_format]},
    ))
    expected = (
        f"Invalid delivery format {bad_format}. "
        "Choose one or both of the valid formats, JSON and/or CSV."
    )
    assert (code, message) == ("InvalidParameterValueException", expected), (
        f"an update naming format {bad_format} was refused with {code!r} {message!r}"
    )

    after = _settled_plan(ctx, backup, plan_name, ["CSV"])
    assert after["ReportDeliveryChannel"] == before["ReportDeliveryChannel"], (
        f"the refused update changed delivery from {before['ReportDeliveryChannel']!r} "
        f"to {after['ReportDeliveryChannel']!r}"
    )

    backup.update_report_plan(
        ReportPlanName=plan_name,
        ReportDeliveryChannel={"S3BucketName": bucket, "Formats": ["JSON"]},
    )
    applied = _settled_plan(ctx, backup, plan_name, ["JSON"])
    assert applied["ReportDeliveryChannel"]["S3BucketName"] == bucket, (
        f"the accepted update delivers to {applied['ReportDeliveryChannel']!r}, not bucket {bucket!r}"
    )
    assert applied["ReportSetting"]["ReportTemplate"] == "BACKUP_JOB_REPORT", (
        f"a delivery-only update changed the report setting to {applied['ReportSetting']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
