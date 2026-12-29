"""execution-report-delivered-to-plan-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-report-delivered-to-plan-bucket"
GROUP = "execution-reports"
SERVICES = ["arc-region-switch"]

_ENDED = ("completed", "completedWithExceptions", "canceled", "failed")
_STEP = "ConfirmSwitch"
# The guide gives about 30 minutes from the end of an execution to its report.
_REPORT_WAIT_S = 1500.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, budget_s, what):
    """Read every 2 s until ``done(value)``; raise naming ``what`` once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _slowly(read, done, budget_s, what):
    """Like ``_until`` for a minutes-long wait: back off from 2 s to 30 s between reads."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _left(ctx, want_s, reserve_s):
    left = ctx.time_left()
    left = want_s if left is None else left
    return max(10.0, min(want_s, left - reserve_s))


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _report_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-arsrpt-")[:63].rstrip("-")
    config = {}
    if ctx.region != "us-east-1":
        config = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _plan_role(ctx, iam, bucket, regions):
    """The execution and approval role: Region switch writes the report with it, the caller
    approves with it."""
    name = ctx.unique_name("sim2real-arsrpt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "arc-region-switch.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            },
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {
                "Effect": "Allow",
                "Action": ["cloudwatch:DescribeAlarms", "cloudwatch:DescribeAlarmHistory"],
                "Resource": [f"arn:aws:cloudwatch:{r}:{ctx.account}:alarm:*" for r in regions],
            },
            {
                "Effect": "Allow",
                "Action": "arc-region-switch:ApprovePlanExecutionStep",
                "Resource": f"arn:aws:arc-region-switch::{ctx.account}:plan/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="report-writer", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="report-writer"),
        "NoSuchEntity",
    ))
    return arn


def _remove_plan(arc, arn):
    """DeletePlan is refused while an execution is still winding down; back off and retry."""
    pause = 2.0
    for attempt in range(8):
        try:
            arc.delete_plan(arn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "IllegalStateException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _stop(arc, plan_arn, execution_id):
    """Cancel the execution unless it has ended, then wait for its terminal state."""
    state = arc.get_plan_execution(planArn=plan_arn, executionId=execution_id)["executionState"]
    if state not in _ENDED:
        arc.cancel_plan_execution(planArn=plan_arn, executionId=execution_id)
    _until(
        lambda: arc.get_plan_execution(planArn=plan_arn, executionId=execution_id)[
            "executionState"
        ],
        lambda s: s in _ENDED, 60, "a terminal execution state",
    )


def _first_start(arc, **kwargs):
    """A plan just created reaches the Regional execution API a few seconds later (404 first)."""
    pause = 2.0
    for attempt in range(8):
        try:
            return arc.start_plan_execution(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("unreachable")


def _approver(ctx, role_arn):
    """Credentials of the approval role; a new role's trust can take a few seconds to apply."""
    sts = ctx.client("sts")
    pause = 2.0
    for attempt in range(8):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-approver")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    c = got["Credentials"]
    return ctx.client("arc-region-switch", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A plan with an S3 report configuration writes a PDF report of each completed execution to
    its own bucket under the configured prefix, and GetPlanExecution names that object's key."""
    arc = ctx.client("arc-region-switch")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    peer_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    bucket = _report_bucket(ctx, s3)
    prefix = "switch-reports"
    role_arn = _plan_role(ctx, iam, bucket, [peer_region, ctx.region])

    plan_arn = arc.create_plan(
        name=ctx.unique_name("sim2real-arsrpt-")[:32].rstrip("-"),
        regions=[peer_region, ctx.region],
        recoveryApproach="activePassive",
        primaryRegion=peer_region,
        executionRole=role_arn,
        workflows=[{
            "workflowTargetAction": "activate",
            "steps": [{
                "name": _STEP,
                "executionBlockType": "ManualApproval",
                "executionBlockConfiguration": {
                    "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 30}
                },
            }],
        }],
        reportConfiguration={"reportOutput": [{
            "s3Configuration": {"bucketPath": f"{bucket}/{prefix}", "bucketOwner": ctx.account}
        }]},
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(lambda arn=plan_arn: _remove_plan(arc, arn))

    stored = arc.get_plan(arn=plan_arn)["plan"]["reportConfiguration"]
    assert stored == {"reportOutput": [{"s3Configuration": {
        "bucketPath": f"{bucket}/{prefix}", "bucketOwner": ctx.account,
    }}]}, f"GetPlan returned reportConfiguration {stored!r}"

    # Assuming the role first waits out its trust's propagation before Region switch needs it.
    approver = _approver(ctx, role_arn)
    execution_id = _first_start(
        arc, planArn=plan_arn, targetRegion=ctx.region, action="activate"
    )["executionId"]
    ctx.on_cleanup(lambda eid=execution_id: _stop(arc, plan_arn, eid))

    _until(
        lambda: arc.get_plan_execution(planArn=plan_arn, executionId=execution_id)[
            "executionState"
        ],
        lambda s: s == "pendingManualApproval" or s in _ENDED, 120, "the approval step waiting",
    )
    approver.approve_plan_execution_step(
        planArn=plan_arn, executionId=execution_id, stepName=_STEP, approval="approve",
    )
    done = _until(
        lambda: arc.get_plan_execution(planArn=plan_arn, executionId=execution_id),
        lambda r: r["executionState"] in _ENDED, 180, "a terminal execution state",
    )
    assert done["executionState"] == "completed", (
        f"the approved execution ended {done['executionState']!r}, expected 'completed'"
    )

    reported = _slowly(
        lambda: arc.get_plan_execution(planArn=plan_arn, executionId=execution_id),
        lambda r: bool(r.get("generatedReportDetails")),
        _left(ctx, _REPORT_WAIT_S, 150), "a generated report on the execution",
    )
    details = reported["generatedReportDetails"]
    assert len(details) == 1, f"expected one generated report, got {details!r}"
    output = details[0].get("reportOutput", {})
    assert set(output) == {"s3ReportOutput"}, (
        f"the report output is {output!r}, expected an s3ReportOutput and no failure"
    )
    location = output["s3ReportOutput"]["s3ObjectKey"]
    folder = f"s3://{bucket}/{prefix}/"
    assert location.startswith(folder) and location.endswith(".pdf"), (
        f"the report location {location!r} is not a PDF under {folder!r}"
    )
    plan_id = plan_arn.split(":plan/", 1)[1]
    stem = f"ExecutionReport-{ctx.account}-{plan_id}-{execution_id.replace('/', '-')}-"
    assert location[len(folder):].startswith(stem), (
        f"the report file {location[len(folder):]!r} does not name the account, plan and "
        f"execution as {stem!r}"
    )
    key = location[len(f"s3://{bucket}/"):]

    listed = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents", [])
    ]
    assert key in listed, f"the bucket holds {listed!r}, not the reported key {key!r}"
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body[:5] == b"%PDF-", f"the report object starts {body[:16]!r}, not a PDF header"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
