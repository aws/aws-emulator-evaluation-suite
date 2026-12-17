"""job-run-cancelled-before-it-runs-reads-cancelled."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "job-run-cancelled-before-it-runs-reads-cancelled"
GROUP = "job-run-lifecycle"
SERVICES = ["emr-serverless"]

_FINAL = ("SUCCESS", "FAILED", "CANCELLED")


def _until(ctx, read, ready, cap_s, describe):
    """Read every two seconds until ``ready``, bounded by ``cap_s`` and the time the check has left."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget = max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        current = read()
        if ready(current):
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"{describe} not seen within {budget:.0f}s; last {current!r}")
        time.sleep(2)


def _app_state(emrs, app_id):
    return emrs.get_application(applicationId=app_id)["application"]["state"]


def _dispose(ctx, emrs, app_id):
    """Stop the application when it runs, delete it, and wait for TERMINATED."""
    seen = _until(ctx, lambda: _app_state(emrs, app_id),
                  lambda s: s not in ("CREATING", "STARTING", "STOPPING"), 600, "a settled application")
    if seen == "TERMINATED":
        return
    if seen == "STARTED":
        emrs.stop_application(applicationId=app_id)
        _until(ctx, lambda: _app_state(emrs, app_id), lambda s: s == "STOPPED", 600, "STOPPED")
    try:
        emrs.delete_application(applicationId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(ctx, lambda: _app_state(emrs, app_id), lambda s: s == "TERMINATED", 300, "TERMINATED")


def _purge_bucket(s3, bucket):
    try:
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _purge_role(iam, role_name, policy):
    for step in (lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role_name)):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _ids_in_states(emrs, app_id, states):
    pages = emrs.get_paginator("list_job_runs").paginate(applicationId=app_id, states=states)
    return {r["id"] for page in pages for r in page["jobRuns"]}


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A job run cancelled right after submission, before its script can finish, reads CANCELLED at
    jobRun.state with an end time, and the CANCELLED state filter of ListJobRuns returns it.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/job-states.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    emrs = ctx.client("emr-serverless")

    bucket = ctx.unique_name("sim2real-emrs-early-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    # The script cannot complete before the cancel lands, so SUCCESS is not a possible outcome.
    s3.put_object(Bucket=bucket, Key="hold.py", Body=b"import time\ntime.sleep(600)\n")

    role_name = ctx.unique_name("sim2real-emrs-early-")
    policy = "fetch-script"
    ctx.on_cleanup(lambda: _purge_role(iam, role_name, policy))
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "emr-serverless.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    iam.put_role_policy(RoleName=role_name, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }))

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-early-"),
        releaseLabel="emr-7.13.0",
        type="SPARK",
        clientToken=ctx.unique_name("app-"),
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda: _dispose(ctx, emrs, app_id))
    assert re.fullmatch(r"[0-9a-z]{16,64}", app_id), f"CreateApplication answered application id {app_id!r}"
    _until(ctx, lambda: _app_state(emrs, app_id), lambda s: s == "CREATED", 300, "CREATED")

    run_id = emrs.start_job_run(
        applicationId=app_id, clientToken=ctx.unique_name("run-"), executionRoleArn=role_arn,
        name="cancel-early", jobDriver={"sparkSubmit": {"entryPoint": f"s3://{bucket}/hold.py"}},
    )["jobRunId"]
    assert re.fullmatch(r"[0-9a-z]{16,64}", run_id), f"StartJobRun answered job run id {run_id!r}"
    cancelled = emrs.cancel_job_run(applicationId=app_id, jobRunId=run_id, shutdownGracePeriodInSeconds=0)
    assert (cancelled["applicationId"], cancelled["jobRunId"]) == (app_id, run_id), (
        "CancelJobRun answered for a different application or run"
    )

    final = _until(ctx, lambda: emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"],
                   lambda r: r["state"] in _FINAL, 600, "a final job run state")
    assert final["state"] == "CANCELLED", f"the run cancelled after submission ended {final['state']!r}"
    assert final["name"] == "cancel-early", f"the cancelled run reads name {final['name']!r}"
    assert "endedAt" in final, "the cancelled run reports no endedAt"
    assert final["endedAt"] >= final["createdAt"], "the cancelled run ended before it was created"

    assert run_id in _ids_in_states(emrs, app_id, ["CANCELLED"]), (
        "ListJobRuns filtered to CANCELLED does not return the cancelled run"
    )
    other = _ids_in_states(emrs, app_id, ["SUCCESS", "FAILED", "RUNNING"])
    assert run_id not in other, "the cancelled run is also listed under SUCCESS, FAILED or RUNNING"
    _dispose(ctx, emrs, app_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
