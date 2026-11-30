"""start-job-run-without-auto-start-on-created-application-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-run-without-auto-start-on-created-application-rejected"
GROUP = "state"
SERVICES = ["emr-serverless"]

_TERMINAL = {"SUCCESS", "FAILED", "CANCELLED"}
_START_DEADLINE_S = 420.0
_REFUSAL = (
    "ValidationException",
    "Job run cannot be started as Application is not in STARTED state and auto-start is disabled",
)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With autoStartConfiguration disabled, StartJobRun on a CREATED application is refused and
    records no job run; once StartApplication brings it to STARTED, the same submission is accepted.
    """
    emrs = ctx.client("emr-serverless")
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    role_arn = _make_job_role(ctx, bucket)
    entry = f"s3://{bucket}/code/noop.py"
    s3.put_object(Bucket=bucket, Key="code/noop.py", Body=b"print('noop')\n")

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-noauto-"),
        releaseLabel="emr-7.0.0",
        type="SPARK",
        clientToken=ctx.unique_name("tok-"),
        maximumCapacity={"cpu": "4vCPU", "memory": "16GB", "disk": "100GB"},
        autoStartConfiguration={"enabled": False},
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda a=app_id: _retire_application(ctx, emrs, a))

    def app_state():
        return emrs.get_application(applicationId=app_id)["application"]["state"]

    _await(ctx, app_state, {"CREATED"}, "application", 180.0)
    app = emrs.get_application(applicationId=app_id)["application"]
    assert app["autoStartConfiguration"] == {"enabled": False}, (
        f"autoStartConfiguration read back as {app['autoStartConfiguration']!r}"
    )

    request = {
        "applicationId": app_id, "executionRoleArn": role_arn,
        "jobDriver": {"sparkSubmit": {"entryPoint": entry}},
        "executionTimeoutMinutes": 5, "tags": {"sim2real": CHECK},
    }
    # IAM gives no signal for when a new role is usable; this one pause precedes the refused call
    # so the refusal can only be about the application state.
    time.sleep(10)  # fixed-wait: IAM propagation of the role created above
    got = _refusal(lambda: emrs.start_job_run(clientToken=ctx.unique_name("tok-"), **request))
    assert got == _REFUSAL, f"StartJobRun on a CREATED, non-auto-start application answered {got!r}"

    listed = _listed(emrs, app_id)
    assert listed == [], f"the refused submission left {len(listed)} job run(s) on the application"
    assert app_state() == "CREATED", f"the refused submission moved the application to {app_state()!r}"

    emrs.start_application(applicationId=app_id)
    _await(ctx, app_state, {"STARTED"}, "application start", _START_DEADLINE_S)

    job_id = emrs.start_job_run(clientToken=ctx.unique_name("tok-"), **request)["jobRunId"]
    ctx.on_cleanup(lambda j=job_id: _settle_job(ctx, emrs, app_id, j))
    listed = _await(ctx, lambda: tuple(_listed(emrs, app_id)), {(job_id,)}, "accepted job listing", 60.0)
    assert listed == (job_id,), f"after StartApplication the application lists {len(listed)} run(s)"
    emrs.cancel_job_run(applicationId=app_id, jobRunId=job_id)


def _refusal(call):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _make_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-emrs-na-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(s3, bucket):
    """Empty the bucket, then delete it; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_job_role(ctx, bucket):
    """A role EMR Serverless may assume that can read this bucket's objects."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-emrs-na-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "emr-serverless.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    read = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="read-code", PolicyDocument=json.dumps(read))
    return arn


def _drop_role(iam, name):
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="read-code")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _listed(emrs, app_id):
    ids = []
    for page in emrs.get_paginator("list_job_runs").paginate(applicationId=app_id):
        ids.extend(summary["id"] for summary in page["jobRuns"])
    return ids


def _budget_s(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


def _await(ctx, read, wanted, what, cap_s):
    """Read until the value is in ``wanted``; the gap between reads grows from 2 s to 15 s."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    gap = 2.0
    while True:
        value = read()
        if value in wanted:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached {sorted(wanted)}; last read {value!r}")
        time.sleep(gap)
        gap = min(gap * 1.5, 15.0)


def _settle_job(ctx, emrs, app_id, job_id):
    """Cancel the job if it is still going, and wait until it is terminal."""
    state = emrs.get_job_run(applicationId=app_id, jobRunId=job_id)["jobRun"]["state"]
    if state not in _TERMINAL and state != "CANCELLING":
        try:
            emrs.cancel_job_run(applicationId=app_id, jobRunId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _await(ctx, lambda: emrs.get_job_run(applicationId=app_id, jobRunId=job_id)["jobRun"]["state"],
           _TERMINAL, "job run in teardown", 300.0)


def _retire_application(ctx, emrs, app_id):
    """Stop the application, delete it, and wait until it reports TERMINATED or is gone."""
    def state():
        try:
            return emrs.get_application(applicationId=app_id)["application"]["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    current = _await(ctx, state, {"CREATED", "STARTED", "STOPPED", "TERMINATED", "GONE"},
                     "application before stop", 300.0)
    if current == "STARTED":
        emrs.stop_application(applicationId=app_id)
        current = _await(ctx, state, {"STOPPED", "TERMINATED", "GONE"}, "application stop", 300.0)
    if current in ("CREATED", "STOPPED"):
        emrs.delete_application(applicationId=app_id)
    _await(ctx, state, {"TERMINATED", "GONE"}, "application delete", 300.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
