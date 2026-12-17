"""start-job-run-on-deleted-application-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-job-run-on-deleted-application-rejected"
GROUP = "job-run-validation"
SERVICES = ["emr-serverless"]

_RELEASE = "emr-7.13.0"
_RUN_ENDED = ("SUCCESS", "FAILED", "CANCELLED")


def _refused(fn):
    """The (code, message) pair ``fn`` is refused with; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was expected to be refused, but it was accepted: {answer!r}")


def _wait_for(ctx, read, accept, cap_s, what):
    """Read until ``accept`` holds, two seconds apart, within ``cap_s`` and the check's time left."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget = max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _application_state(emrs, app_id):
    return emrs.get_application(applicationId=app_id)["application"]["state"]


def _wind_down(ctx, emrs, app_id):
    """Stop the application if it is running, delete it, and wait until it reads TERMINATED."""
    state = _wait_for(ctx, lambda: _application_state(emrs, app_id),
                      lambda s: s not in ("CREATING", "STARTING", "STOPPING"), 600, "a settled application")
    if state == "TERMINATED":
        return
    if state == "STARTED":
        emrs.stop_application(applicationId=app_id)
        _wait_for(ctx, lambda: _application_state(emrs, app_id),
                  lambda s: s == "STOPPED", 600, "the application stopping")
    try:
        emrs.delete_application(applicationId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(ctx, lambda: _application_state(emrs, app_id),
              lambda s: s == "TERMINATED", 300, "the application terminating")


def _empty_bucket_then_delete(s3, bucket):
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role_name, policy_name):
    for undo in (lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name),
                 lambda: iam.delete_role(RoleName=role_name)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _submit(emrs, request):
    """StartJobRun, retrying a bounded number of times while the new role is not yet usable."""
    for attempt in range(8):
        try:
            return emrs.start_job_run(**request)
        except ClientError as exc:
            if attempt == 7 or exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
        time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


def _run_ids(emrs, app_id):
    pages = emrs.get_paginator("list_job_runs").paginate(applicationId=app_id)
    return sorted(r["id"] for page in pages for r in page["jobRuns"])


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once an application is deleted and reads TERMINATED, StartJobRun on it is refused with
    ValidationException naming that state, and no run is added beside the one it accepted while live.

    Reference: https://docs.aws.amazon.com/emr-serverless/latest/APIReference/API_StartJobRun.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    emrs = ctx.client("emr-serverless")

    bucket = ctx.unique_name("sim2real-emrs-dead-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    # The script waits long enough that the run is still live when it is cancelled.
    s3.put_object(Bucket=bucket, Key="wait.py", Body=b"import time\ntime.sleep(300)\n")

    role_name = ctx.unique_name("sim2real-emrs-dead-")
    policy_name = "read-job-script"
    ctx.on_cleanup(lambda: _drop_role(iam, role_name, policy_name))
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
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }))

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-dead-"),
        releaseLabel=_RELEASE,
        type="SPARK",
        clientToken=ctx.unique_name("app-"),
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda: _wind_down(ctx, emrs, app_id))
    assert re.fullmatch(r"[0-9a-z]{16,64}", app_id), f"CreateApplication answered application id {app_id!r}"
    _wait_for(ctx, lambda: _application_state(emrs, app_id), lambda s: s == "CREATED",
              300, "the application reaching CREATED")

    driver = {"sparkSubmit": {"entryPoint": f"s3://{bucket}/wait.py"}}
    accepted = _submit(emrs, {"applicationId": app_id, "clientToken": ctx.unique_name("run-"),
                              "executionRoleArn": role_arn, "jobDriver": driver})
    live_run = accepted["jobRunId"]
    assert re.fullmatch(r"[0-9a-z]{16,64}", live_run), f"StartJobRun answered job run id {live_run!r}"
    assert accepted["applicationId"] == app_id, "the accepted run names a different application"
    emrs.cancel_job_run(applicationId=app_id, jobRunId=live_run, shutdownGracePeriodInSeconds=0)
    _wait_for(ctx, lambda: emrs.get_job_run(applicationId=app_id, jobRunId=live_run)["jobRun"]["state"],
              lambda s: s in _RUN_ENDED, 600, "the accepted run ending")

    _wind_down(ctx, emrs, app_id)

    code, message = _refused(lambda: emrs.start_job_run(
        applicationId=app_id, clientToken=ctx.unique_name("run-"),
        executionRoleArn=role_arn, jobDriver=driver,
    ))
    assert (code, message) == (
        "ValidationException", "Job run cannot be started as Application is in TERMINATED state"
    ), f"StartJobRun on the deleted application answered {(code, message)!r}"

    assert _application_state(emrs, app_id) == "TERMINATED", "the refused run changed the application state"
    ids = _run_ids(emrs, app_id)
    assert ids == [live_run], f"the deleted application lists {len(ids)} run(s), expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
