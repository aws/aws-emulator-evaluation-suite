"""batch-stop-job-run-stops-the-running-run-and-refuses-an-unknown-id."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-stop-job-run-stops-the-running-run-and-refuses-an-unknown-id"
GROUP = "partial-batch"
SERVICES = ["glue"]

_SCRIPT = b"import time\ntime.sleep(480)\n"
_LOG_GROUPS = ("/aws-glue/python-jobs/output", "/aws-glue/python-jobs/error")
_ENDED = {"STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR", "EXPIRED"}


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


def _wait_for(read, done, what: str, budget_s: float, every_s: float = 5.0):
    """Re-read until ``done(value)`` holds; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(every_s)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _script_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-behav-gluesh-")
    s3.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
    )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="sleeper.py", Body=_SCRIPT)
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key="sleeper.py"), "NoSuchBucket")
    )
    return bucket


def _job_role(ctx, iam, bucket: str) -> str:
    """A role Glue can assume that reads the script and writes the python-shell logs."""
    name = ctx.unique_name("sim2real-behav-gluesh-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "glue.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    logs_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/python-jobs/*"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": [logs_arn, f"{logs_arn}:*"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="script-and-logs",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-and-logs"),
        "NoSuchEntity",
    ))
    return arn


def _end_run(glue, logs, job: str, run_id: str, budget_s: float) -> None:
    """Stop the run if it is still going, wait until it has ended, then drop its log streams."""
    state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
    if state not in _ENDED and state != "STOPPING":
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    _wait_for(
        lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"],
        lambda s: s in _ENDED, "the job run ending", budget_s,
    )
    for group in _LOG_GROUPS:
        _teardown(
            lambda g=group: logs.delete_log_stream(logGroupName=g, logStreamName=run_id),
            "ResourceNotFoundException",
        )()


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A stop batch naming an unknown run id and a running run returns the unknown id as its own
    not-found error entry; only the running run is submitted, and it ends STOPPED.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = _script_bucket(ctx, s3)
    role = _job_role(ctx, iam, bucket)

    job = ctx.unique_name("sim2real-behav-gluesh-")
    glue.create_job(
        Name=job,
        Role=role,
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/sleeper.py"},
        MaxCapacity=0.0625,
        MaxRetries=0,
        Timeout=10,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    run_id = glue.start_job_run(JobName=job)["JobRunId"]
    ctx.on_cleanup(lambda rid=run_id: _end_run(glue, logs, job, rid, 300))
    assert re.fullmatch(r"jr_[0-9a-f]{64}", run_id), (
        f"the started run id is {len(run_id)} characters and not 'jr_' plus 64 hex digits"
    )

    running = _wait_for(
        lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"],
        lambda s: s == "RUNNING" or s in _ENDED, "the job run RUNNING", 300,
    )
    assert running == "RUNNING", f"the sleeping run reached {running!r} before it was stopped"

    unknown = f"jr_{uuid.uuid4().hex}{uuid.uuid4().hex}"
    answer = glue.batch_stop_job_run(JobName=job, JobRunIds=[unknown, run_id])

    submitted = answer.get("SuccessfulSubmissions")
    assert submitted == [{"JobName": job, "JobRunId": run_id}], (
        f"expected only the running run submitted for stopping, got {submitted!r}"
    )
    errors = answer.get("Errors")
    assert isinstance(errors, list) and len(errors) == 1, (
        f"expected exactly one error entry, for the unknown id, got {errors!r}"
    )
    refused = errors[0]
    assert (refused.get("JobName"), refused.get("JobRunId")) == (job, unknown), (
        f"the error entry names job/run {refused.get('JobName')!r}/{refused.get('JobRunId')!r}, "
        f"not the job and the unknown run id"
    )
    detail = refused.get("ErrorDetail", {})
    assert (detail.get("ErrorCode"), detail.get("ErrorMessage")) == (
        "EntityNotFoundException", "Job Run not found."
    ), f"the unknown id was refused with {detail!r}"

    final = _wait_for(
        lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"],
        lambda s: s in _ENDED, "the stopped run ending", 300,
    )
    assert final == "STOPPED", f"the run submitted for stopping ended {final!r}, not 'STOPPED'"

    got = _refusal(lambda: glue.get_job_run(JobName=job, RunId=unknown))
    assert got == (
        "EntityNotFoundException", "Job run not found for the given job name and runId."
    ), (
        f"reading the unknown run id gave {got!r}"
    )

    pages = glue.get_paginator("get_job_runs").paginate(JobName=job)
    run_ids = [r["Id"] for page in pages for r in page["JobRuns"]]
    assert run_ids == [run_id], (
        f"the job lists {len(run_ids)} run(s) {run_ids!r}; expected only the one it started"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
