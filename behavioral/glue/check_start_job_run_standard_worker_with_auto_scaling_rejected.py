"""start-job-run-standard-worker-with-auto-scaling-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-run-standard-worker-with-auto-scaling-rejected"
GROUP = "validation"
SERVICES = ["glue", "iam", "logs", "s3"]

_SCRIPT = b"rows = [n * n for n in range(4)]\nprint('squares', sum(rows))\n"
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED")
_LOG_GROUPS = ("/aws-glue/jobs/output", "/aws-glue/jobs/error", "/aws-glue/jobs/logs-v2")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected StartJobRun to be refused, but it returned {result!r}")


def _await_run(glue, job: str, run_id: str, budget_s: float) -> dict:
    """Poll GetJobRun until the run reaches a terminal state."""
    deadline = time.monotonic() + budget_s
    while True:
        jr = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
        if jr["JobRunState"] in _TERMINAL:
            return jr
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {jr['JobRunState']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _stop_and_drain(glue, job: str, run_id: str) -> None:
    """Stop the run if it is still active and wait until it is terminal."""
    if glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"] not in _TERMINAL:
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    _await_run(glue, job, run_id, 300)


def _delete_run_streams(logs, run_id: str) -> None:
    """Delete the log streams the run wrote under the shared Glue job log groups."""
    for group in _LOG_GROUPS:
        try:
            streams = logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=run_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue
            raise
        for stream in streams["logStreams"]:
            _teardown(
                lambda s=stream["logStreamName"], g=group: logs.delete_log_stream(
                    logGroupName=g, logStreamName=s
                ),
                "ResourceNotFoundException",
            )()


def _run_ids(glue, job: str) -> list[str]:
    ids: list[str] = []
    for page in glue.get_paginator("get_job_runs").paginate(JobName=job):
        ids.extend(r["Id"] for r in page["JobRuns"])
    return ids


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With auto scaling on, StartJobRun refuses a Standard worker override and starts no run,
    while the same job run with a G.2X override completes on G.2X workers.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/auto-scaling-legacy.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-glue-as-")

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key="jobs/squares.py", Body=_SCRIPT)
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=name, Key="jobs/squares.py"), "NoSuchBucket")
    )

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{name}/jobs/*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="script-and-logs", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-and-logs"),
                  "NoSuchEntity")
    )
    # fixed-wait: IAM exposes no condition that says the new role is assumable by Glue yet
    time.sleep(10)

    glue.create_job(
        Name=name, Role=role_arn,
        Command={"Name": "glueetl", "ScriptLocation": f"s3://{name}/jobs/squares.py",
                 "PythonVersion": "3"},
        GlueVersion="4.0", WorkerType="G.1X", NumberOfWorkers=2, Timeout=10, MaxRetries=0,
        DefaultArguments={"--enable-auto-scaling": "true"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=name), "EntityNotFoundException"))

    got = _refusal(lambda: glue.start_job_run(JobName=name, WorkerType="Standard", NumberOfWorkers=2))
    want = ("InvalidInputException", "Worker type Standard not supported for autoScaling feature.")
    assert got == want, f"a Standard worker override under auto scaling gave {got!r}, expected {want!r}"
    assert _run_ids(glue, name) == [], "the refused StartJobRun left a run on the job"

    run_id = glue.start_job_run(JobName=name, WorkerType="G.2X", NumberOfWorkers=2)["JobRunId"]
    ctx.on_cleanup(lambda: _delete_run_streams(logs, run_id))
    ctx.on_cleanup(lambda: _stop_and_drain(glue, name, run_id))
    jr = _await_run(glue, name, run_id, min(900.0, ctx.time_left() - 180))
    assert jr["JobRunState"] == "SUCCEEDED", f"the G.2X run ended {jr['JobRunState']!r}"
    assert jr.get("WorkerType") == "G.2X", f"the run reports worker type {jr.get('WorkerType')!r}"
    assert _run_ids(glue, name) == [run_id], (
        f"GetJobRuns lists {len(_run_ids(glue, name))} runs, expected only the accepted G.2X run"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
