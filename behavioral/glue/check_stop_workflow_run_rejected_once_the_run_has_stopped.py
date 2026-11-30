"""stop-workflow-run-rejected-once-the-run-has-stopped."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-workflow-run-rejected-once-the-run-has-stopped"
GROUP = "workflows"
SERVICES = ["glue", "iam", "s3"]

_RUN_DONE = {"COMPLETED", "STOPPED", "ERROR"}
_JOB_DONE = {"STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR", "EXPIRED"}
_SLOW_SCRIPT = b"import time\ntime.sleep(400)\n"


def _guarded(undo, *absent: str):
    """Cleanup running ``undo``; only the resource's own not-found codes are swallowed."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _go


def _poll(read, done, what: str, budget_s: float):
    """Re-read until ``done(value)``; a stall past ``budget_s`` fails naming the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _job_runs(glue, job: str) -> list[dict]:
    runs: list[dict] = []
    token = None
    while True:
        page = glue.get_job_runs(JobName=job, **({"NextToken": token} if token else {}))
        runs.extend(page.get("JobRuns", []))
        token = page.get("NextToken")
        if not token:
            return runs


def _script_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-wfrestop").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_then_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_guarded(_empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "wfrestop"}]})
    s3.put_object(Bucket=bucket, Key="jobs/slow.py", Body=_SLOW_SCRIPT)
    return bucket


def _job_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-wfrestop-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "wfrestop"}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_script = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/jobs/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-script", PolicyDocument=json.dumps(read_script))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-script"),
                            "NoSuchEntity"))
    return arn


def _shell_job(ctx, glue, prefix: str, bucket: str, role_arn: str) -> str:
    name = ctx.unique_name(prefix)
    glue.create_job(
        Name=name, Role=role_arn, MaxCapacity=0.0625, Timeout=10, GlueVersion="3.0",
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/jobs/slow.py"},
        Tags={"sim2real": "wfrestop"},
    )
    ctx.on_cleanup(_guarded(lambda: glue.delete_job(JobName=name), "EntityNotFoundException"))
    return name


def _settle(glue, workflow: str, run_id: str, jobs: list[str]) -> None:
    """Stop the workflow run if it is still going, then wait for it and every job run to end."""
    if glue.get_workflow_run(Name=workflow, RunId=run_id)["Run"]["Status"] == "RUNNING":
        glue.stop_workflow_run(Name=workflow, RunId=run_id)
    _poll(lambda: glue.get_workflow_run(Name=workflow, RunId=run_id)["Run"]["Status"],
          lambda s: s in _RUN_DONE, "workflow run end", 300)
    for job in jobs:
        live = [r["Id"] for r in _job_runs(glue, job) if r["JobRunState"] not in _JOB_DONE]
        if live:
            glue.batch_stop_job_run(JobName=job, JobRunIds=live)
        _poll(lambda job=job: [r for r in _job_runs(glue, job) if r["JobRunState"] not in _JOB_DONE],
              lambda left: not left, f"job runs of {job} ending", 300)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected StopWorkflowRun to be refused, it was accepted: {answer!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopWorkflowRun stops a running workflow run, then refuses a second stop of the same run
    with IllegalWorkflowStateException, leaving the run and its job STOPPED.
    """
    glue, iam, s3 = ctx.client("glue"), ctx.client("iam"), ctx.client("s3")
    bucket = _script_bucket(ctx, s3)
    role_arn = _job_role(ctx, iam, bucket)
    job = _shell_job(ctx, glue, "sim2real-wfrestop-job-", bucket, role_arn)

    workflow = ctx.unique_name("sim2real-wfrestop-")
    glue.create_workflow(Name=workflow, Tags={"sim2real": "wfrestop"})
    ctx.on_cleanup(_guarded(lambda: glue.delete_workflow(Name=workflow), "EntityNotFoundException"))
    trigger = ctx.unique_name("sim2real-wfrestop-start-")
    glue.create_trigger(Name=trigger, WorkflowName=workflow, Type="ON_DEMAND",
                        Actions=[{"JobName": job}], Tags={"sim2real": "wfrestop"})
    ctx.on_cleanup(_guarded(lambda: glue.delete_trigger(Name=trigger), "EntityNotFoundException"))

    run_id = glue.start_workflow_run(Name=workflow)["RunId"]
    ctx.on_cleanup(lambda: _settle(glue, workflow, run_id, [job]))
    running = _poll(lambda: [r for r in _job_runs(glue, job) if r["JobRunState"] == "RUNNING"],
                    bool, "job RUNNING", 240)
    job_run_id = running[0]["Id"]

    # The legal neighbour: the same call on the run while it is still running is accepted.
    glue.stop_workflow_run(Name=workflow, RunId=run_id)
    status = _poll(lambda: glue.get_workflow_run(Name=workflow, RunId=run_id)["Run"]["Status"],
                   lambda s: s in _RUN_DONE, "workflow run terminal status", 300)
    assert status == "STOPPED", f"expected the first stop to end the run STOPPED, got {status!r}"

    job_state = _poll(lambda: glue.get_job_run(JobName=job, RunId=job_run_id)["JobRun"]["JobRunState"],
                      lambda s: s in _JOB_DONE, "job run terminal state", 300)
    assert job_state == "STOPPED", f"expected the job run to end STOPPED, got {job_state!r}"

    code, message = _refusal(lambda: glue.stop_workflow_run(Name=workflow, RunId=run_id))
    assert (code, message) == ("IllegalWorkflowStateException", "Cannot stop an already stopped workflow"), (
        f"expected the second stop to be refused as an illegal state, got {code}: {message!r}"
    )

    after = glue.get_workflow_run(Name=workflow, RunId=run_id)["Run"]["Status"]
    assert after == "STOPPED", f"the refused stop changed the run status to {after!r}"
    job_after = glue.get_job_run(JobName=job, RunId=job_run_id)["JobRun"]["JobRunState"]
    assert job_after == job_state, f"the refused stop changed the job run from {job_state!r} to {job_after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
