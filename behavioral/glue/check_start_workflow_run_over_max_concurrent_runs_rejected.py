"""start-workflow-run-over-max-concurrent-runs-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-workflow-run-over-max-concurrent-runs-rejected"
GROUP = "workflows"
SERVICES = ["glue", "iam", "s3"]

_RUN_DONE = {"COMPLETED", "STOPPED", "ERROR"}
_JOB_DONE = {"STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR", "EXPIRED"}
_SHORT_SCRIPT = b"import time\ntime.sleep(30)\n"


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
    bucket = ctx.unique_name("sim2real-wfconc").lower()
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "wfconc"}]})
    s3.put_object(Bucket=bucket, Key="jobs/short.py", Body=_SHORT_SCRIPT)
    return bucket


def _job_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-wfconc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "wfconc"}])["Role"]["Arn"]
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
                 "ScriptLocation": f"s3://{bucket}/jobs/short.py"},
        ExecutionProperty={"MaxConcurrentRuns": 2}, Tags={"sim2real": "wfconc"},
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


def _start_once_a_slot_frees(glue, workflow: str) -> str:
    """StartWorkflowRun retried with backoff while the finished run's slot is released."""
    delay = 2.0
    for _ in range(9):
        try:
            return glue.start_workflow_run(Name=workflow)["RunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("StartWorkflowRun stayed refused after an accepted run COMPLETED")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected StartWorkflowRun to be refused, it was accepted: {answer!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A workflow with MaxConcurrentRuns 2 accepts a second StartWorkflowRun while its first run is
    RUNNING, refuses a third with ConcurrentRunsExceededException and records only the two runs,
    then accepts the identical start once an accepted run has COMPLETED.
    """
    glue, iam, s3 = ctx.client("glue"), ctx.client("iam"), ctx.client("s3")
    bucket = _script_bucket(ctx, s3)
    role_arn = _job_role(ctx, iam, bucket)
    job = _shell_job(ctx, glue, "sim2real-wfconc-job-", bucket, role_arn)

    workflow = ctx.unique_name("sim2real-wfconc-")
    glue.create_workflow(Name=workflow, MaxConcurrentRuns=2, Tags={"sim2real": "wfconc"})
    ctx.on_cleanup(_guarded(lambda: glue.delete_workflow(Name=workflow), "EntityNotFoundException"))
    trigger = ctx.unique_name("sim2real-wfconc-start-")
    glue.create_trigger(Name=trigger, WorkflowName=workflow, Type="ON_DEMAND",
                        Actions=[{"JobName": job}], Tags={"sim2real": "wfconc"})
    ctx.on_cleanup(_guarded(lambda: glue.delete_trigger(Name=trigger), "EntityNotFoundException"))

    first = glue.start_workflow_run(Name=workflow)["RunId"]
    ctx.on_cleanup(lambda: _settle(glue, workflow, first, [job]))
    # The run at the limit is the legal neighbour of the refused one.
    second = glue.start_workflow_run(Name=workflow)["RunId"]
    ctx.on_cleanup(lambda: _settle(glue, workflow, second, [job]))
    assert second != first, "two accepted starts returned the same run id"
    states = {rid: glue.get_workflow_run(Name=workflow, RunId=rid)["Run"]["Status"] for rid in (first, second)}
    assert set(states.values()) == {"RUNNING"}, f"expected both accepted runs RUNNING, got {states!r}"

    code, message = _refusal(lambda: glue.start_workflow_run(Name=workflow))
    # The message names the workflow; the generated name is masked so only the stable text is graded.
    assert (code, message.replace(workflow, "<workflow>")) == (
        "ConcurrentRunsExceededException", "Concurrent runs exceeded for workflow: <workflow>"), (
        f"expected the third start to exceed MaxConcurrentRuns, got {code}: {message!r}")

    def _listed() -> set[str]:
        return {r["WorkflowRunId"] for r in glue.get_workflow_runs(Name=workflow)["Runs"]}

    _poll(_listed, lambda ids: {first, second} <= ids, "both accepted runs on record", 60)
    reads = []
    for _ in range(3):
        reads.append(_listed())
        time.sleep(2)
    assert all(ids == {first, second} for ids in reads), (
        f"expected only the two accepted runs on record in every read, got {[sorted(i) for i in reads]!r}")

    # Restore: once an accepted run has COMPLETED its job, the identical start is accepted.
    done = _poll(lambda: glue.get_workflow_run(Name=workflow, RunId=first)["Run"]["Status"],
                 lambda s: s in _RUN_DONE, "first run terminal status", 600)
    assert done == "COMPLETED", f"expected the first run to end COMPLETED, got {done!r}"
    third = _start_once_a_slot_frees(glue, workflow)
    ctx.on_cleanup(lambda: _settle(glue, workflow, third, [job]))
    assert third not in (first, second), "the restored start returned an earlier run id"
    listed = _listed()
    assert listed == {first, second, third}, (
        f"expected the two earlier runs and the restored one on record, got {sorted(listed)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
