"""stop-workflow-run-terminates-the-running-job-and-never-starts-its-successor."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-workflow-run-terminates-the-running-job-and-never-starts-its-successor"
GROUP = "workflows"
SERVICES = ["glue", "iam", "s3"]

_RUN_DONE = {"COMPLETED", "STOPPED", "ERROR"}
_JOB_DONE = {"STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR", "EXPIRED"}
_SLOW_SCRIPT = b"import time\ntime.sleep(420)\nprint('finished')\n"
_QUICK_SCRIPT = b"print('finished')\n"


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
    bucket = ctx.unique_name("sim2real-wfstop").lower()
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "wfstop"}]})
    s3.put_object(Bucket=bucket, Key="jobs/slow.py", Body=_SLOW_SCRIPT)
    s3.put_object(Bucket=bucket, Key="jobs/quick.py", Body=_QUICK_SCRIPT)
    return bucket


def _job_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-wfstop-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "wfstop"}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_script = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/jobs/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-script", PolicyDocument=json.dumps(read_script))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-script"),
                            "NoSuchEntity"))
    return arn


def _shell_job(ctx, glue, prefix: str, bucket: str, role_arn: str, script: str) -> str:
    name = ctx.unique_name(prefix)
    glue.create_job(
        Name=name, Role=role_arn, MaxCapacity=0.0625, Timeout=10, GlueVersion="3.0",
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/jobs/{script}"},
        Tags={"sim2real": "wfstop"},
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


def _chained_workflow(ctx, glue, prefix: str, first: str, second: str) -> tuple[str, str]:
    """A workflow whose on-demand trigger starts ``first`` and whose conditional trigger starts
    ``second`` once ``first`` succeeds; returns (workflow, conditional trigger)."""
    workflow = ctx.unique_name(prefix)
    glue.create_workflow(Name=workflow, Tags={"sim2real": "wfstop"})
    ctx.on_cleanup(_guarded(lambda: glue.delete_workflow(Name=workflow), "EntityNotFoundException"))
    start_trigger = ctx.unique_name(f"{prefix}start-")
    glue.create_trigger(Name=start_trigger, WorkflowName=workflow, Type="ON_DEMAND",
                        Actions=[{"JobName": first}], Tags={"sim2real": "wfstop"})
    ctx.on_cleanup(_guarded(lambda: glue.delete_trigger(Name=start_trigger), "EntityNotFoundException"))
    next_trigger = ctx.unique_name(f"{prefix}next-")
    glue.create_trigger(
        Name=next_trigger, WorkflowName=workflow, Type="CONDITIONAL", StartOnCreation=True,
        Predicate={"Conditions": [{"LogicalOperator": "EQUALS", "JobName": first, "State": "SUCCEEDED"}]},
        Actions=[{"JobName": second}], Tags={"sim2real": "wfstop"},
    )
    ctx.on_cleanup(_guarded(lambda: glue.delete_trigger(Name=next_trigger), "EntityNotFoundException"))
    return workflow, next_trigger


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Stopping a workflow run terminates its running job and the conditional successor never starts,
    while an identical workflow whose first job succeeds does start its successor.
    """
    glue, iam, s3 = ctx.client("glue"), ctx.client("iam"), ctx.client("s3")
    bucket = _script_bucket(ctx, s3)
    role_arn = _job_role(ctx, iam, bucket)
    first = _shell_job(ctx, glue, "sim2real-wfstop-first-", bucket, role_arn, "slow.py")
    second = _shell_job(ctx, glue, "sim2real-wfstop-second-", bucket, role_arn, "quick.py")
    twin_first = _shell_job(ctx, glue, "sim2real-wfstop-twin-first-", bucket, role_arn, "quick.py")
    twin_second = _shell_job(ctx, glue, "sim2real-wfstop-twin-second-", bucket, role_arn, "quick.py")

    workflow, next_trigger = _chained_workflow(ctx, glue, "sim2real-wfstop-", first, second)
    twin, twin_next = _chained_workflow(ctx, glue, "sim2real-wfstop-twin-", twin_first, twin_second)

    run_id = glue.start_workflow_run(Name=workflow)["RunId"]
    ctx.on_cleanup(lambda: _settle(glue, workflow, run_id, [first, second]))
    twin_run = glue.start_workflow_run(Name=twin)["RunId"]
    ctx.on_cleanup(lambda: _settle(glue, twin, twin_run, [twin_first, twin_second]))

    # The stop is only meaningful once the first job is actually executing.
    running = _poll(lambda: [r for r in _job_runs(glue, first) if r["JobRunState"] == "RUNNING"],
                    bool, "first job RUNNING", 240)
    first_run_id = running[0]["Id"]

    stopped = glue.stop_workflow_run(Name=workflow, RunId=run_id)
    assert stopped["ResponseMetadata"]["HTTPStatusCode"] == 200, f"StopWorkflowRun answered {stopped!r}"

    final = _poll(lambda: glue.get_workflow_run(Name=workflow, RunId=run_id)["Run"]["Status"],
                  lambda s: s in _RUN_DONE, "workflow run terminal status", 300)
    assert final == "STOPPED", f"expected the workflow run to end STOPPED, got {final!r}"

    first_state = _poll(
        lambda: glue.get_job_run(JobName=first, RunId=first_run_id)["JobRun"]["JobRunState"],
        lambda s: s in _JOB_DONE, "first job run terminal state", 300)
    assert first_state == "STOPPED", f"expected the running job to end STOPPED, got {first_state!r}"

    # The twin's successor is demanded: its conditional trigger fires once its first job succeeds.
    twin_status = _poll(lambda: glue.get_workflow_run(Name=twin, RunId=twin_run)["Run"]["Status"],
                        lambda s: s in _RUN_DONE, "twin workflow run terminal status", 600)
    assert twin_status == "COMPLETED", f"expected the twin workflow run to end COMPLETED, got {twin_status!r}"
    twin_stats = glue.get_workflow_run(Name=twin, RunId=twin_run)["Run"].get("Statistics", {})
    assert (twin_stats.get("SucceededActions"), twin_stats.get("TotalActions")) == (2, 2), (
        f"expected both twin actions to succeed, got statistics {twin_stats!r}")
    twin_successor = [r["JobRunState"] for r in _job_runs(glue, twin_second)]
    assert twin_successor == ["SUCCEEDED"], f"expected one succeeded twin successor run, got {twin_successor!r}"

    # Long after the twin's successor ran, the stopped run's successor still has no run: three
    # identical reads of its job runs, the run statistics and the conditional trigger's state.
    def _snapshot():
        stats = glue.get_workflow_run(Name=workflow, RunId=run_id)["Run"].get("Statistics", {})
        return ([r["JobRunState"] for r in _job_runs(glue, second)], stats,
                glue.get_trigger(Name=next_trigger)["Trigger"]["State"])

    reads = []
    for _ in range(3):
        reads.append(_snapshot())
        time.sleep(2)
    assert all(r == reads[0] for r in reads), f"the stopped run kept changing: {reads!r}"
    successor_runs, stats, trigger_state = reads[0]
    assert successor_runs == [], f"the successor job started after the stop: {successor_runs!r}"
    assert (stats.get("SucceededActions"), stats.get("StoppedActions"), stats.get("RunningActions")) == (0, 1, 0), (
        f"expected one stopped action and none succeeded or running, got statistics {stats!r}")
    twin_trigger_state = glue.get_trigger(Name=twin_next)["Trigger"]["State"]
    assert trigger_state == twin_trigger_state, (
        f"the stopped run's conditional trigger is {trigger_state!r}, the twin's is {twin_trigger_state!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
