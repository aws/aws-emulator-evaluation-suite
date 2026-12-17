"""start-job-run-timeout-beyond-seven-days-held-to-seven-days."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-run-timeout-beyond-seven-days-held-to-seven-days"
GROUP = "job-runs"
SERVICES = ["glue"]

_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ENDED = ("STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR")
# Seven days in minutes: the longest Timeout a batch job run may carry.
_MAX_TIMEOUT_MIN = 7 * 24 * 60
_SCRIPT = b'print("done")\n'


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


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _make_role(ctx, iam, bucket: str) -> str:
    """A Glue-assumable role allowed to read the check's own script object."""
    name = ctx.unique_name("sim2real-behav-tmorole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", (
        "CreateRole returned an ARN that is not this account's role under the root path")
    iam.attach_role_policy(RoleName=name, PolicyArn=_SERVICE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SERVICE_POLICY), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="script-get", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-get"), "NoSuchEntity"))
    return arn


def _run_ids(glue, job: str) -> list[str]:
    return [r["Id"] for page in glue.get_paginator("get_job_runs").paginate(JobName=job)
            for r in page["JobRuns"]]


def _settled(glue, job: str, run_id: str, budget_s: float):
    """A cleanup that stops the run unless it has ended, then waits for an ended state."""

    def settle() -> None:
        state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
        if state not in _ENDED:
            glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
        deadline = time.monotonic() + budget_s
        while state not in _ENDED:
            if time.monotonic() > deadline:
                raise AssertionError(f"run still {state!r} after {budget_s}s of waiting")
            time.sleep(2)
            state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]

    return settle


def _ended(ctx, glue, job: str, run_id: str, cap_s: float) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    record = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
    while record["JobRunState"] not in _ENDED:
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {record['JobRunState']!r} after {cap_s}s")
        time.sleep(2)
        record = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
    return record


def _start(glue, job: str, timeout_min: int) -> str:
    """Start a run and return its JobRunId, held to its jr_<hex> form."""
    run_id = glue.start_job_run(JobName=job, Timeout=timeout_min)["JobRunId"]
    assert re.fullmatch(r"jr_[0-9a-f]+", run_id), (
        f"StartJobRun returned a JobRunId of {len(run_id)} characters, not jr_ and hex digits")
    return run_id


def _released_run(ctx, glue, job: str, timeout_min: int, started: set[str]) -> dict:
    """A run to its end, restarted while Glue cannot yet assume the job's new role.

    Adds the id of every run it starts to ``started``.
    """
    delay = 2.0
    for _ in range(4):
        run_id = _start(glue, job, timeout_min)
        started.add(run_id)
        ctx.on_cleanup(_settled(glue, job, run_id, 120.0))
        record = _ended(ctx, glue, job, run_id, 420.0)
        if "assume role" not in (record.get("ErrorMessage") or ""):
            return record
        time.sleep(delay)
        delay *= 2
    raise AssertionError("Glue could not assume the job's role in 4 runs")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A StartJobRun Timeout override past seven days is accepted and the run is held to seven
    days (10080 minutes), the longest a batch job run may carry; seven days itself is kept as given.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-jobs-runs.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-tmosrc-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="done.py", Body=_SCRIPT)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="done.py"), "NoSuchKey"))

    role_arn = _make_role(ctx, iam, bucket)

    job = ctx.unique_name("sim2real-behav-tmojob-")
    glue.create_job(
        Name=job, Role=role_arn, MaxCapacity=0.0625, MaxRetries=0, Timeout=10,
        # A run that failed on the new role can still hold the job's run slot after it ends.
        ExecutionProperty={"MaxConcurrentRuns": 3},
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/done.py"},
        Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    # At the bound first: this run also waits out the new role becoming assumable.
    started: set[str] = set()
    edge = _released_run(ctx, glue, job, _MAX_TIMEOUT_MIN, started)
    assert (edge["JobRunState"], edge["Timeout"]) == ("SUCCEEDED", _MAX_TIMEOUT_MIN), (
        f"a run started with Timeout {_MAX_TIMEOUT_MIN} ended {edge['JobRunState']!r} carrying "
        f"Timeout {edge['Timeout']!r}")

    for asked in (_MAX_TIMEOUT_MIN + 1, 2 * _MAX_TIMEOUT_MIN):
        run_id = _start(glue, job, asked)
        started.add(run_id)
        ctx.on_cleanup(_settled(glue, job, run_id, 120.0))
        record = _ended(ctx, glue, job, run_id, 420.0)
        assert (record["JobRunState"], record["Timeout"]) == ("SUCCEEDED", _MAX_TIMEOUT_MIN), (
            f"a run started with Timeout {asked} ended {record['JobRunState']!r} carrying "
            f"Timeout {record['Timeout']!r}, expected it held to {_MAX_TIMEOUT_MIN}")

    listed = _run_ids(glue, job)
    assert sorted(listed) == sorted(started), (
        f"GetJobRuns lists {len(listed)} run id(s) for the job, expected the {len(started)} "
        f"run(s) this check started, once each")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
