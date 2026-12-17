"""job-run-past-its-timeout-override-ends-in-timeout."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-run-past-its-timeout-override-ends-in-timeout"
GROUP = "job-runs"
SERVICES = ["glue"]

_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ENDED = ("STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR")
_JOB_TIMEOUT_MIN = 10
_RUN_TIMEOUT_MIN = 1
# The script holds the run for as long as its --hold_s argument says.
_SCRIPT = b"""import sys
import time

args = sys.argv
time.sleep(int(args[args.index("--hold_s") + 1]))
print("released")
"""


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
    """A Glue-assumable role that reads the check's own script bucket."""
    name = ctx.unique_name("sim2real-behav-jobrole-")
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
    reads = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="script-read", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-read"), "NoSuchEntity"))
    return arn


def _listed_run(glue, job: str, run_id: str) -> dict | None:
    """The run's record as GetJobRuns lists it, with every page read."""
    for page in glue.get_paginator("get_job_runs").paginate(JobName=job):
        for record in page["JobRuns"]:
            if record["Id"] == run_id:
                return record
    return None


def _until_ended(ctx, glue, job: str, run_id: str, cap_s: float) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    record = _listed_run(glue, job, run_id)
    while record is None or record["JobRunState"] not in _ENDED:
        if time.monotonic() > deadline:
            state = None if record is None else record["JobRunState"]
            raise AssertionError(f"run still {state!r} when the wait of {cap_s}s ran out")
        time.sleep(2)
        record = _listed_run(glue, job, run_id)
    return record


def _stop_and_settle(glue, job: str, run_id: str, budget_s: float):
    """Stop the run unless it has ended, then wait until it reports an ended state."""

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


def _run_id(answer: dict) -> str:
    """The JobRunId a StartJobRun answer carries, held to its jr_<hex> form."""
    run_id = answer["JobRunId"]
    assert re.fullmatch(r"jr_[0-9a-f]+", run_id), (
        f"StartJobRun returned a JobRunId of {len(run_id)} characters, not jr_ and hex digits")
    return run_id


def _control_run(ctx, glue, job: str) -> dict:
    """A run released at once; it is restarted while the new role is not yet assumable."""
    delay = 2.0
    for _ in range(4):
        run_id = _run_id(glue.start_job_run(JobName=job, Arguments={"--hold_s": "0"}))
        ctx.on_cleanup(_stop_and_settle(glue, job, run_id, 120.0))
        record = _until_ended(ctx, glue, job, run_id, 420.0)
        if "assume role" not in (record.get("ErrorMessage") or ""):
            return record
        time.sleep(delay)
        delay *= 2
    raise AssertionError("Glue could not assume the job's role in 4 control runs")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A job run held past the Timeout its StartJobRun set ends in TIMEOUT, listed newest first by
    GetJobRuns with that Timeout; a released run of the same job succeeds under the job's own one.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-jobs-runs.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-jobsrc-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="hold.py", Body=_SCRIPT)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="hold.py"), "NoSuchKey"))

    role_arn = _make_role(ctx, iam, bucket)

    job = ctx.unique_name("sim2real-behav-holdjob-")
    glue.create_job(
        Name=job, Role=role_arn, MaxCapacity=0.0625, MaxRetries=0, Timeout=_JOB_TIMEOUT_MIN,
        # A failed run can still count against the job's concurrency for a moment after it ends.
        ExecutionProperty={"MaxConcurrentRuns": 3},
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/hold.py"},
        Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    control = _control_run(ctx, glue, job)
    assert control["JobRunState"] == "SUCCEEDED", (
        f"the released run ended {control['JobRunState']!r}: {control.get('ErrorMessage')!r}")
    assert control["Timeout"] == _JOB_TIMEOUT_MIN, (
        f"the released run carries Timeout {control['Timeout']!r}, not the job's {_JOB_TIMEOUT_MIN}")

    held_s = 10 * 60 * _RUN_TIMEOUT_MIN
    held_id = _run_id(glue.start_job_run(
        JobName=job, Timeout=_RUN_TIMEOUT_MIN, Arguments={"--hold_s": str(held_s)}))
    ctx.on_cleanup(_stop_and_settle(glue, job, held_id, 120.0))
    held = _until_ended(ctx, glue, job, held_id, 480.0)

    assert held["JobRunState"] == "TIMEOUT", (
        f"the run held past its Timeout ended {held['JobRunState']!r}: "
        f"{held.get('ErrorMessage')!r}")
    assert held["Timeout"] == _RUN_TIMEOUT_MIN, (
        f"the held run carries Timeout {held['Timeout']!r}, not the {_RUN_TIMEOUT_MIN} its start set")
    ran_s = (held["CompletedOn"] - held["StartedOn"]).total_seconds()
    assert ran_s >= 60 * _RUN_TIMEOUT_MIN, (
        f"the run reached TIMEOUT {ran_s}s after it started, before its "
        f"{_RUN_TIMEOUT_MIN}-minute Timeout")

    single = glue.get_job_run(JobName=job, RunId=held_id)["JobRun"]
    assert single["JobRunState"] == "TIMEOUT", (
        f"GetJobRun reports the held run {single['JobRunState']!r}, GetJobRuns TIMEOUT")

    order = [r["Id"] for page in glue.get_paginator("get_job_runs").paginate(JobName=job)
             for r in page["JobRuns"]]
    assert order[:1] == [held_id] and control["Id"] in order[1:], (
        f"GetJobRuns lists {len(order)} run(s) with the held run at "
        f"{order.index(held_id) if held_id in order else None!r}, expected newest first")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
