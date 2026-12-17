"""queued-job-run-waits-for-the-running-one-instead-of-being-refused."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queued-job-run-waits-for-the-running-one-instead-of-being-refused"
GROUP = "job-runs"
SERVICES = ["glue"]

_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ENDED = ("STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR", "EXPIRED")
# The script keeps its run busy for as many seconds as --busy_s names.
_SCRIPT = b"""import sys
import time

argv = sys.argv
time.sleep(int(argv[argv.index("--busy_s") + 1]))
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _make_role(ctx, iam, bucket: str) -> str:
    """A role Glue assumes for the job, reading only the check's own script."""
    name = ctx.unique_name("sim2real-behav-queuerole-")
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
    iam.put_role_policy(RoleName=name, PolicyName="script-object", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-object"), "NoSuchEntity"))
    return arn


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


def _run_id(answer: dict) -> str:
    """The JobRunId a StartJobRun answer carries, held to its jr_<hex> form."""
    run_id = answer["JobRunId"]
    assert re.fullmatch(r"jr_[0-9a-f]+", run_id), (
        f"StartJobRun returned a JobRunId of {len(run_id)} characters, not jr_ and hex digits")
    return run_id


def _listed(glue, job: str) -> list[str]:
    return [r["Id"] for page in glue.get_paginator("get_job_runs").paginate(JobName=job)
            for r in page["JobRuns"]]


def _start(ctx, glue, job: str, **kwargs) -> str:
    """Start a run, waiting out a slot an ended run has not yet released."""
    delay = 2.0
    for attempt in range(8):
        try:
            run_id = _run_id(glue.start_job_run(JobName=job, **kwargs))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
            continue
        ctx.on_cleanup(_settled(glue, job, run_id, 180.0))
        return run_id
    raise AssertionError("unreachable: the start loop either returns or raises")


def _warm(ctx, glue, job: str) -> set[str]:
    """One quick run to its end, restarted while Glue cannot yet assume the new role.

    Returns the id of every run it started.
    """
    delay = 2.0
    started: set[str] = set()
    for _ in range(4):
        run_id = _start(ctx, glue, job, Arguments={"--busy_s": "0"})
        started.add(run_id)
        record = _ended(ctx, glue, job, run_id, 420.0)
        if "assume role" not in (record.get("ErrorMessage") or ""):
            assert record["JobRunState"] == "SUCCEEDED", (
                f"the first run ended {record['JobRunState']!r}: {record.get('ErrorMessage')!r}")
            return started
        time.sleep(delay)
        delay *= 2
    raise AssertionError("Glue could not assume the job's role in 4 runs")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """With the job's one run slot busy, a start is refused ConcurrentRunsExceededException, but a
    start with JobRunQueuingEnabled is accepted, waits, and succeeds after the busy run completes.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-jobs-runs.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-queuesrc-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="busy.py", Body=_SCRIPT)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="busy.py"), "NoSuchKey"))

    role_arn = _make_role(ctx, iam, bucket)

    job = ctx.unique_name("sim2real-behav-queuejob-")
    glue.create_job(
        Name=job, Role=role_arn, MaxCapacity=0.0625, MaxRetries=0, Timeout=10,
        ExecutionProperty={"MaxConcurrentRuns": 1},
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/busy.py"},
        Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    warm_ids = _warm(ctx, glue, job)

    busy_id = _start(ctx, glue, job, Arguments={"--busy_s": "120"})
    before = warm_ids | {busy_id}
    listed = _listed(glue, job)
    assert sorted(listed) == sorted(before), (
        f"before the refused start GetJobRuns lists {len(listed)} run id(s); expected the "
        f"{len(before)} run(s) this check started, once each")

    code, message = _refusal(
        lambda: glue.start_job_run(JobName=job, Arguments={"--busy_s": "0"}))
    assert (code, message) == ("ConcurrentRunsExceededException", "Concurrent runs exceeded."), (
        f"a start while the only slot is busy was refused {code!r}: {message!r}")
    listed = _listed(glue, job)
    assert sorted(listed) == sorted(before), (
        f"after the refused start GetJobRuns lists {len(listed)} run id(s); expected the same "
        f"{len(before)} run(s) as before it, with no run recorded for the refusal")

    queued = _run_id(glue.start_job_run(
        JobName=job, JobRunQueuingEnabled=True, Arguments={"--busy_s": "0"}))
    ctx.on_cleanup(_settled(glue, job, queued, 180.0))

    busy = _ended(ctx, glue, job, busy_id, 600.0)
    later = _ended(ctx, glue, job, queued, 900.0)
    assert busy["JobRunState"] == "SUCCEEDED", (
        f"the busy run ended {busy['JobRunState']!r}: {busy.get('ErrorMessage')!r}")
    assert later["JobRunState"] == "SUCCEEDED", (
        f"the queued run ended {later['JobRunState']!r}: {later.get('ErrorMessage')!r}")
    assert later.get("JobRunQueuingEnabled") is True, (
        f"the queued run reports JobRunQueuingEnabled {later.get('JobRunQueuingEnabled')!r}")
    # With one slot, the queued run can only have completed after the busy run released it.
    assert later["CompletedOn"] >= busy["CompletedOn"], (
        f"the queued run completed at {later['CompletedOn']!r}, before the busy run released "
        f"the job's only slot at {busy['CompletedOn']!r}")

    listed = _listed(glue, job)
    assert sorted(listed) == sorted(before | {queued}), (
        f"GetJobRuns lists {len(listed)} run id(s); expected the {len(before) + 1} run(s) this "
        f"check started, the queued one among them, once each")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
