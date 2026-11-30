"""glue-update-job-raising-max-concurrent-runs-to-two-refuses-only-the-third-run."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-update-job-raising-max-concurrent-runs-to-two-refuses-only-the-third-run"
GROUP = "glue-job-run-history"
SERVICES = ["glue", "iam", "s3"]

#: Holds a run active long enough that every start below lands while it is running.
_PS_SCRIPT = (
    "import sys, time\n"
    "from awsglue.utils import getResolvedOptions\n"
    "args = getResolvedOptions(sys.argv, ['hold_s'])\n"
    "time.sleep(int(args['hold_s']))\n"
)

_REFUSED = ("ConcurrentRunsExceededException", "Concurrent runs exceeded.")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With one run active, a second StartJobRun is refused under the default MaxConcurrentRuns of 1;
    after UpdateJob raises it to 2 the same call starts a second run, and only a third is refused.
    A job that is scaled out by raising its cap must admit exactly the new number of runs.
    """
    glue = ctx.client("glue")
    bucket = _bucket(ctx)
    ctx.client("s3").put_object(Bucket=bucket, Key="scripts/ps.py", Body=_PS_SCRIPT.encode())
    role = _role(ctx)
    job = ctx.unique_name("sim2real-gluecc-")
    definition = {
        "Role": role, "MaxCapacity": 0.0625, "Timeout": 5, "MaxRetries": 0,
        "Command": {"Name": "pythonshell", "PythonVersion": "3.9",
                    "ScriptLocation": f"s3://{bucket}/scripts/ps.py"},
        "DefaultArguments": {"--hold_s": "180"},
    }
    glue.create_job(Name=job, Tags={"sim2real": CHECK}, **definition)
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    stored = glue.get_job(JobName=job)["Job"].get("ExecutionProperty")
    assert stored == {"MaxConcurrentRuns": 1}, f"the default concurrency reads {stored!r}, expected 1"

    # Barrier: one short run to completion proves Glue can assume the fresh role, so the runs
    # started next stay active instead of failing on the role. A role-not-ready retry here still
    # leaves its FAILED run in history, so it is tracked, not assumed away.
    discarded = []
    warm = _run(ctx, job, {"--hold_s": "0"}, discard_sink=discarded)
    assert warm["JobRunState"] == "SUCCEEDED", f"the warm-up run ended {warm['JobRunState']!r}"

    first = _start_retrying_slot(ctx, glue, job)
    got = _error(lambda: glue.start_job_run(JobName=job))
    assert got == _REFUSED, f"a second start under MaxConcurrentRuns 1 returned {got!r}, expected {_REFUSED!r}"

    glue.update_job(JobName=job, JobUpdate={**definition,
                                            "ExecutionProperty": {"MaxConcurrentRuns": 2}})
    stored = glue.get_job(JobName=job)["Job"].get("ExecutionProperty")
    assert stored == {"MaxConcurrentRuns": 2}, f"after UpdateJob the concurrency reads {stored!r}"

    second = _start_retrying_slot(ctx, glue, job)
    assert second not in (first, warm["Id"]), f"the second start returned an existing run id {second!r}"
    got = _error(lambda: glue.start_job_run(JobName=job))
    assert got == _REFUSED, f"a third start under MaxConcurrentRuns 2 returned {got!r}, expected {_REFUSED!r}"

    runs = {r["Id"]: r["JobRunState"] for r in glue.get_job_runs(JobName=job)["JobRuns"]}
    expected = set(discarded) | {warm["Id"], first, second}
    assert set(runs) == expected, (
        f"the refused starts must create no run beyond the warm-up's own role-propagation "
        f"retries: history holds {sorted(runs)}, expected {sorted(expected)}"
    )
    for run_id in discarded:
        assert runs[run_id] == "FAILED", (
            f"a warm-up run discarded for role propagation {run_id!r} ended {runs[run_id]!r}, expected 'FAILED'"
        )
    active = [runs[first], runs[second]]
    assert all(s not in _TERMINAL for s in active), (
        f"both admitted runs must be active when the third start is refused, states {active!r}"
    )

    stop = glue.batch_stop_job_run(JobName=job, JobRunIds=[first, second])
    stopped = sorted(s["JobRunId"] for s in stop.get("SuccessfulSubmissions") or [])
    assert stopped == sorted([first, second]), f"BatchStopJobRun accepted {len(stopped)} of 2 runs"
    for run_id in (first, second):
        end = _poll(lambda r=run_id: glue.get_job_run(JobName=job, RunId=r)["JobRun"]["JobRunState"],
                    lambda s: s in _TERMINAL, timeout_s=_JOB_RUN_DEADLINE_S, interval_s=5.0,
                    description="a stopped run reaches a terminal state")
        assert end == "STOPPED", f"a stopped run ended {end!r}, expected 'STOPPED'"


#: A run's start-to-terminal time plus a cold account's tail; declaring it lifts the check budget.
_JOB_RUN_DEADLINE_S = 900.0
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")
#: A finished run's concurrency slot stays occupied for about 30 s, and an UpdateJob reaches
#: StartJobRun's admission check within seconds; both waits are bounded by this.
_SLOT_DEADLINE_S = 120.0
#: The run-level refusal a not-yet-assumable role produces (see _run). Matched only to RETRY.
_ROLE_NOT_READY = "should be given assume role permissions"


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call succeeded where AWS refuses it")


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-gluecc-")
    # us-east-1 is named only because S3 refuses a LocationConstraint for that one region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx) -> str:
    """A Glue-trusted role of the check's own that may read the script bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gluecc-")
    arn = iam.create_role(RoleName=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
                          AssumeRolePolicyDocument=json.dumps({
                              "Version": "2012-10-17",
                              "Statement": [{"Effect": "Allow",
                                             "Principal": {"Service": "glue.amazonaws.com"},
                                             "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, name), "NoSuchEntity"))
    for policy in ("service-role/AWSGlueServiceRole", "AmazonS3FullAccess"):
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{policy}")
    return arn


def _delete_role(iam, name: str) -> None:
    for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
    iam.delete_role(RoleName=name)


def _register_run(ctx, glue, job: str, run_id: str) -> None:
    """Stop the run (a no-op for a finished one) and delete its log streams on cleanup."""
    ctx.on_cleanup(lambda: _delete_run_logs(ctx, run_id))
    ctx.on_cleanup(_teardown(lambda: glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id]),
                             "EntityNotFoundException"))


def _start_retrying_slot(ctx, glue, job: str) -> str:
    """StartJobRun, retrying only ConcurrentRunsExceededException inside _SLOT_DEADLINE_S."""
    deadline = time.monotonic() + _SLOT_DEADLINE_S
    while True:
        try:
            run_id = glue.start_job_run(JobName=job)["JobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" \
                    or time.monotonic() > deadline:
                raise
            time.sleep(5)
            continue
        _register_run(ctx, glue, job, run_id)
        return run_id


def _run(ctx, job: str, arguments: dict, discard_sink: list | None = None) -> dict:
    """Start one run and poll it to a terminal state. A role created seconds ago is not yet
    assumable by Glue and the run ends FAILED saying so; that run's id is appended to
    discard_sink (it still occupies a slot in the job's run history) and a fresh run started."""
    glue = ctx.client("glue")
    deadline = time.monotonic() + _JOB_RUN_DEADLINE_S
    while True:
        try:
            run_id = glue.start_job_run(JobName=job, Arguments=arguments)["JobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" \
                    or time.monotonic() > deadline:
                raise
            time.sleep(5)
            continue
        _register_run(ctx, glue, job, run_id)
        final = _poll(lambda r=run_id: glue.get_job_run(JobName=job, RunId=r)["JobRun"],
                      lambda r: r["JobRunState"] in _TERMINAL,
                      timeout_s=max(deadline - time.monotonic(), 60.0), interval_s=5.0,
                      description=f"run {run_id} reached a terminal state")
        if final["JobRunState"] == "FAILED" and _ROLE_NOT_READY in (final.get("ErrorMessage") or "") \
                and time.monotonic() < deadline:
            if discard_sink is not None:
                discard_sink.append(run_id)
            continue
        return final


def _delete_run_logs(ctx, run_id: str) -> None:
    """Delete this run's streams from the shared /aws-glue/* groups; the groups are not ours."""
    logs = ctx.client("logs")
    for group in logs.describe_log_groups(logGroupNamePrefix="/aws-glue/")["logGroups"]:
        gname = group["logGroupName"]
        for page in logs.get_paginator("describe_log_streams").paginate(
                logGroupName=gname, logStreamNamePrefix=run_id):
            for stream in page.get("logStreams") or []:
                _teardown(lambda g=gname, s=stream["logStreamName"]: logs.delete_log_stream(
                    logGroupName=g, logStreamName=s), "ResourceNotFoundException")()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
