"""glue-get-job-runs-lists-newest-first-and-error-message-only-on-failed."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "glue-get-job-runs-lists-newest-first-and-error-message-only-on-failed"
GROUP = "glue-job-run-history"
SERVICES = ["glue", "iam", "s3"]

#: A Python shell script whose outcome is chosen by an argument, so one job yields a FAILED and a
#: SUCCEEDED run in a known order without any catalog in the way.
_PS_SCRIPT = (
    "import sys\n"
    "from awsglue.utils import getResolvedOptions\n"
    "args = getResolvedOptions(sys.argv, ['outcome'])\n"
    "if args['outcome'] != 'ok':\n"
    "    raise SystemExit('deliberate failure: ' + args['outcome'])\n"
    "print('ok')\n"
)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two runs of one job — the first FAILED (argument override), the second SUCCEEDED (defaults) —
    are listed newest first; MaxResults=1 returns only the newest with a NextToken; ErrorMessage is
    present on the FAILED run only; the per-run Arguments override is recorded on that run only.
    """
    glue = ctx.client("glue")
    bucket = _bucket(ctx)
    ctx.client("s3").put_object(Bucket=bucket, Key="scripts/ps.py", Body=_PS_SCRIPT.encode())
    role = _role(ctx, trust_service="glue.amazonaws.com",
                 managed=("service-role/AWSGlueServiceRole", "AmazonS3FullAccess"))
    job = ctx.unique_name("sim2real-gluelf-")
    glue.create_job(Name=job, Role=role, MaxCapacity=0.0625, Timeout=5, MaxRetries=0,
                    Command={"Name": "pythonshell", "PythonVersion": "3.9",
                             "ScriptLocation": f"s3://{bucket}/scripts/ps.py"},
                    DefaultArguments={"--outcome": "ok"}, Tags={"sim2real": "true"})
    ctx.on_cleanup(lambda: glue.delete_job(JobName=job))

    first = _run(ctx, job, {"--outcome": "boom"})
    assert first["JobRunState"] == "FAILED", f"the first run ended {first['JobRunState']!r}"
    second = _run(ctx, job)
    assert second["JobRunState"] == "SUCCEEDED", (
        f"the second run ended {second['JobRunState']!r}: {second.get('ErrorMessage')!r}")

    # _run may have discarded an earlier run that failed only because the fresh role was not yet
    # assumable, so the history can be longer than two: assert the head and the ordering.
    runs = glue.get_job_runs(JobName=job)["JobRuns"]
    assert [r["Id"] for r in runs[:2]] == [second["Id"], first["Id"]], (
        f"runs must be listed newest first: {[(r['Id'], r['JobRunState']) for r in runs]!r}")
    started = [r["StartedOn"] for r in runs]
    assert started == sorted(started, reverse=True), f"StartedOn is not descending: {started!r}"
    page = glue.get_job_runs(JobName=job, MaxResults=1)
    assert [r["Id"] for r in page["JobRuns"]] == [second["Id"]], (
        f"MaxResults=1 must return only the newest run, got {[r['Id'] for r in page['JobRuns']]!r}")
    assert page.get("NextToken"), "a page that holds one of two runs must carry a NextToken"
    rest = glue.get_job_runs(JobName=job, MaxResults=1, NextToken=page["NextToken"])["JobRuns"]
    assert [r["Id"] for r in rest] == [first["Id"]], (
        f"the next page must hold the older run, got {[r['Id'] for r in rest]!r}")

    by_id = {r["Id"]: r for r in runs}
    assert by_id[first["Id"]].get("ErrorMessage"), (
        f"the FAILED run must carry an ErrorMessage: {by_id[first['Id']]!r}")
    assert "ErrorMessage" not in by_id[second["Id"]], (
        f"the SUCCEEDED run carries no ErrorMessage, got {by_id[second['Id']].get('ErrorMessage')!r}")
    assert by_id[first["Id"]].get("Arguments") == {"--outcome": "boom"}, (
        f"the override must be recorded on its run: {by_id[first['Id']].get('Arguments')!r}")
    assert "Arguments" not in by_id[second["Id"]], (
        f"a run started without overrides records none, got {by_id[second['Id']].get('Arguments')!r}")


# ===== helpers =====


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
    name = ctx.unique_name("sim2real-gluelf-")
    # us-east-1 is named only because S3 refuses a LocationConstraint for that one region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _role(ctx, *, trust_service: str | None, managed: tuple = (), inline: list | None = None) -> str:
    """A role trusted by `trust_service`, or by this account when None (so the check can assume it).
    One cleanup undoes everything attached to it, registered before the first attach."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gluelf-")
    principal = ({"Service": trust_service} if trust_service
                 else {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": principal,
                                                "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{policy}")
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": inline}))
    return arn


def _delete_role(ctx, name: str) -> None:
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    try:
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


#: A Glue 4.0 Spark run on 2 x G.1X measured 40-60 s start to terminal state; the deadline is sized
#: for a cold account's tail, and declaring it here lifts the suite's per-check budget.
_JOB_RUN_DEADLINE_S = 900.0
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")


def _run(ctx, job: str, arguments: dict | None = None) -> dict:
    """Start one run and poll it to a terminal state, absorbing the two refusals propagation causes:

    - the concurrency slot of a run that just finished stays occupied for ~30 s (measured), so
      StartJobRun's ConcurrentRunsExceededException is retried;
    - a role created seconds ago is not yet assumable by Glue, and the run ends FAILED with an
      ErrorMessage saying the role "should be given assume role permissions" (measured on the first
      run after create_role, then gone). That FAILED shares its observable with every fault this
      suite asserts, so it is a barrier, not an optimisation: such a run is discarded and re-run.

    Nothing else is retried, inside one bounded deadline."""
    from botocore.exceptions import ClientError

    glue = ctx.client("glue")
    kwargs = {"JobName": job}
    if arguments:
        kwargs["Arguments"] = arguments
    deadline = time.monotonic() + _JOB_RUN_DEADLINE_S
    while True:
        try:
            run_id = glue.start_job_run(**kwargs)["JobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" \
                    or time.monotonic() > deadline:
                raise
            time.sleep(5)
            continue
        ctx.on_cleanup(lambda r=run_id: _delete_run_logs(ctx, r))
        final = _poll(lambda r=run_id: glue.get_job_run(JobName=job, RunId=r)["JobRun"],
                      lambda r: r["JobRunState"] in _TERMINAL,
                      timeout_s=max(deadline - time.monotonic(), 60.0), interval_s=5.0,
                      description=f"run {run_id} of {job} reached a terminal state")
        if final["JobRunState"] == "FAILED" and _ROLE_NOT_READY in (final.get("ErrorMessage") or "") \
                and time.monotonic() < deadline:
            continue
        return final


#: The run-level refusal a not-yet-assumable role produces (see _run). Matched only to RETRY.
_ROLE_NOT_READY = "should be given assume role permissions"


def _delete_run_logs(ctx, run_id: str) -> None:
    """Glue writes each run's streams, named after the run id, into account-shared /aws-glue/*
    groups. Delete this run's streams only; the shared groups are not this check's to delete."""
    from botocore.exceptions import ClientError

    logs = ctx.client("logs")
    try:
        for group in logs.describe_log_groups(logGroupNamePrefix="/aws-glue/")["logGroups"]:
            gname = group["logGroupName"]
            for page in logs.get_paginator("describe_log_streams").paginate(
                    logGroupName=gname, logStreamNamePrefix=run_id):
                for stream in page.get("logStreams") or []:
                    logs.delete_log_stream(logGroupName=gname,
                                           logStreamName=stream["logStreamName"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
