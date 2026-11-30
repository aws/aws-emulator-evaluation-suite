"""list-job-runs-multi-state-filter-groups-by-state."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-runs-multi-state-filter-groups-by-state"
GROUP = "pagination"
SERVICES = ["emr-serverless"]

# Application start, job runs and application stop each take minutes.
_BUDGET_S = 1200.0
_ENTRY = "empty_job.py"
_PROGRAM = "from pyspark.sql import SparkSession\n\nSparkSession.builder.appName('empty').getOrCreate().stop()\n"
_SPARK_CONF = " ".join(
    f"--conf {k}={v}"
    for k, v in (
        ("spark.driver.cores", "1"),
        ("spark.driver.memory", "2g"),
        ("spark.executor.cores", "1"),
        ("spark.executor.memory", "2g"),
        ("spark.executor.instances", "1"),
        ("spark.dynamicAllocation.enabled", "false"),
    )
)
_DONE = ("SUCCESS", "FAILED", "CANCELLED")
# ApplicationId and JobRunId share this documented pattern and length.
_ID = re.compile(r"[0-9a-z]{1,64}")


def _ignore_missing(fn, *codes: str):
    """A cleanup calling ``fn`` that treats only ``codes`` as already deleted; anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _wait(ctx, what: str, read, ok):
    """Read until ``ok(value)``, at most every 2 s, inside the check's remaining time."""
    limit = time.monotonic() + min(_BUDGET_S, ctx.time_left())
    seen = read()
    while not ok(seen):
        if time.monotonic() > limit:
            raise AssertionError(f"gave up waiting for {what}; last value {seen!r}")
        time.sleep(2)
        seen = read()
    return seen


def _program_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-emrs-grp-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def remove() -> None:
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_ignore_missing(remove, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_ENTRY, Body=_PROGRAM.encode())
    return bucket


def _job_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-emrs-grp-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "emr-serverless.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{_ENTRY}"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="program", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="program"), "NoSuchEntity"
    ))
    return arn


def _start(emrs, app_id: str, role_arn: str, bucket: str, token: str) -> str:
    """Submit the empty Spark program; a role created moments ago may not be assumable yet."""
    delay = 1.0
    for _ in range(8):
        try:
            run_id = emrs.start_job_run(
                applicationId=app_id,
                clientToken=token,
                executionRoleArn=role_arn,
                jobDriver={"sparkSubmit": {"entryPoint": f"s3://{bucket}/{_ENTRY}", "sparkSubmitParameters": _SPARK_CONF}},
                tags={"sim2real": CHECK},
            )["jobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            last = exc
        else:
            assert isinstance(run_id, str) and _ID.fullmatch(run_id), (
                f"StartJobRun returned a jobRunId of {len(str(run_id))} chars outside [0-9a-z]{{1,64}}"
            )
            return run_id
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"StartJobRun still refused after the role had time to propagate: {last!r}")


def _listing(emrs, app_id: str, **filters) -> list[tuple[str, str]]:
    """Every (id, state) ListJobRuns returns, following nextToken to the end."""
    out: list[tuple[str, str]] = []
    for page in emrs.get_paginator("list_job_runs").paginate(applicationId=app_id, **filters):
        out.extend((r["id"], r["state"]) for r in page["jobRuns"])
    return out


def _app_state(emrs, app_id: str) -> str:
    return emrs.get_application(applicationId=app_id)["application"]["state"]


def _retire(ctx, emrs, app_id: str, runs: list[str]) -> None:
    """Let every run end, stop the application, delete it and wait for TERMINATED."""
    if _app_state(emrs, app_id) == "TERMINATED":
        return
    for run_id in runs:
        _wait(
            ctx, f"run {run_id} to end",
            lambda r=run_id: emrs.get_job_run(applicationId=app_id, jobRunId=r)["jobRun"]["state"],
            lambda s: s in _DONE,
        )
    if _app_state(emrs, app_id) in ("STARTING", "STARTED"):
        emrs.stop_application(applicationId=app_id)
    _wait(ctx, "the application to stop", lambda: _app_state(emrs, app_id), lambda s: s in ("CREATED", "STOPPED"))
    emrs.delete_application(applicationId=app_id)
    _wait(ctx, "the application to terminate", lambda: _app_state(emrs, app_id), lambda s: s == "TERMINATED")


@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListJobRuns filter naming two states returns the runs grouped by state, with one state
    change between the block of successes and the cancelled run, and one-run pages concatenate to
    the single-page listing.

    Reference: https://docs.aws.amazon.com/emr-serverless/latest/APIReference/API_ListJobRuns.html
    """
    emrs = ctx.client("emr-serverless")
    bucket = _program_bucket(ctx)
    role_arn = _job_role(ctx, bucket)

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-emrs-grp-"),
        releaseLabel="emr-7.9.0",
        type="SPARK",
        clientToken=ctx.unique_name("app"),
        autoStartConfiguration={"enabled": True},
        autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 1},
        maximumCapacity={"cpu": "4 vCPU", "memory": "16 GB"},
        tags={"sim2real": CHECK},
    )["applicationId"]
    runs: list[str] = []
    ctx.on_cleanup(_ignore_missing(lambda: _retire(ctx, emrs, app_id, list(runs)), "ResourceNotFoundException"))
    assert isinstance(app_id, str) and _ID.fullmatch(app_id), (
        f"CreateApplication returned an applicationId of {len(str(app_id))} chars outside [0-9a-z]{{1,64}}"
    )
    _wait(ctx, "the application to be created", lambda: _app_state(emrs, app_id), lambda s: s == "CREATED")

    # Submitted in this order, so a listing by creation time alone interleaves the two states.
    for label in ("early", "middle", "late"):
        run_id = _start(emrs, app_id, role_arn, bucket, ctx.unique_name(label))
        runs.append(run_id)
        _wait(
            ctx, f"run {run_id} in ListJobRuns",
            lambda: {i for i, _ in _listing(emrs, app_id)}, lambda ids, r=run_id: r in ids,
        )
    early, middle, late = runs
    emrs.cancel_job_run(applicationId=app_id, jobRunId=middle)

    final = {
        r: _wait(
            ctx, f"run {r} to end",
            lambda r=r: emrs.get_job_run(applicationId=app_id, jobRunId=r)["jobRun"]["state"],
            lambda s: s in _DONE,
        )
        for r in runs
    }
    assert final == {early: "SUCCESS", middle: "CANCELLED", late: "SUCCESS"}, (
        f"terminal states were {[final[r] for r in runs]!r}, expected SUCCESS, CANCELLED, SUCCESS"
    )

    both = _listing(emrs, app_id, states=["SUCCESS", "CANCELLED"])
    assert sorted(i for i, _ in both) == sorted(runs), f"the two-state filter listed {both!r}"
    order = [s for _, s in both]
    changes = sum(1 for a, b in zip(order, order[1:]) if a != b)
    assert changes == 1, f"the two-state filter returned states in the order {order!r}, not grouped by state"

    paged = _listing(emrs, app_id, states=["SUCCESS", "CANCELLED"], PaginationConfig={"PageSize": 1})
    assert paged == both, f"one run per page listed {paged!r}, a single page listed {both!r}"

    only_cancelled = _listing(emrs, app_id, states=["CANCELLED"])
    assert only_cancelled == [(middle, "CANCELLED")], f"states=[CANCELLED] listed {only_cancelled!r}"

    _retire(ctx, emrs, app_id, runs)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
