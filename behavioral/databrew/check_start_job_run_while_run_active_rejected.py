"""start-job-run-while-run-active-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-run-while-run-active-rejected"
GROUP = "job-runs"
SERVICES = ["databrew"]

_SOURCE_ROWS = "sku,qty\nA-1,3\nB-2,7\n"
_TERMINAL = ("STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT")
_RUN_WAIT_S = 600
_ROLE_WAIT_S = 120
_RELEASE_WAIT_S = 420
# JobRunId as the DataBrew model bounds it: 1 to 255 characters.
_RUN_ID = re.compile(r"\S{1,255}")


def _run_id(started):
    """The RunId a StartJobRun answer carries, checked against its modelled shape."""
    run_id = started.get("RunId")
    assert isinstance(run_id, str) and _RUN_ID.fullmatch(run_id), (
        f"StartJobRun returned a RunId of type {type(run_id).__name__} outside the modelled shape"
    )
    return run_id


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; an acceptance raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(undo, *missing):
    """A cleanup that runs ``undo`` and treats only the ``missing`` codes as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _budget_s(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30))


def _settle_run(ctx, db, job, run_id, cap_s=_RUN_WAIT_S):
    """The run's description once it reaches a terminal state, polled within the check's budget."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    pause = 1.0
    while True:
        run = db.describe_job_run(Name=job, RunId=run_id)
        if run["State"] in _TERMINAL:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(f"run of {job} still {run['State']!r} when the wait ran out")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _halt_run(ctx, db, job, run_id):
    """Stop a run if it is still active, then wait until it is terminal."""
    if db.describe_job_run(Name=job, RunId=run_id)["State"] not in _TERMINAL:
        try:
            db.stop_job_run(Name=job, RunId=run_id)
        except ClientError as exc:
            # The run may have finished between the read and the stop.
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
    _settle_run(ctx, db, job, run_id, cap_s=240)


def _start_once_free(ctx, db, job, cap_s=_RELEASE_WAIT_S):
    """StartJobRun, waiting (bounded) while the job still holds the stopped run's slot."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    for attempt in range(10):
        try:
            return _run_id(db.start_job_run(Name=job))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise AssertionError(f"{job} still refuses a start after its only run stopped: {exc}")
            time.sleep(min(2**attempt, 60))
    return None


def _with_role_settling(ctx, call):
    """Retry ``call`` while DataBrew reports the new role cannot be assumed yet (bounded)."""
    deadline = time.monotonic() + _budget_s(ctx, _ROLE_WAIT_S)
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 20))


def _make_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-dbjr-")
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def drain_and_remove():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            keys = [{"Key": o["Key"], "VersionId": o["VersionId"]} for o in page.get("Versions", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_gone(drain_and_remove, "NoSuchBucket"))
    return name


def _make_role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-dbjr-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "databrew.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetObject",
                    "s3:PutObject",
                    "s3:DeleteObject",
                    "s3:ListBucket",
                    "s3:GetBucketLocation",
                ],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _gone(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"),
            "NoSuchEntity",
        )
    )
    return role["Arn"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A job with a run still active refuses a second StartJobRun with ConflictException, records
    no second run, and accepts the identical StartJobRun once the first run has ended.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    db = ctx.client("databrew")

    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="src/stock.csv", Body=_SOURCE_ROWS.encode())
    role_arn = _make_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-dbjr-ds-")
    db.create_dataset(
        Name=dataset,
        Format="CSV",
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "src/stock.csv"}},
    )
    ctx.on_cleanup(_gone(lambda: db.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    recipe = ctx.unique_name("sim2real-dbjr-rc-")
    db.create_recipe(
        Name=recipe,
        Steps=[{"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "sku"}}}],
    )
    ctx.on_cleanup(
        _gone(
            lambda: db.delete_recipe_version(Name=recipe, RecipeVersion="LATEST_WORKING"),
            "ResourceNotFoundException",
        )
    )
    db.publish_recipe(Name=recipe)
    ctx.on_cleanup(
        _gone(
            lambda: db.delete_recipe_version(Name=recipe, RecipeVersion="1.0"),
            "ResourceNotFoundException",
        )
    )

    job = ctx.unique_name("sim2real-dbjr-job-")
    _with_role_settling(
        ctx,
        lambda: db.create_recipe_job(
            Name=job,
            DatasetName=dataset,
            RoleArn=role_arn,
            LogSubscription="DISABLE",
            MaxRetries=0,
            Timeout=20,
            RecipeReference={"Name": recipe, "RecipeVersion": "1.0"},
            Outputs=[{"Format": "CSV", "Location": {"Bucket": bucket, "Key": "dst/"}, "Overwrite": True}],
        ),
    )
    ctx.on_cleanup(_gone(lambda: db.delete_job(Name=job), "ResourceNotFoundException"))

    first = _run_id(_with_role_settling(ctx, lambda: db.start_job_run(Name=job)))
    ctx.on_cleanup(lambda: _halt_run(ctx, db, job, first))

    got = _refusal(lambda: db.start_job_run(Name=job))
    assert got == ("ConflictException", "Job is already running."), (
        f"a second StartJobRun on a job with an active run answered {got!r}"
    )

    runs = [r["RunId"] for p in db.get_paginator("list_job_runs").paginate(Name=job) for r in p["JobRuns"]]
    assert runs == [first], f"after the refused start the job lists runs {runs!r}, expected only the first"

    try:
        db.stop_job_run(Name=job, RunId=first)
    except ClientError as exc:
        # The run may have ended on its own after the refused start; any terminal state frees the job.
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
    _settle_run(ctx, db, job, first)

    second = _start_once_free(ctx, db, job)
    ctx.on_cleanup(lambda: _halt_run(ctx, db, job, second))
    assert second != first, "the restart reused the first run's id"
    listed = {r["RunId"] for p in db.get_paginator("list_job_runs").paginate(Name=job) for r in p["JobRuns"]}
    assert listed == {first, second}, f"after the restart the job lists {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
