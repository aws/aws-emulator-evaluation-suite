"""start-job-run-while-its-run-is-in-flight-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-run-while-its-run-is-in-flight-rejected"
GROUP = "recipe-jobs"
SERVICES = ["databrew"]

_RUN_WAIT_S = 600
_SETTLE_WAIT_S = 300
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMEOUT", "STOPPED")
_ROWS_IN = "station,reading\nnorth,12.5\nsouth,7.25\neast,3.0\n"
_ROWS_OUT = "station,reading\nNORTH,12.5\nSOUTH,7.25\nEAST,3.0\n"
_LABEL = {"sim2real": "behavioral"}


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
    """``(code, message)`` of the ClientError ``fn`` raises; an acceptance raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objects = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objects:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objects, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _run_ids(db, job: str) -> set[str]:
    pages = db.get_paginator("list_job_runs").paginate(Name=job)
    return {r["RunId"] for page in pages for r in page["JobRuns"]}


def _until_terminal(ctx, db, job: str, run_id: str, wait_s: float) -> dict:
    left = ctx.time_left()
    budget = wait_s if left is None else min(wait_s, max(left - 30.0, 0.0))
    deadline = time.monotonic() + budget
    while True:
        got = db.describe_job_run(Name=job, RunId=run_id)
        if got["State"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {got['State']!r} after {budget:.0f}s")
        time.sleep(2)


def _finish(ctx, db, job: str) -> None:
    """Stop every run of ``job`` still in flight and wait until each is terminal, before the
    role and bucket it uses go."""
    for run_id in sorted(_run_ids(db, job)):
        if db.describe_job_run(Name=job, RunId=run_id)["State"] not in _TERMINAL:
            try:
                db.stop_job_run(Name=job, RunId=run_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ConflictException":
                    raise
        _until_terminal(ctx, db, job, run_id, _SETTLE_WAIT_S)


def _make_job(db, **kwargs) -> None:
    """A new role is not usable by DataBrew at once and nothing reports when it is; retry."""
    pause = 2.0
    for attempt in range(10):
        try:
            db.create_recipe_job(**kwargs)
            return
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "")
            unready = "not a trusted entity" in text or "Access denied to s3:GetObject" in text
            if not unready or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)


def _start_once_released(db, job: str) -> str:
    """The job may still read as running a moment after its run is terminal; retry until free."""
    pause = 1.0
    for attempt in range(10):
        try:
            return db.start_job_run(Name=job)["RunId"]
        except ClientError as exc:
            busy = exc.response["Error"]["Code"] == "ConflictException"
            if not busy or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartJobRun is refused while the job's previous run is still in flight and records no run,
    and once that run SUCCEEDS the identical StartJobRun starts a second run that also succeeds.
    """
    db = ctx.client("databrew")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-dbc-")
    role = ctx.unique_name("sim2real-behav-dbc-role-")
    dataset = ctx.unique_name("sim2real-behav-dbc-ds-")
    recipe = ctx.unique_name("sim2real-behav-dbc-rc-")
    job = ctx.unique_name("sim2real-behav-dbc-job-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "databrew.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": "behavioral"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="readings-bucket",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:GetObject",
                                      "s3:PutObject", "s3:DeleteObject"],
                           "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
        }),
    )

    bucket_args = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": "behavioral"}]})
    s3.put_object(Bucket=bucket, Key="readings/in.csv", Body=_ROWS_IN.encode(),
                  ContentType="text/csv")

    db.create_dataset(
        Name=dataset, Format="CSV", Tags=_LABEL,
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "readings/in.csv"}},
    )
    ctx.on_cleanup(_teardown(lambda: db.delete_dataset(Name=dataset),
                             "ResourceNotFoundException"))
    db.create_recipe(
        Name=recipe, Tags=_LABEL,
        Steps=[{"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "station"}}}],
    )
    ctx.on_cleanup(_teardown(
        lambda: db.delete_recipe_version(Name=recipe, RecipeVersion="LATEST_WORKING"),
        "ResourceNotFoundException"))
    db.publish_recipe(Name=recipe)
    ctx.on_cleanup(_teardown(
        lambda: db.delete_recipe_version(Name=recipe, RecipeVersion="1.0"),
        "ResourceNotFoundException"))

    _make_job(
        db, Name=job, DatasetName=dataset, RoleArn=role_arn, Timeout=30, MaxRetries=0,
        MaxCapacity=2, LogSubscription="DISABLE", Tags=_LABEL,
        RecipeReference={"Name": recipe, "RecipeVersion": "1.0"},
        Outputs=[{"Format": "CSV", "Location": {"Bucket": bucket, "Key": "upper/"},
                  "Overwrite": True, "MaxOutputFiles": 1}],
    )
    ctx.on_cleanup(_teardown(lambda: db.delete_job(Name=job), "ResourceNotFoundException"))

    first = db.start_job_run(Name=job)["RunId"]
    ctx.on_cleanup(lambda: _finish(ctx, db, job))

    got = _refusal(lambda: db.start_job_run(Name=job))
    assert got == ("ConflictException", "Job is already running."), f"a second StartJobRun answered {got!r}"

    ids = _run_ids(db, job)
    assert ids == {first}, f"after the refusal the job lists {len(ids)} run(s), expected only one"

    done = _until_terminal(ctx, db, job, first, _RUN_WAIT_S)
    assert done["State"] == "SUCCEEDED", (
        f"the first run ended {done['State']!r}: {done.get('ErrorMessage')!r}"
    )

    second = _start_once_released(db, job)
    ctx.on_cleanup(lambda: _finish(ctx, db, job))
    assert second != first, "StartJobRun after the first run returned the first run's id again"
    again = _until_terminal(ctx, db, job, second, _RUN_WAIT_S)
    assert again["State"] == "SUCCEEDED", (
        f"the second run ended {again['State']!r}: {again.get('ErrorMessage')!r}"
    )

    ids = _run_ids(db, job)
    assert ids == {first, second}, f"the job lists {len(ids)} run(s), expected exactly two"
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="upper/")
    keys = sorted(o["Key"] for page in pages for o in page.get("Contents", []))
    assert len(keys) == 1, f"the job left {keys!r} under its output prefix, expected one part file"
    body = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read().decode()
    assert body == _ROWS_OUT, f"the job wrote {body!r}, expected {_ROWS_OUT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
