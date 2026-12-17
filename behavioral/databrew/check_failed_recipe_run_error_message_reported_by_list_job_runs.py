"""failed-recipe-run-error-message-reported-by-list-job-runs."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failed-recipe-run-error-message-reported-by-list-job-runs"
GROUP = "job-runs"
SERVICES = ["databrew"]

_RUN_BUDGET_S = 600
_SOURCE_KEY = "source/readings.csv"
_READINGS = "station,celsius\nnorth,4\nsouth,19\neast,11\n"
_MISSING = "humidity"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {got!r}")


def _drain_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _data_role(ctx, iam, bucket):
    """A DataBrew service role whose inline policy reaches only this check's bucket."""
    role = ctx.unique_name("sim2real-behav-dbr-fail-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Principal": {"Service": "databrew.amazonaws.com"},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": f"arn:aws:s3:::{bucket}",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="own-bucket", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="own-bucket"), "NoSuchEntity"
        )
    )
    return arn


def _while_role_settles(fn):
    """A new role is not yet assumable by the service; retry its first use a bounded number of times."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "").lower()
            if attempt == 9 or "role" not in text:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _remove_recipe(db, name):
    published = [
        r["RecipeVersion"]
        for page in db.get_paginator("list_recipe_versions").paginate(Name=name)
        for r in page.get("Recipes", [])
    ]
    for version in published:
        db.delete_recipe_version(Name=name, RecipeVersion=version)
    db.delete_recipe_version(Name=name, RecipeVersion="LATEST_WORKING")


def _finished(ctx, db, job, run_id):
    left = ctx.time_left()
    cap = _RUN_BUDGET_S if left is None else max(5.0, min(_RUN_BUDGET_S, left - 60))
    deadline = time.monotonic() + cap
    while True:
        run = db.describe_job_run(Name=job, RunId=run_id)
        if run["State"] in ("SUCCEEDED", "FAILED", "TIMEOUT", "STOPPED"):
            return run
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {run['State']!r} after {cap:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A recipe run whose step names a column the dataset lacks ends FAILED, and ListJobRuns reports
    that run with the same ErrorMessage DescribeJobRun gives; once the job is deleted ListJobRuns
    is refused with ResourceNotFoundException.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    db = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-behav-dbr-fail-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_READINGS.encode())
    role_arn = _data_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-behav-dbr-fail-ds-")
    db.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": _SOURCE_KEY}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: db.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    recipe = ctx.unique_name("sim2real-behav-dbr-fail-rc-")
    db.create_recipe(
        Name=recipe,
        Steps=[{"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": _MISSING}}}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _remove_recipe(db, recipe), "ResourceNotFoundException"))
    db.publish_recipe(Name=recipe)

    job = ctx.unique_name("sim2real-behav-dbr-fail-job-")
    _while_role_settles(
        lambda: db.create_recipe_job(
            Name=job,
            DatasetName=dataset,
            RoleArn=role_arn,
            RecipeReference={"Name": recipe, "RecipeVersion": "1.0"},
            Outputs=[{"Format": "CSV", "Location": {"Bucket": bucket, "Key": "result/"}}],
            LogSubscription="DISABLE",
            MaxCapacity=2,
            MaxRetries=0,
            Timeout=20,
            Tags={"sim2real": CHECK},
        )
    )
    ctx.on_cleanup(_teardown(lambda: db.delete_job(Name=job), "ResourceNotFoundException"))

    run_id = db.start_job_run(Name=job)["RunId"]
    assert isinstance(run_id, str) and 1 <= len(run_id) <= 255, (
        f"StartJobRun answered RunId {run_id!r}, not a 1-255 character string"
    )
    described = _finished(ctx, db, job, run_id)
    assert described["State"] == "FAILED", (
        f"a run over a missing column ended {described['State']!r}: {described.get('ErrorMessage')!r}"
    )
    reason = described.get("ErrorMessage")
    assert isinstance(reason, str) and _MISSING in reason, (
        f"DescribeJobRun's ErrorMessage does not name the missing column: {reason!r}"
    )

    listed = [
        r
        for page in db.get_paginator("list_job_runs").paginate(Name=job)
        for r in page.get("JobRuns", [])
    ]
    assert [r.get("RunId") for r in listed] == [run_id], (
        f"ListJobRuns listed runs {[r.get('RunId') for r in listed]!r}, expected only this run"
    )
    entry = listed[0]
    assert entry.get("State") == "FAILED", f"ListJobRuns reports the run as {entry.get('State')!r}"
    assert entry.get("ErrorMessage") == reason, (
        f"ListJobRuns ErrorMessage {entry.get('ErrorMessage')!r} differs from DescribeJobRun's {reason!r}"
    )
    assert entry.get("RecipeReference") == {"Name": recipe, "RecipeVersion": "1.0"}, (
        f"ListJobRuns reports recipe {entry.get('RecipeReference')!r}"
    )

    db.delete_job(Name=job)
    code, message = _error(lambda: db.list_job_runs(Name=job))
    assert (code, message) == ("ResourceNotFoundException", f"The job {job} wasn't found."), (
        f"ListJobRuns on the deleted job answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
