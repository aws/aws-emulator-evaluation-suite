"""update-recipe-job-outputs-redirect-next-run."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-recipe-job-outputs-redirect-next-run"
GROUP = "recipe-jobs"
SERVICES = ["databrew"]

_RUN_BUDGET_S = 600
_SOURCE_KEY = "landing/ports.csv"
_PORTS = "port,berths\nrotterdam,12\nvalencia,7\nhamburg,9\n"
_FIRST = "csv-out/"
_SECOND = "json-out/"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
    role = ctx.unique_name("sim2real-behav-dbr-upd-")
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


def _objects(s3, bucket, prefix):
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents", []) if o["Size"] > 0)
    return sorted(keys)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateRecipeJob replaces a recipe job's outputs: DescribeJob shows the new JSON output, and
    the next run writes the transformed rows as JSON under the new prefix and nothing under the old.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    db = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-behav-dbr-upd-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_PORTS.encode())
    role_arn = _data_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-behav-dbr-upd-ds-")
    db.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": _SOURCE_KEY}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: db.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    recipe = ctx.unique_name("sim2real-behav-dbr-upd-rc-")
    db.create_recipe(
        Name=recipe,
        Steps=[{"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "port"}}}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _remove_recipe(db, recipe), "ResourceNotFoundException"))
    db.publish_recipe(Name=recipe)

    job = ctx.unique_name("sim2real-behav-dbr-upd-job-")
    _while_role_settles(
        lambda: db.create_recipe_job(
            Name=job,
            DatasetName=dataset,
            RoleArn=role_arn,
            RecipeReference={"Name": recipe, "RecipeVersion": "1.0"},
            Outputs=[{"Format": "CSV", "Location": {"Bucket": bucket, "Key": _FIRST}}],
            LogSubscription="DISABLE",
            MaxCapacity=2,
            MaxRetries=0,
            Timeout=20,
            Tags={"sim2real": CHECK},
        )
    )
    ctx.on_cleanup(_teardown(lambda: db.delete_job(Name=job), "ResourceNotFoundException"))

    replaced = [
        {
            "Format": "JSON",
            "Location": {"Bucket": bucket, "Key": _SECOND},
            "MaxOutputFiles": 1,
            "Overwrite": True,
        }
    ]
    answer = db.update_recipe_job(Name=job, RoleArn=role_arn, Outputs=replaced, LogSubscription="DISABLE")
    assert answer.get("Name") == job, f"UpdateRecipeJob answered name {answer.get('Name')!r}"

    stored = db.describe_job(Name=job)
    outputs = stored.get("Outputs") or []
    assert [(o.get("Format"), o["Location"]["Key"]) for o in outputs] == [("JSON", _SECOND)], (
        f"DescribeJob reports outputs {outputs!r} after the update"
    )
    assert stored.get("RecipeReference") == {"Name": recipe, "RecipeVersion": "1.0"}, (
        f"the update changed the recipe reference to {stored.get('RecipeReference')!r}"
    )

    run_id = db.start_job_run(Name=job)["RunId"]
    assert isinstance(run_id, str) and 1 <= len(run_id) <= 255, (
        f"StartJobRun answered RunId {run_id!r}, not a 1-255 character string"
    )
    done = _finished(ctx, db, job, run_id)
    assert done["State"] == "SUCCEEDED", (
        f"the run ended {done['State']!r}: {done.get('ErrorMessage')!r}"
    )

    written = _objects(s3, bucket, _SECOND)
    assert len(written) == 1, f"expected one JSON object under {_SECOND!r}, found {written!r}"
    body = s3.get_object(Bucket=bucket, Key=written[0])["Body"].read().decode()
    rows = [json.loads(line) for line in body.splitlines() if line.strip()]
    got = sorted((r.get("port"), str(r.get("berths"))) for r in rows)
    assert got == [("HAMBURG", "9"), ("ROTTERDAM", "12"), ("VALENCIA", "7")], (
        f"the JSON output holds rows {rows!r}"
    )

    stale = _objects(s3, bucket, _FIRST)
    assert stale == [], f"the run still wrote under the replaced prefix {_FIRST!r}: {stale!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
