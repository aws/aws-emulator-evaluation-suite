"""recipe-job-run-past-its-timeout-ends-in-timeout-state."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recipe-job-run-past-its-timeout-ends-in-timeout-state"
GROUP = "recipe-jobs"
SERVICES = ["databrew"]

_RUN_WAIT_S = 900
_SETTLE_WAIT_S = 300
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMEOUT", "STOPPED")
_SOURCE = "sku,colour,stock\nk-1,teal,4\nk-2,amber,0\nk-3,plum,9\n"
_EXPECTED = "sku,colour,stock\nk-1,TEAL,4\nk-2,AMBER,0\nk-3,PLUM,9\n"
_TAG = {"sim2real": "behavioral"}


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


def _bucket_policy(bucket: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:GetObject",
                       "s3:PutObject", "s3:DeleteObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    })


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _create_job_once_role_is_trusted(db, **kwargs) -> None:
    """IAM reports no moment a new role becomes usable by DataBrew; retry its first use."""
    delay = 2.0
    for attempt in range(10):
        try:
            db.create_recipe_job(**kwargs)
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            propagating = "not a trusted entity" in msg or "Access denied to s3:GetObject" in msg
            if not propagating or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


def _wait_terminal(ctx, db, job: str, run_id: str, wait_s: float) -> dict:
    left = ctx.time_left()
    budget = wait_s if left is None else min(wait_s, max(left - 30.0, 0.0))
    deadline = time.monotonic() + budget
    while True:
        got = db.describe_job_run(Name=job, RunId=run_id)
        if got["State"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"run of {job} still {got['State']!r} after {budget:.0f}s; expected a terminal state"
            )
        time.sleep(2)


def _settle(ctx, db, job: str, run_id: str) -> None:
    """Stop a run still in flight, then wait until it is terminal before its role and bucket go."""
    state = db.describe_job_run(Name=job, RunId=run_id)["State"]
    if state not in _TERMINAL:
        try:
            db.stop_job_run(Name=job, RunId=run_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
    _wait_terminal(ctx, db, job, run_id, _SETTLE_WAIT_S)


# timing:real-time — workflow: 60 s https://docs.aws.amazon.com/databrew/latest/APIReference/API_CreateRecipeJob.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A recipe job run that outlasts its one-minute Timeout ends in TIMEOUT, no sooner than a minute
    (less 2 s of timestamp rounding) after it started, while an identical job given room to finish
    SUCCEEDS with the transformed rows.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_CreateRecipeJob.html
    """
    db = ctx.client("databrew")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-dbt-")
    role = ctx.unique_name("sim2real-behav-dbt-role-")
    dataset = ctx.unique_name("sim2real-behav-dbt-ds-")
    recipe = ctx.unique_name("sim2real-behav-dbt-rc-")
    timed_job = ctx.unique_name("sim2real-behav-dbt-short-")
    roomy_job = ctx.unique_name("sim2real-behav-dbt-roomy-")

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    })
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": "behavioral"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="dataset-bucket",
                        PolicyDocument=_bucket_policy(bucket))

    create_args = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real",
                                                              "Value": "behavioral"}]})
    s3.put_object(Bucket=bucket, Key="input/stock.csv", Body=_SOURCE.encode(),
                  ContentType="text/csv")

    db.create_dataset(
        Name=dataset, Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "input/stock.csv"}}, Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda: db.delete_dataset(Name=dataset),
                             "ResourceNotFoundException"))

    db.create_recipe(
        Name=recipe, Tags=_TAG,
        Steps=[{"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "colour"}}}],
    )
    ctx.on_cleanup(_teardown(
        lambda: db.delete_recipe_version(Name=recipe, RecipeVersion="LATEST_WORKING"),
        "ResourceNotFoundException"))
    db.publish_recipe(Name=recipe, Description="upper-case colour")
    ctx.on_cleanup(_teardown(
        lambda: db.delete_recipe_version(Name=recipe, RecipeVersion="1.0"),
        "ResourceNotFoundException"))

    runs = {}
    for job, minutes, prefix in ((timed_job, 1, "short/"), (roomy_job, 30, "roomy/")):
        _create_job_once_role_is_trusted(
            db, Name=job, DatasetName=dataset, RoleArn=role_arn, Timeout=minutes,
            MaxRetries=0, MaxCapacity=2, LogSubscription="DISABLE", Tags=_TAG,
            RecipeReference={"Name": recipe, "RecipeVersion": "1.0"},
            Outputs=[{"Format": "CSV", "Location": {"Bucket": bucket, "Key": prefix},
                      "Overwrite": True, "MaxOutputFiles": 1}],
        )
        ctx.on_cleanup(_teardown(lambda j=job: db.delete_job(Name=j),
                                 "ResourceNotFoundException"))
        described = db.describe_job(Name=job)
        assert described["Timeout"] == minutes, (
            f"DescribeJob reports Timeout {described.get('Timeout')!r}, expected {minutes}"
        )

    for job in (timed_job, roomy_job):
        run_id = db.start_job_run(Name=job)["RunId"]
        ctx.on_cleanup(lambda j=job, r=run_id: _settle(ctx, db, j, r))
        runs[job] = run_id

    roomy = _wait_terminal(ctx, db, roomy_job, runs[roomy_job], _RUN_WAIT_S)
    timed = _wait_terminal(ctx, db, timed_job, runs[timed_job], _RUN_WAIT_S)

    assert roomy["State"] == "SUCCEEDED", (
        f"the job with a 30-minute Timeout ended {roomy['State']!r}: "
        f"{roomy.get('ErrorMessage')!r}"
    )
    roomy_keys = _keys_under(s3, bucket, "roomy/")
    assert len(roomy_keys) == 1, f"the finished job wrote {roomy_keys!r}, expected one part file"
    body = s3.get_object(Bucket=bucket, Key=roomy_keys[0])["Body"].read().decode()
    assert body == _EXPECTED, f"the finished job wrote {body!r}, expected {_EXPECTED!r}"

    assert timed["State"] == "TIMEOUT", (
        f"the job with a 1-minute Timeout ended {timed['State']!r}, expected 'TIMEOUT'"
    )
    # elapsed-bound: a run may not reach TIMEOUT before its 60 s Timeout has elapsed; 2 s allows
    # for the rounding of StartedOn and CompletedOn
    ran_s = (timed["CompletedOn"] - timed["StartedOn"]).total_seconds()
    assert ran_s >= 58, (
        f"the run reached TIMEOUT {ran_s:.1f}s after it started, before 60 s less 2 s of "
        f"timestamp rounding"
    )

    listed = [r for page in db.get_paginator("list_job_runs").paginate(Name=timed_job)
              for r in page["JobRuns"]]
    states = {r["RunId"]: r["State"] for r in listed}
    assert states == {runs[timed_job]: "TIMEOUT"}, (
        f"ListJobRuns for the timed-out job holds {len(states)} run(s) in states "
        f"{sorted(states.values())!r}; expected its one run in TIMEOUT"
    )



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
