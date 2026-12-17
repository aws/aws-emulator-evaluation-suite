"""update-recipe-job-to-sse-kms-seals-the-next-run-output-under-its-key."""
from __future__ import annotations

import csv
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-recipe-job-to-sse-kms-seals-the-next-run-output-under-its-key"
GROUP = "job-encryption"
SERVICES = ["databrew", "kms"]

_RUN_WAIT_S = 900
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMEOUT", "STOPPED")

_SOURCE = "id,city\n1,lisbon\n2,quito\n3,oslo\n"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A recipe job created with SSE-S3 and switched to SSE-KMS by UpdateRecipeJob writes its run's
    output under that KMS key, and the transformed rows read back through it.

    Reference: https://docs.aws.amazon.com/databrew/latest/dg/encryption-at-rest.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    brew = ctx.client("databrew")

    key_arn = _own_key(ctx, kms)
    bucket = _own_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="in/cities.csv", Body=_SOURCE.encode())
    role_arn = _job_role(ctx, iam, bucket, key_arn)

    dataset = ctx.unique_name("sim2real-xsvc-brew-ds-")
    brew.create_dataset(
        Name=dataset, Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "in/cities.csv"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone(lambda: brew.delete_dataset(Name=dataset), "ResourceNotFoundException"))
    recipe = ctx.unique_name("sim2real-xsvc-brew-rc-")
    brew.create_recipe(
        Name=recipe, Tags={"sim2real": CHECK},
        Steps=[{"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "city"}}}],
    )
    ctx.on_cleanup(lambda: _drop_recipe(brew, recipe))
    brew.publish_recipe(Name=recipe)

    job = ctx.unique_name("sim2real-xsvc-brew-rj-")
    shared = {
        "RoleArn": role_arn, "LogSubscription": "DISABLE", "Timeout": 30,
        "Outputs": [{"Format": "CSV", "Location": {"Bucket": bucket, "Key": "out/"},
                     "Overwrite": True, "MaxOutputFiles": 1}],
    }
    _settled(lambda: brew.create_recipe_job(
        Name=job, DatasetName=dataset, EncryptionMode="SSE-S3", Tags={"sim2real": CHECK},
        RecipeReference={"Name": recipe, "RecipeVersion": "1.0"}, **shared))
    ctx.on_cleanup(lambda: _retire_job(brew, job))

    brew.update_recipe_job(Name=job, EncryptionMode="SSE-KMS", EncryptionKeyArn=key_arn, **shared)
    held = brew.describe_job(Name=job)
    assert (held["EncryptionMode"], held["EncryptionKeyArn"]) == ("SSE-KMS", key_arn), (
        f"after the update the job holds {held.get('EncryptionMode')!r}/{held.get('EncryptionKeyArn')!r}"
    )

    sealed, rows = _run_and_read(ctx, brew, s3, job, bucket)
    assert sealed == ("aws:kms", key_arn), (
        f"output of the run after the update was sealed as {sealed!r}, expected aws:kms under the job key"
    )
    expected = [{"id": "1", "city": "LISBON"}, {"id": "2", "city": "QUITO"}, {"id": "3", "city": "OSLO"}]
    assert rows == expected, f"the run must write the upper-cased rows; got {rows!r}"
    plain = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert (plain["KeyState"], plain["KeyUsage"]) == ("Enabled", "ENCRYPT_DECRYPT"), (
        f"the job key reads {plain['KeyState']!r}/{plain['KeyUsage']!r} after sealing the output"
    )


def _run_and_read(ctx, brew, s3, job, bucket):
    """Run the job once and return ((sse, kms key), rows) of the single object it wrote."""
    run_id = brew.start_job_run(Name=job)["RunId"]
    assert re.fullmatch(r"db_[0-9a-f]+", run_id), f"RunId has an unexpected shape: {run_id!r}"
    ended = _until_terminal(ctx, brew, job, run_id)
    assert ended["State"] == "SUCCEEDED", (
        f"run of {job} ended {ended['State']!r}: {ended.get('ErrorMessage')!r}"
    )
    keys = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="out/")
            for o in p.get("Contents", [])]
    assert len(keys) == 1, f"expected one output object under out/, found {keys!r}"
    head = s3.head_object(Bucket=bucket, Key=keys[0])
    text = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read().decode()
    rows = [dict(r) for r in csv.DictReader(io.StringIO(text))]
    return (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId")), rows


def _job_role(ctx, iam, bucket, key_arn) -> str:
    """A DataBrew role over the bucket and data keys under the check's key."""
    name = ctx.unique_name("sim2real-xsvc-brew-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected shape: {arn!r}"
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject",
                                       "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": key_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="job-io", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="job-io"),
                         "NoSuchEntity"))
    return arn


def _settled(call, attempts=10):
    """Retry the first use of a new role while IAM is still propagating it to DataBrew."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            said = exc.response["Error"].get("Message", "")
            if n == attempts - 1 or not ("not a trusted entity" in said or "Access denied to" in said):
                raise
            time.sleep(min(2 ** n, 15))


def _until_terminal(ctx, brew, job, run_id):
    left = ctx.time_left()
    left = _RUN_WAIT_S if left is None else left
    deadline = time.monotonic() + max(30.0, min(_RUN_WAIT_S, left - 120.0))
    while True:
        got = brew.describe_job_run(Name=job, RunId=run_id)
        if got["State"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {got['State']!r} when the wait ran out")
        time.sleep(2)


def _retire_job(brew, job):
    """Stop any run still active, wait for it to end, then delete the job."""
    deadline = time.monotonic() + _RUN_WAIT_S
    try:
        runs = [r for p in brew.get_paginator("list_job_runs").paginate(Name=job) for r in p["JobRuns"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for r in runs:
        if r["State"] in ("STARTING", "RUNNING"):
            brew.stop_job_run(Name=job, RunId=r["RunId"])
        while True:
            if brew.describe_job_run(Name=job, RunId=r["RunId"])["State"] in _TERMINAL:
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"run {r['RunId']} of {job} never ended; the job is left in place")
            time.sleep(2)
    try:
        brew.delete_job(Name=job)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _gone(undo, *missing):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _own_key(ctx, kms) -> str:
    meta = kms.create_key(Description="sim2real-xsvc databrew encrypt step key",
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    arn = meta["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", arn), (
        f"key ARN has an unexpected shape: {arn!r}"
    )
    ctx.on_cleanup(lambda: _retire_key(kms, arn))
    return arn


def _retire_key(kms, arn):
    try:
        kms.schedule_key_deletion(KeyId=arn, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException" and \
                kms.describe_key(KeyId=arn)["KeyMetadata"]["KeyState"] == "PendingDeletion":
            return
        raise


def _own_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-brew-").lower()
    args = {"Bucket": name}
    # us-east-1 is the one Region where S3 refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_gone(lambda: _empty_bucket(s3, name), "NoSuchBucket"))
    return name


def _empty_bucket(s3, name):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=name)


def _drop_recipe(brew, name):
    versions = [r["RecipeVersion"] for p in brew.get_paginator("list_recipe_versions").paginate(Name=name)
                for r in p.get("Recipes", [])]
    for v in versions:
        brew.batch_delete_recipe_version(Name=name, RecipeVersions=[v])
    try:
        left = brew.batch_delete_recipe_version(Name=name, RecipeVersions=["LATEST_WORKING"]).get("Errors") or []
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if left:
        raise AssertionError(f"recipe {name} survived its delete: {left!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
