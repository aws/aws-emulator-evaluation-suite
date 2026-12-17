"""recipe-job-under-a-kms-key-its-role-may-not-use-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recipe-job-under-a-kms-key-its-role-may-not-use-rejected"
GROUP = "job-encryption"
SERVICES = ["databrew", "kms"]


def _refusal(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRecipeJob with SSE-KMS is refused when the job role may not generate data keys under
    the named key, and the identical request is accepted once the role's policy grants that key.

    Reference: https://docs.aws.amazon.com/databrew/latest/dg/encryption-at-rest.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    brew = ctx.client("databrew")

    granted = _own_key(ctx, kms)
    withheld = _own_key(ctx, kms)
    bucket = _own_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="in/rows.csv", Body=b"id,v\n1,a\n2,b\n")
    role, role_arn = _job_role(ctx, iam, bucket)
    _grant(iam, role, bucket, [granted])

    dataset = ctx.unique_name("sim2real-xsvc-brew-ds-")
    brew.create_dataset(
        Name=dataset, Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "in/rows.csv"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone(lambda: brew.delete_dataset(Name=dataset), "ResourceNotFoundException"))
    recipe = ctx.unique_name("sim2real-xsvc-brew-rc-")
    brew.create_recipe(
        Name=recipe, Tags={"sim2real": CHECK},
        Steps=[{"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "v"}}}],
    )
    ctx.on_cleanup(lambda: _drop_recipe(brew, recipe))
    brew.publish_recipe(Name=recipe)

    def create(name, key):
        return brew.create_recipe_job(
            Name=name, DatasetName=dataset, RoleArn=role_arn, LogSubscription="DISABLE",
            EncryptionMode="SSE-KMS", EncryptionKeyArn=key,
            RecipeReference={"Name": recipe, "RecipeVersion": "1.0"},
            Outputs=[{"Format": "CSV", "Location": {"Bucket": bucket, "Key": "out/"}}],
            Tags={"sim2real": CHECK},
        )

    control = ctx.unique_name("sim2real-xsvc-brew-rj-")
    _settled(lambda: create(control, granted))
    ctx.on_cleanup(_gone(lambda: brew.delete_job(Name=control), "ResourceNotFoundException"))

    blocked = ctx.unique_name("sim2real-xsvc-brew-rj-")
    got = _refusal(lambda: create(blocked, withheld))
    ctx.on_cleanup(_gone(lambda: brew.delete_job(Name=blocked), "ResourceNotFoundException"))
    session = f"arn:{role_arn.split(':')[1]}:sts::{ctx.account}:assumed-role/{role}/DataBrewAccessTestSession"
    assert got == ("AccessDeniedException",
                   f"Access denied to s3:PutObject with key {withheld} for {role_arn} for location "
                   f"s3://{bucket}/out/. Error: User: {session} is not authorized to perform: "
                   f"kms:GenerateDataKey on resource: {withheld} because no identity-based policy "
                   f"allows the kms:GenerateDataKey action"), (
        f"a recipe job under a key its role may not use was answered {got!r}"
    )
    absent = _refusal(lambda: brew.describe_job(Name=blocked))
    assert absent == ("ResourceNotFoundException", f"Job {blocked} wasn't found."), (
        f"the refused job must not exist; DescribeJob answered {absent!r}"
    )

    _grant(iam, role, bucket, [granted, withheld])
    _until_accepted(lambda: create(blocked, withheld), got)
    held = brew.describe_job(Name=blocked)
    assert (held["EncryptionMode"], held["EncryptionKeyArn"]) == ("SSE-KMS", withheld), (
        f"the accepted job holds {held.get('EncryptionMode')!r}/{held.get('EncryptionKeyArn')!r}"
    )


def _job_role(ctx, iam, bucket):
    """A role DataBrew may assume; its permissions are written by _grant."""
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
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="job-io"),
                         "NoSuchEntity"))
    return name, arn


def _grant(iam, role, bucket, keys):
    """The role's one inline policy: the bucket, and data keys under exactly ``keys``."""
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                                       "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": keys},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="job-io", PolicyDocument=json.dumps(doc))


def _until_accepted(call, refused, attempts=10):
    """Repeat ``call`` while it still draws the earlier refusal, until the new grant reaches it."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != refused or n == attempts - 1:
                raise
            time.sleep(min(2 ** n, 15))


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
