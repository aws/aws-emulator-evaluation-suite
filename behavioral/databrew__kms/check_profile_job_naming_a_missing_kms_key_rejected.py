"""profile-job-naming-a-missing-kms-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-job-naming-a-missing-kms-key-rejected"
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
    """CreateProfileJob with SSE-KMS tries a write under the named key as the job role, so a key
    that does not exist is refused at create time, while a live key in the same request is taken.

    Reference: https://docs.aws.amazon.com/databrew/latest/dg/encryption-at-rest.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    brew = ctx.client("databrew")

    key_arn = _own_key(ctx, kms)
    bucket = _own_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="in/rows.csv", Body=b"id,v\n1,a\n2,b\n")
    role_arn = _job_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-xsvc-brew-ds-")
    brew.create_dataset(
        Name=dataset, Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "in/rows.csv"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone(lambda: brew.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    def create(name, key):
        return brew.create_profile_job(
            Name=name, DatasetName=dataset, RoleArn=role_arn, LogSubscription="DISABLE",
            EncryptionMode="SSE-KMS", EncryptionKeyArn=key,
            OutputLocation={"Bucket": bucket, "Key": "profile/"}, Tags={"sim2real": CHECK},
        )

    missing = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/00000000-0000-4000-8000-000000000000"
    refused = ctx.unique_name("sim2real-xsvc-brew-pj-")
    got = _refusal(lambda: _settled(lambda: create(refused, missing)))
    ctx.on_cleanup(_gone(lambda: brew.delete_job(Name=refused), "ResourceNotFoundException"))
    assert got == ("ValidationException",
                   f"{role_arn} received an error when calling s3:PutObject with key {missing} "
                   f"for location s3://{bucket}/profile/. Error: Key '{missing}' does not exist"), (
        f"a profile job under a key that does not exist was answered {got!r}"
    )

    absent = _refusal(lambda: brew.describe_job(Name=refused))
    assert absent == ("ResourceNotFoundException", f"Job {refused} wasn't found."), (
        f"the refused job must not exist; DescribeJob answered {absent!r}"
    )
    control = ctx.unique_name("sim2real-xsvc-brew-pj-")
    create(control, key_arn)
    ctx.on_cleanup(_gone(lambda: brew.delete_job(Name=control), "ResourceNotFoundException"))
    held = brew.describe_job(Name=control)
    assert (held["EncryptionMode"], held["EncryptionKeyArn"]) == ("SSE-KMS", key_arn), (
        f"the control job holds {held.get('EncryptionMode')!r}/{held.get('EncryptionKeyArn')!r}"
    )

    names = {j["Name"] for p in brew.get_paginator("list_jobs").paginate(DatasetName=dataset)
             for j in p["Jobs"]}
    assert names == {control}, f"jobs over the dataset were {sorted(names)!r}, expected only the control"


def _job_role(ctx, iam, bucket) -> str:
    """A DataBrew role over the bucket, allowed every KMS data-key call."""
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
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket",
                                       "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="profile-io", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="profile-io"),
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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
