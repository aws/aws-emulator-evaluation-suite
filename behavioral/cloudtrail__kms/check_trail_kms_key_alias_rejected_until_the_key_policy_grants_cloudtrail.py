"""trail-kms-key-alias-rejected-until-the-key-policy-grants-cloudtrail."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-kms-key-alias-rejected-until-the-key-policy-grants-cloudtrail"
GROUP = "overly-permissive"
SERVICES = ["cloudtrail", "kms"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(result)!r}")


def _key_policy(account: str, region: str, trail_prefix: str, *, grant_cloudtrail: bool) -> str:
    statements = [{
        "Sid": "AccountAdministers",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "kms:*",
        "Resource": "*",
    }]
    if grant_cloudtrail:
        trails = f"arn:aws:cloudtrail:{region}:{account}:trail/{trail_prefix}*"
        statements += [
            {
                "Sid": "TrailEncryptsLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "kms:GenerateDataKey*",
                "Resource": "*",
                "Condition": {
                    "StringLike": {
                        "aws:SourceArn": trails,
                        "kms:EncryptionContext:aws:cloudtrail:arn": trails,
                    }
                },
            },
            {
                "Sid": "TrailDescribesKey",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "kms:DescribeKey",
                "Resource": "*",
                "Condition": {"StringLike": {"aws:SourceArn": trails}},
            },
        ]
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _bucket(ctx, s3, name: str, trail_prefix: str) -> None:
    """A bucket whose policy lets this check's trails deliver into it."""
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda b=name: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})
    trails = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail_prefix}*"
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailReadsAcl",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{name}",
                "Condition": {"StringLike": {"aws:SourceArn": trails}},
            },
            {
                "Sid": "TrailWritesLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{name}/AWSLogs/{ctx.account}/*",
                "Condition": {
                    "StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"},
                    "StringLike": {"aws:SourceArn": trails},
                },
            },
        ],
    }))


def _drop_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=name, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=name)


def _new_key(ctx, kms, label: str, policy: str) -> dict:
    meta = kms.create_key(
        Description=label, Policy=policy, Tags=[{"TagKey": "sim2real", "TagValue": label}]
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda k=meta["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    alias = f"alias/{label}"
    kms.create_alias(AliasName=alias, TargetKeyId=meta["KeyId"])
    ctx.on_cleanup(_teardown(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException"))
    return {"id": meta["KeyId"], "arn": meta["Arn"], "alias": alias,
            "alias_arn": f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}"}


def _update_when_granted(ct, trail: str, key_ref: str) -> dict:
    """UpdateTrail with ``key_ref``, retrying while a just-written key policy propagates."""
    for attempt in range(8):
        try:
            return ct.update_trail(Name=trail, KmsKeyId=key_ref)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientEncryptionPolicyException":
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A trail refuses a KMS key named by alias until that key's policy grants CloudTrail; then
    alias name, alias ARN, key id and key ARN all store and report the target key's ARN.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-kms-key-policy-for-cloudtrail.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_CreateTrail.html
    """
    ct = ctx.client("cloudtrail")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    prefix = ctx.unique_name("sim2real-xsvc-ctkf-")
    bucket = prefix
    trail = f"{prefix}-trail"
    _bucket(ctx, s3, bucket, prefix)

    granted = _new_key(
        ctx, kms, f"{prefix}-granted",
        _key_policy(ctx.account, ctx.region, prefix, grant_cloudtrail=True),
    )
    withheld = _new_key(
        ctx, kms, f"{prefix}-withheld",
        _key_policy(ctx.account, ctx.region, prefix, grant_cloudtrail=False),
    )

    created = ct.create_trail(Name=trail, S3BucketName=bucket, KmsKeyId=granted["alias"])
    ctx.on_cleanup(_teardown(lambda t=trail: ct.delete_trail(Name=t), "TrailNotFoundException"))
    assert created["KmsKeyId"] == granted["arn"], (
        "CreateTrail given an alias name should report the target key's ARN; got "
        f"the alias back: {created.get('KmsKeyId') == granted['alias']}"
    )

    def stored() -> str:
        return ct.get_trail(Name=trail)["Trail"].get("KmsKeyId")

    assert stored() == granted["arn"], "GetTrail does not report the granted key's ARN"

    code, message = _refusal(lambda: ct.update_trail(Name=trail, KmsKeyId=withheld["alias"]))
    assert code == "InsufficientEncryptionPolicyException", (
        f"an alias of a key that does not grant CloudTrail answered {code!r}"
    )
    assert message.startswith("Insufficient permissions to access S3 bucket ") \
        and message.endswith(f" or KMS key {withheld['alias_arn']}."), (
        f"the refusal should name the withheld key's alias; it read {message!r}"
    )
    assert stored() == granted["arn"], "the refused update changed the trail's stored key"

    kms.put_key_policy(
        KeyId=withheld["id"], PolicyName="default",
        Policy=_key_policy(ctx.account, ctx.region, prefix, grant_cloudtrail=True),
    )
    restored = _update_when_granted(ct, trail, withheld["alias"])
    assert restored["KmsKeyId"] == withheld["arn"], (
        "once the key policy grants CloudTrail, the same alias update should store its key ARN"
    )
    assert stored() == withheld["arn"], "GetTrail does not report the newly granted key"

    for label, ref, want in (
        ("alias ARN", granted["alias_arn"], granted["arn"]),
        ("key id", withheld["id"], withheld["arn"]),
        ("key ARN", granted["arn"], granted["arn"]),
    ):
        answer = ct.update_trail(Name=trail, KmsKeyId=ref)
        assert answer["KmsKeyId"] == want, f"UpdateTrail by {label} did not report the key ARN"
        assert stored() == want, f"GetTrail after an update by {label} reports another key"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
