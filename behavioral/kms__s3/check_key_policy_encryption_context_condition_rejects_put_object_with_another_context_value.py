"""key-policy-encryption-context-condition-rejects-put-object-with-another-context-value."""

from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-policy-encryption-context-condition-rejects-put-object-with-another-context-value"
GROUP = "encryption-context"
SERVICES = ["kms", "s3"]

_CONTEXT_KEY = "project"
_GRANTED = "alpha"
_OTHER = "beta"


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _without_details_pointer(message: str) -> str:
    """The denial sentence alone; a trailing per-request details pointer is checked by form only."""
    sentence, sep, tail = message.partition(". Go to ")
    if sep:
        request_id = tail.split()[-1]
        suffix = (f"#/authorization-details/{request_id} for complete details, or call the "
                  f"GetRequestAuthorizationDetails API with the following authorization id: "
                  f"{request_id}")
        assert request_id.isalnum() and tail.endswith(suffix), (
            f"the denial ends in a details pointer of an unknown form: {tail!r}"
        )
    return sentence


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; an already-pending key is accepted only after a read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object in the bucket, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _context_header(pairs: dict) -> str:
    return base64.b64encode(json.dumps(pairs).encode()).decode()


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A key policy that denies GenerateDataKey unless the encryption context carries one value
    lets an SSE-KMS PutObject naming that value through and refuses one naming another value.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    account_root = f"arn:aws:iam::{ctx.account}:root"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": account_root}, "Action": "kms:*", "Resource": "*"},
            {"Sid": "OnlyOneProjectContext", "Effect": "Deny",
             "Principal": {"AWS": account_root}, "Action": "kms:GenerateDataKey",
             "Resource": "*",
             "Condition": {"StringNotEquals": {f"kms:EncryptionContext:{_CONTEXT_KEY}": _GRANTED}}},
        ],
    }
    key = kms.create_key(
        Description="sim2real-xsvc-ctxcond", Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))

    bucket = ctx.unique_name("sim2real-xsvc-ctxcond-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket carries no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    granted_body = b"granted context payload\n"
    put = s3.put_object(
        Bucket=bucket, Key="granted.txt", Body=granted_body,
        ServerSideEncryption="aws:kms", SSEKMSKeyId=key_arn,
        SSEKMSEncryptionContext=_context_header({_CONTEXT_KEY: _GRANTED}),
    )
    assert put.get("SSEKMSKeyId") == key_arn, (
        f"the granted write must be encrypted under the check's key, got {put.get('SSEKMSKeyId')!r}"
    )
    got = s3.get_object(Bucket=bucket, Key="granted.txt")
    body = got["Body"].read()
    assert body == granted_body, f"the granted object read back {body!r}"
    assert got.get("ServerSideEncryption") == "aws:kms", f"GetObject reported {got!r}"

    code, message = _error(lambda: s3.put_object(
        Bucket=bucket, Key="other.txt", Body=b"other context payload\n",
        ServerSideEncryption="aws:kms", SSEKMSKeyId=key_arn,
        SSEKMSEncryptionContext=_context_header({_CONTEXT_KEY: _OTHER}),
    ))
    refused = (code, _without_details_pointer(message))
    expected = (
        "AccessDenied",
        f"User: {caller} is not authorized to perform: kms:GenerateDataKey on resource: "
        f"{key_arn} with an explicit deny in a resource-based policy",
    )
    assert refused == expected, f"the other-context write was refused with {refused!r}, expected {expected!r}"

    absent = _error(lambda: s3.head_object(Bucket=bucket, Key="other.txt"))
    assert absent == ("404", "Not Found"), (
        f"the refused write must leave no object behind, HeadObject answered {absent!r}"
    )
    listed = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents") or []]
    assert listed == ["granted.txt"], f"the bucket must hold only the granted object, lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
