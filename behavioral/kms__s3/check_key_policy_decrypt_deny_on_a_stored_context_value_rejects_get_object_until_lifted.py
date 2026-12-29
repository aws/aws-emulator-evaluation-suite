"""key-policy-decrypt-deny-on-a-stored-context-value-rejects-get-object-until-lifted."""

from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-policy-decrypt-deny-on-a-stored-context-value-rejects-get-object-until-lifted"
GROUP = "encryption-context"
SERVICES = ["kms", "s3"]

_LABEL = "tier"
_SEALED = "sealed"
_OPEN = "open"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refused ``fn``; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


def _denial_sentence(message: str) -> str:
    """The message up to a per-request authorization-details pointer, whose form is checked."""
    sentence, sep, pointer = message.partition(". Go to ")
    if sep:
        auth_id = pointer.rsplit(" ", 1)[-1]
        tail = (f"#/authorization-details/{auth_id} for complete details, or call the "
                f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}")
        assert auth_id.isalnum() and pointer.endswith(tail), (
            f"unexpected authorization-details pointer after the denial: {pointer!r}"
        )
    return sentence


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; a refusal other than the resource's not-found codes raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _retire_key(kms, key_id: str) -> None:
    """Schedule deletion in 7 days, accepting a key a read shows already pending deletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    """Remove the bucket's objects page by page, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": item["Key"]} for item in page.get("Contents") or []]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    s3.delete_bucket(Bucket=bucket)


def _policy(account_root: str, *, deny_sealed: bool) -> str:
    statements = [{"Sid": "AccountAdministers", "Effect": "Allow",
                   "Principal": {"AWS": account_root}, "Action": "kms:*", "Resource": "*"}]
    if deny_sealed:
        statements.append({
            "Sid": "SealedTierUnreadable", "Effect": "Deny",
            "Principal": {"AWS": account_root}, "Action": "kms:Decrypt", "Resource": "*",
            "Condition": {"StringEquals": {f"kms:EncryptionContext:{_LABEL}": _SEALED}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _read_once_policy_lands(s3, bucket: str, key: str, budget_s: float):
    """GetObject retried, at most ten times with backoff, while a lifted deny propagates."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    for _ in range(10):
        try:
            return s3.get_object(Bucket=bucket, Key=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"GetObject of {key!r} was still denied after the deny was lifted")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """S3 replays an object's stored encryption context to KMS on read: a key-policy Decrypt deny
    on one context value refuses GetObject of that object only, until the deny is lifted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    account_root = f"arn:aws:iam::{ctx.account}:root"

    key_arn = kms.create_key(
        Description="sim2real-xsvc-ctxread", Policy=_policy(account_root, deny_sealed=True),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))

    bucket = ctx.unique_name("sim2real-xsvc-ctxread-").lower()
    params = {"Bucket": bucket}
    # A us-east-1 bucket is created without a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_undo(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    payloads = {_OPEN: b"readable tier bytes\n", _SEALED: b"withheld tier bytes\n"}
    for tier, data in payloads.items():
        header = base64.b64encode(json.dumps({_LABEL: tier}).encode()).decode()
        written = s3.put_object(Bucket=bucket, Key=f"{tier}.bin", Body=data,
                                ServerSideEncryption="aws:kms", SSEKMSKeyId=key_arn,
                                SSEKMSEncryptionContext=header)
        assert written.get("SSEKMSKeyId") == key_arn, (
            f"{tier}.bin must be written under the check's key, got {written.get('SSEKMSKeyId')!r}"
        )

    opened = s3.get_object(Bucket=bucket, Key=f"{_OPEN}.bin")
    opened_bytes = opened["Body"].read()
    assert opened_bytes == payloads[_OPEN], f"the open object read back {opened_bytes!r}"

    code, message = _refusal(lambda: s3.get_object(Bucket=bucket, Key=f"{_SEALED}.bin"))
    got = (code, _denial_sentence(message))
    want = (
        "AccessDenied",
        f"User: {caller} is not authorized to perform: kms:Decrypt on resource: {key_arn} "
        f"with an explicit deny in a resource-based policy",
    )
    assert got == want, f"GetObject of the sealed object answered {got!r}, expected {want!r}"

    head = s3.head_object(Bucket=bucket, Key=f"{_SEALED}.bin")
    assert head.get("ContentLength") == len(payloads[_SEALED]), (
        f"the sealed object must still exist with its size, HeadObject reported {head!r}"
    )
    assert head.get("SSEKMSKeyId") == key_arn, f"HeadObject names key {head.get('SSEKMSKeyId')!r}"

    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_policy(account_root, deny_sealed=False))
    left = ctx.time_left()
    left = 300.0 if left is None else left
    released = _read_once_policy_lands(s3, bucket, f"{_SEALED}.bin", max(5.0, min(120.0, left - 60)))
    released_bytes = released["Body"].read()
    assert released_bytes == payloads[_SEALED], (
        f"once the deny is lifted the sealed object must read back intact, got {released_bytes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
