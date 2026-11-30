"""put-bucket-encryption-unknown-blocked-encryption-type-rejected."""
from __future__ import annotations

import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-encryption-unknown-blocked-encryption-type-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise


def _sse_s3_rule(blocked: list[str]) -> dict:
    return {
        "Rules": [
            {
                "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
                "BlockedEncryptionTypes": {"EncryptionType": blocked},
            }
        ]
    }


def _blocked(s3, bucket: str):
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"expected one default-encryption rule, got {len(rules)}"
    return rules[0].get("BlockedEncryptionTypes", {}).get("EncryptionType")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """BlockedEncryptionTypes accepts only NONE and SSE-C: an unknown type is refused and leaves
    the stored rule and SSE-C writes as they were, while SSE-C itself blocks customer-key writes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-blkenc-")
    s3.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
    )
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    customer_key = os.urandom(32)
    ssec = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": customer_key}

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_sse_s3_rule(["NONE"]))
    assert _blocked(s3, bucket) == ["NONE"], "the NONE rule was not stored"
    s3.put_object(Bucket=bucket, Key="before.bin", Body=b"written before", **ssec)

    got = _refusal(
        lambda: s3.put_bucket_encryption(
            Bucket=bucket, ServerSideEncryptionConfiguration=_sse_s3_rule(["SSE-KMS"])
        )
    )
    assert got == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"an unknown BlockedEncryptionTypes value must be refused as MalformedXML; got {got!r}"

    assert _blocked(s3, bucket) == ["NONE"], (
        f"the refused update changed the stored rule to {_blocked(s3, bucket)!r}"
    )
    s3.put_object(Bucket=bucket, Key="between.bin", Body=b"written between", **ssec)
    between = s3.get_object(Bucket=bucket, Key="between.bin", **ssec)
    assert between["Body"].read() == b"written between", "the SSE-C object read back different bytes"
    assert between.get("SSECustomerAlgorithm") == "AES256", (
        f"the read did not report SSE-C: {between.get('SSECustomerAlgorithm')!r}"
    )

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_sse_s3_rule(["SSE-C"]))
    assert _blocked(s3, bucket) == ["SSE-C"], f"the SSE-C block was stored as {_blocked(s3, bucket)!r}"

    denied = _refusal(
        lambda: s3.put_object(Bucket=bucket, Key="after.bin", Body=b"must not land", **ssec)
    )
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    expected_denial = (
        f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
        f"\"arn:aws:s3:::{bucket}/after.bin\" because this bucket has blocked upload requests "
        "that specify Server Side Encryption with Customer provided keys (SSE-C). Please specify "
        "a different server-side encryption type."
    )
    assert denied == ("AccessDenied", expected_denial), (
        "a customer-key write to an SSE-C-blocked bucket must be AccessDenied naming the block; got "
        f"{denied[0]!r} ({str(denied[1]).replace(caller, '<caller>')!r})"
    )
    absent = _refusal(lambda: s3.head_object(Bucket=bucket, Key="after.bin"))
    assert absent == ("404", "Not Found"), f"the blocked write left an object behind: {absent!r}"

    plain = s3.put_object(Bucket=bucket, Key="plain.bin", Body=b"default encryption")
    assert plain.get("ServerSideEncryption") == "AES256", (
        f"a write without a customer key was not encrypted with SSE-S3: {plain.get('ServerSideEncryption')!r}"
    )
    earlier = s3.get_object(Bucket=bucket, Key="before.bin", **ssec)["Body"].read()
    assert earlier == b"written before", "an SSE-C object written before the block is no longer readable"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
