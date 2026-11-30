"""restore-object-archive-without-days-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-archive-without-days-rejected"
GROUP = "restore"
SERVICES = ["s3"]

_KEY = "archive/ledger-2019.csv"
_BODY = b"period,total\n2019-q4,4410\n"
_REFUSAL = ("MalformedXML", "The XML you provided was not well-formed or did not validate against "
                            "our published schema")
_ARCHIVED = ("InvalidObjectState", "The operation is not valid for the object's storage class")


def _refusal(call) -> tuple:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; any other failure raises."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """RestoreObject on a GLACIER object with no Days is refused and starts no restore, while the
    same request carrying Days=1 is accepted and marks the restore as ongoing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-nodays-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, StorageClass="GLACIER")
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head.get("StorageClass") == "GLACIER", (
        f"the archived object reports storage class {head.get('StorageClass')!r}")

    tier_only = {"GlacierJobParameters": {"Tier": "Bulk"}}
    got = _refusal(lambda: s3.restore_object(Bucket=bucket, Key=_KEY, RestoreRequest=tier_only))
    assert got == _REFUSAL, f"a restore with no Days gave {got!r}, expected {_REFUSAL!r}"

    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert "Restore" not in head, (
        f"the refused restore left a Restore header {head.get('Restore')!r}")
    read = _refusal(lambda: s3.get_object(Bucket=bucket, Key=_KEY))
    assert read == _ARCHIVED, (
        f"reading the still-archived object gave {read!r}, expected {_ARCHIVED!r}")

    accepted = s3.restore_object(Bucket=bucket, Key=_KEY,
                                 RestoreRequest={"Days": 1, **tier_only})
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"the restore carrying Days=1 answered HTTP {status}, expected 202"
    restore = s3.head_object(Bucket=bucket, Key=_KEY).get("Restore")
    assert restore == 'ongoing-request="true"', (
        f"after the accepted restore HeadObject reports Restore={restore!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
