"""s3-general-purpose-delete-object-if-match-size-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-general-purpose-delete-object-if-match-size-rejected"
GROUP = "conditional-delete"
SERVICES = ["s3"]

_UNSUPPORTED_HEADER = "A header you provided implies functionality that is not implemented"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_bucket(s3, bucket):
    """Delete every object version left in the bucket, then the bucket; only NoSuchBucket is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """x-amz-if-match-size is a directory-bucket precondition: a general purpose bucket refuses a
    DeleteObject carrying it, even with the object's true size, and keeps the object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-gsz").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "notes/memo.txt"
    body = b"quarterly memo\n"
    s3.put_object(Bucket=bucket, Key=key, Body=body)

    code, message = _refusal(lambda: s3.delete_object(Bucket=bucket, Key=key, IfMatchSize=len(body)))
    assert (code, message) == ("NotImplemented", _UNSUPPORTED_HEADER), (
        f"DeleteObject with x-amz-if-match-size gave {(code, message)!r}"
    )

    kept = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert kept == body, f"the refused delete altered the object: read back {kept!r}"

    plain = s3.delete_object(Bucket=bucket, Key=key)
    status = plain["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"the same delete without the header answered HTTP {status!r}, expected 204"
    gone = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert gone[0] == "404", f"HeadObject after the plain delete gave {gone!r}, expected code '404'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
