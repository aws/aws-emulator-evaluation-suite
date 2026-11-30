"""create-bucket-with-fifty-one-tags-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bucket-with-fifty-one-tags-rejected"
GROUP = "bucket_tagging"
SERVICES = ["s3"]

_TAG_LIMIT = 50
_OVER_LIMIT = ("BadRequest", "Bucket tag count cannot be greater than 50")


def _tag_set(count: int) -> list:
    """``count`` distinct tags, the first being the cleanup tag."""
    rest = [{"Key": f"cost-centre-{i:02d}", "Value": f"cc{i * 7:03d}"} for i in range(1, count)]
    return [{"Key": "sim2real", "Value": CHECK}] + rest


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        body = exc.response.get("Error", {})
        return body.get("Code"), body.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket; raises on any other error."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateBucket refuses 51 tags in CreateBucketConfiguration with BadRequest and creates nothing,
    and the same name then accepts exactly 50 tags, which GetBucketTagging returns as sent.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tagcap-")
    # Registered first: if the over-limit create is wrongly accepted, the bucket still goes.
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    def _create(tag_count: int):
        return s3.create_bucket(
            Bucket=bucket,
            CreateBucketConfiguration={"LocationConstraint": ctx.region, "Tags": _tag_set(tag_count)},
        )

    over = _refusal(lambda: _create(_TAG_LIMIT + 1))
    assert over == _OVER_LIMIT, f"51 tags at create: expected {_OVER_LIMIT!r}, got {over!r}"

    absent = _refusal(lambda: s3.head_bucket(Bucket=bucket))
    assert absent == ("404", "Not Found"), f"refused create must leave no bucket: HeadBucket gave {absent!r}"

    _create(_TAG_LIMIT)
    stored = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    want = {t["Key"]: t["Value"] for t in _tag_set(_TAG_LIMIT)}
    got = {t["Key"]: t["Value"] for t in stored}
    assert len(stored) == _TAG_LIMIT, f"bucket created with 50 tags holds {len(stored)}"
    assert got == want, f"stored tags differ from those sent: missing {sorted(set(want) - set(got))!r}"

    s3.put_object(Bucket=bucket, Key="probe.txt", Body=b"tagged bucket is usable")
    body = s3.get_object(Bucket=bucket, Key="probe.txt")["Body"].read()
    assert body == b"tagged bucket is usable", f"object in the created bucket read back as {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
