"""object-tag-limits-count-utf16-units-of-supplementary-letters-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-tag-limits-count-utf16-units-of-supplementary-letters-rejected"
GROUP = "object-tagging-limits"
SERVICES = ["s3"]

# U+20000 is a CJK ideograph (a letter) outside the Basic Multilingual Plane: one code point,
# two UTF-16 code units. U+4E00 is a letter inside it: one code point, one code unit.
WIDE = chr(0x20000)
NARROW = chr(0x4E00)


def _units(text):
    return len(text.encode("utf-16-le")) // 2


def _remove_bucket(s3, bucket):
    """Delete every object in the bucket, then the bucket; a missing bucket counts as gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(call):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tag_map(s3, bucket, key):
    return {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Object tag key and value limits (128 and 256) count UTF-16 code units, so a supplementary
    letter costs two: 64 and 128 of them fit, 65 and 129 are refused while 129 BMP letters fit.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-managing.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tagu16-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region that takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "docs/report.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"tag limit subject")

    full_key = WIDE * 64
    full_value = WIDE * 128
    assert (_units(full_key), _units(full_value)) == (128, 256), "setup: unit counts are off"

    # At the limit, measured in UTF-16 units: accepted and stored exactly.
    at_limit = [{"Key": full_key, "Value": "k"}, {"Key": "v", "Value": full_value}]
    s3.put_object_tagging(Bucket=bucket, Key=key, Tagging={"TagSet": at_limit})
    stored = _tag_map(s3, bucket, key)
    assert stored == {full_key: "k", "v": full_value}, (
        f"tags at 128 key units and 256 value units did not round-trip; read back "
        f"{ {k: (len(k), len(v)) for k, v in stored.items()}!r } as (code points key, value)"
    )

    # Legal neighbour: 129 BMP letters are 129 code points and 129 units, well inside the limit.
    narrow_value = NARROW * 129
    s3.put_object_tagging(
        Bucket=bucket, Key=key, Tagging={"TagSet": [{"Key": "narrow", "Value": narrow_value}]}
    )
    stored = _tag_map(s3, bucket, key)
    assert stored == {"narrow": narrow_value}, (
        f"129 BMP letters were not stored as the tag value; read back "
        f"{ {k: len(v) for k, v in stored.items()}!r } as code points per key"
    )

    # One supplementary letter past the value limit: 129 code points but 258 units.
    got = _refusal(lambda: s3.put_object_tagging(
        Bucket=bucket, Key=key, Tagging={"TagSet": [{"Key": "wide", "Value": WIDE * 129}]}
    ))
    assert got == ("InvalidTag", "The TagValue you have provided is invalid"), (
        f"a tag value of 129 supplementary letters (258 UTF-16 units) answered {got!r}"
    )

    # One supplementary letter past the key limit: 65 code points but 130 units.
    got = _refusal(lambda: s3.put_object_tagging(
        Bucket=bucket, Key=key, Tagging={"TagSet": [{"Key": WIDE * 65, "Value": "x"}]}
    ))
    assert got == ("InvalidTag", "The TagKey you have provided is invalid"), (
        f"a tag key of 65 supplementary letters (130 UTF-16 units) answered {got!r}"
    )

    # Neither refusal replaced the tag set the neighbour wrote.
    after = _tag_map(s3, bucket, key)
    assert after == {"narrow": narrow_value}, (
        f"a refused PutObjectTagging changed the stored tags; now "
        f"{ {k: len(v) for k, v in after.items()}!r } as code points per key"
    )

    # The same limits apply to tags sent with the upload itself.
    upload_key = "docs/tagged-at-upload.txt"
    got = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key=upload_key, Body=b"x", Tagging="wide=" + "%F0%A0%80%80" * 129
    ))
    assert got == ("InvalidTag", "The TagValue you have provided is invalid"), (
        f"PutObject with a 258-unit tag value answered {got!r}"
    )
    listed = [
        item["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=upload_key)
        for item in page.get("Contents", [])
    ]
    assert listed == [], f"the refused upload left an object behind: {listed!r}"
    s3.put_object(Bucket=bucket, Key=upload_key, Body=b"x", Tagging="wide=" + "%F0%A0%80%80" * 128)
    stored = _tag_map(s3, bucket, upload_key)
    assert stored == {"wide": full_value}, (
        f"PutObject with a 256-unit tag value stored "
        f"{ {k: len(v) for k, v in stored.items()}!r } as code points per key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
