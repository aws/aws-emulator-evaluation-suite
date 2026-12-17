"""unrestored-glacier-object-keeps-tags-and-attributes-live-while-its-bytes-are-withheld."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unrestored-glacier-object-keeps-tags-and-attributes-live-while-its-bytes-are-withheld"
GROUP = "storage_classes"
SERVICES = ["s3"]


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the objects in ``bucket`` and the bucket; a code other than NoSuchBucket raises."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tag_set(s3, bucket: str, key: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An unrestored GLACIER object withholds its bytes, yet its tags can be replaced and read and
    GetObjectAttributes reports its size, class and the SHA-256 of the bytes written.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/archived-objects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-glactag-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "cold/report.csv"
    payload = b"quarter,total\nq1,17\nq2,23\nq3,31\n"
    s3.put_object(Bucket=bucket, Key=key, Body=payload, StorageClass="GLACIER",
                  ChecksumAlgorithm="SHA256", Tagging="stage=archived")

    try:
        s3.get_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err.get("Message")) == (
            "InvalidObjectState", "The operation is not valid for the object's storage class"
        ), f"GetObject on the archived object answered {(err['Code'], err.get('Message'))!r}"
    else:
        raise AssertionError("GetObject served the bytes of an unrestored GLACIER object")

    assert _tag_set(s3, bucket, key) == {"stage": "archived"}, (
        f"the tags written with the object read back as {_tag_set(s3, bucket, key)!r}"
    )
    s3.put_object_tagging(Bucket=bucket, Key=key, Tagging={"TagSet": [
        {"Key": "stage", "Value": "audited"}, {"Key": "owner", "Value": "finance"}]})
    replaced = _tag_set(s3, bucket, key)
    assert replaced == {"stage": "audited", "owner": "finance"}, (
        f"PutObjectTagging on the archived object left tags {replaced!r}"
    )

    attrs = s3.get_object_attributes(Bucket=bucket, Key=key,
                                     ObjectAttributes=["ObjectSize", "StorageClass", "Checksum"])
    assert attrs.get("ObjectSize") == len(payload), (
        f"GetObjectAttributes reports ObjectSize {attrs.get('ObjectSize')!r}, wrote {len(payload)}"
    )
    assert attrs.get("StorageClass") == "GLACIER", (
        f"GetObjectAttributes reports StorageClass {attrs.get('StorageClass')!r}"
    )
    want = base64.b64encode(hashlib.sha256(payload).digest()).decode()
    got = attrs.get("Checksum", {}).get("ChecksumSHA256")
    assert got == want, f"ChecksumSHA256 is {got!r}, the bytes written hash to {want!r}"

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("StorageClass") == "GLACIER" and "Restore" not in head, (
        f"tagging changed the object's state: StorageClass={head.get('StorageClass')!r}, "
        f"Restore={head.get('Restore')!r}"
    )
    assert head.get("TagCount") == 2, f"HeadObject counts {head.get('TagCount')!r} tags, expected 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
