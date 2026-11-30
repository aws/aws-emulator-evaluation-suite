"""copy-object-of-a-folder-marker-copies-only-the-marker."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-of-a-folder-marker-copies-only-the-marker"
GROUP = "copy"
SERVICES = ["s3"]


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version, then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _under(s3, bucket: str, prefix: str, delimiter: str = "") -> tuple:
    """(keys with sizes, common prefixes) listed under ``prefix``, every page read."""
    keys, prefixes = [], []
    extra = {"Delimiter": delimiter} if delimiter else {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix, **extra):
        keys.extend((o["Key"], o["Size"]) for o in page.get("Contents", []))
        prefixes.extend(p["Prefix"] for p in page.get("CommonPrefixes", []))
    return sorted(keys), sorted(prefixes)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """CopyObject on a folder's zero-byte marker key copies that one object: nothing stored
    under the folder follows it, and each child reaches the new prefix only through its own copy.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpdir-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    children = {"drafts/q1.txt": b"first quarter", "drafts/deep/q2.txt": b"second quarter"}
    s3.put_object(Bucket=bucket, Key="drafts/", Body=b"")
    for key, body in children.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)

    s3.copy_object(Bucket=bucket, Key="published/", CopySource={"Bucket": bucket, "Key": "drafts/"})
    copied, _ = _under(s3, bucket, "published/")
    assert copied == [("published/", 0)], (
        f"copying the folder marker left {copied!r} under published/, expected only the marker"
    )
    _, nested = _under(s3, bucket, "published/", "/")
    assert nested == [], f"the copied folder shows sub-folders {nested!r}"

    source, _ = _under(s3, bucket, "drafts/")
    want_source = sorted([("drafts/", 0)] + [(k, len(v)) for k, v in children.items()])
    assert source == want_source, f"the source folder now lists {source!r}, expected {want_source!r}"

    s3.copy_object(Bucket=bucket, Key="published/q1.txt",
                   CopySource={"Bucket": bucket, "Key": "drafts/q1.txt"})
    after, _ = _under(s3, bucket, "published/")
    assert after == [("published/", 0), ("published/q1.txt", len(children["drafts/q1.txt"]))], (
        f"after copying one child, published/ lists {after!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="published/q1.txt")["Body"].read()
    assert body == children["drafts/q1.txt"], f"the copied child read back as {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
