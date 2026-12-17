"""delete-object-on-slash-key-beside-folder-object-leaves-bucket-and-folder."""
from __future__ import annotations

import urllib.parse

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-object-on-slash-key-beside-folder-object-leaves-bucket-and-folder"
GROUP = "object-keys"
SERVICES = ["s3"]


def _path_client(ctx):
    """An S3 client that addresses buckets in the request path."""
    return ctx.client("s3", config=Config(s3={"addressing_style": "path"}))


def _capture_paths(s3, operation: str) -> list:
    """Every request path the client sends for ``operation``, in order."""
    seen: list = []

    def hook(request, **_):
        seen.append(urllib.parse.urlsplit(request.url).path)

    s3.meta.events.register(f"before-send.s3.{operation}", hook)
    return seen


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _keys(s3, bucket: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(obj["Key"] for page in pages for obj in page.get("Contents", []))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting the absent object key '/' (path /<bucket>//) beside a 'dir/' object answers 204:
    it is an object delete, not a bucket delete, so 'dir/' still lists and the bucket still exists.
    """
    s3 = _path_client(ctx)
    bucket = ctx.unique_name("sim2real-slashdel-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    put = s3.put_object(Bucket=bucket, Key="dir/", Body=b"")
    assert put["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"PutObject of 'dir/' answered {put['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert _keys(s3, bucket) == ["dir/"], f"before the delete the bucket listed {_keys(s3, bucket)!r}"

    paths = _capture_paths(s3, "DeleteObject")
    resp = s3.delete_object(Bucket=bucket, Key="/")
    assert paths == [f"/{bucket}//"], f"DeleteObject was sent to paths {paths!r}, not /<bucket>//"
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"DeleteObject on the absent key '/' answered HTTP {status!r}, expected 204"

    listed = _keys(s3, bucket)
    assert listed == ["dir/"], f"after deleting key '/' the bucket lists {listed!r}, expected ['dir/']"
    head = s3.head_object(Bucket=bucket, Key="dir/")
    assert head["ContentLength"] == 0, f"'dir/' now has ContentLength {head['ContentLength']!r}"
    hb = s3.head_bucket(Bucket=bucket)
    assert hb["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"HeadBucket after the delete answered {hb['ResponseMetadata']['HTTPStatusCode']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
