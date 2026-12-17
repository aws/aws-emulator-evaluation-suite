"""post-object-form-without-a-storage-class-lands-in-the-bucket-default."""
from __future__ import annotations

import requests
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-object-form-without-a-storage-class-lands-in-the-bucket-default"
GROUP = "bucket-default-storage-class"
SERVICES = ["s3"]

_PLAIN_KEY = "uploads/form-plain.csv"
_PINNED_KEY = "uploads/form-pinned.csv"
_BEFORE_KEY = "uploads/form-before-default.csv"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless it names a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_remove(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _form_upload(ctx, form: dict, filename: str, data: bytes) -> requests.Response:
    """POST a browser form to the URL the SDK signed it for, following one regional redirect."""
    url = form["url"]
    for _ in range(2):
        resp = requests.post(
            url,
            data=dict(form["fields"]),
            files={"file": (filename, data)},
            timeout=60,
            verify=ctx.http_verify,
            allow_redirects=False,
        )
        moved = resp.headers.get("Location") if resp.status_code == 307 else None
        if not moved:
            return resp
        url = ctx.endpoint_url(moved)
    return resp


def _class_of(s3, bucket: str, key: str) -> str:
    # HeadObject omits x-amz-storage-class for an object stored as STANDARD.
    return s3.head_object(Bucket=bucket, Key=key).get("StorageClass", "STANDARD")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A POST Object form with no storage class field is stored in the bucket's default class, a
    form that names a class keeps it, and an object written before the default changed keeps its own.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-default-storage-class.html
    """
    s3 = ctx.client("s3")
    signer = ctx.client("s3", config=Config(signature_version="s3v4"))
    bucket = ctx.unique_name("sim2real-dscpost-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_remove(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_BEFORE_KEY, Body=b"day,count\n0,0\n")
    s3.put_bucket_default_storage_class(
        Bucket=bucket,
        DefaultStorageClassConfiguration={"DefaultStorageClass": "INTELLIGENT_TIERING"},
    )
    stored = s3.get_bucket_default_storage_class(Bucket=bucket)
    default = stored["DefaultStorageClassConfiguration"]["DefaultStorageClass"]
    assert default == "INTELLIGENT_TIERING", f"the bucket default read back as {default!r}"

    plain_body = b"day,count\n1,17\n"
    plain_form = signer.generate_presigned_post(Bucket=bucket, Key=_PLAIN_KEY, ExpiresIn=600)
    plain = _form_upload(ctx, plain_form, "form-plain.csv", plain_body)
    assert plain.status_code == 204, (
        f"the form without a storage class answered {plain.status_code}: {plain.text[:300]!r}"
    )

    pinned_body = b"day,count\n2,23\n"
    pinned_form = signer.generate_presigned_post(
        Bucket=bucket,
        Key=_PINNED_KEY,
        Fields={"x-amz-storage-class": "STANDARD"},
        Conditions=[{"x-amz-storage-class": "STANDARD"}],
        ExpiresIn=600,
    )
    pinned = _form_upload(ctx, pinned_form, "form-pinned.csv", pinned_body)
    assert pinned.status_code == 204, (
        f"the form naming STANDARD answered {pinned.status_code}: {pinned.text[:300]!r}"
    )

    plain_class = _class_of(s3, bucket, _PLAIN_KEY)
    assert plain_class == "INTELLIGENT_TIERING", (
        f"a form with no storage class field was stored as {plain_class!r}, not the bucket default"
    )
    pinned_class = _class_of(s3, bucket, _PINNED_KEY)
    assert pinned_class == "STANDARD", (
        f"a form naming STANDARD was stored as {pinned_class!r}; the form field should win"
    )
    before_class = _class_of(s3, bucket, _BEFORE_KEY)
    assert before_class == "STANDARD", (
        f"an object written before the default changed now reads {before_class!r}"
    )

    listed = {
        item["Key"]: item["StorageClass"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for item in page.get("Contents", [])
    }
    expected = {
        _BEFORE_KEY: "STANDARD",
        _PLAIN_KEY: "INTELLIGENT_TIERING",
        _PINNED_KEY: "STANDARD",
    }
    assert listed == expected, f"ListObjectsV2 reported classes {listed!r}, expected {expected!r}"

    body = s3.get_object(Bucket=bucket, Key=_PLAIN_KEY)["Body"].read()
    assert body == plain_body, f"the defaulted form upload read back {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
