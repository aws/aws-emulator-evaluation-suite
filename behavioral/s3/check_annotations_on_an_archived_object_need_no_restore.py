"""annotations-on-an-archived-object-need-no-restore."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotations-on-an-archived-object-need-no-restore"
GROUP = "annotations"
SERVICES = ["s3"]

_ARCHIVED_READ = ("InvalidObjectState", "The operation is not valid for the object's storage class")
_GONE = ("NoSuchAnnotation", "The specified annotation does not exist.")


def _drop(s3, bucket: str):
    """A cleanup deleting each object version and the bucket; NoSuchBucket counts as done."""

    def run_it() -> None:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return run_it


def _refused(call) -> tuple:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, but returned {result!r}")


def _listed(s3, bucket: str, key: str) -> dict:
    """Annotation name -> Size for every annotation on ``key``, across all pages."""
    found = {}
    for page in s3.get_paginator("list_object_annotations").paginate(Bucket=bucket, Key=key):
        for entry in page.get("Annotations", []):
            found[entry["AnnotationName"]] = int(entry["Size"])
    return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An object in the GLACIER class takes, serves, lists and drops annotations without a restore,
    while GetObject on it is still refused and no restore is started by the annotation calls.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annarch-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "vault/scan-0042.tif"
    stored = s3.put_object(Bucket=bucket, Key=key, Body=b"II*\x00archived-scan", StorageClass="GLACIER")
    etag = stored["ETag"]

    note = '{"reviewer": "records-team", "status": "cleared"}'.encode()
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="review", AnnotationPayload=note)
    s3.put_object_annotation(Bucket=bucket, Key=key, AnnotationName="box-label",
                             AnnotationPayload=b"shelf 7")

    served = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="review")
    body = served["AnnotationPayload"].read()
    assert body == note, f"the archived object's annotation read back {body!r}, not {note!r}"

    names = _listed(s3, bucket, key)
    assert names == {"review": len(note), "box-label": len(b"shelf 7")}, (
        f"the archived object lists annotations {names!r}"
    )

    got = _refused(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert got == _ARCHIVED_READ, f"GetObject on the unrestored archived object answered {got!r}"

    s3.delete_object_annotation(Bucket=bucket, Key=key, AnnotationName="box-label")
    gone = _refused(lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="box-label"))
    assert gone == _GONE, f"the deleted annotation on the archived object read back {gone!r}"
    remaining = _listed(s3, bucket, key)
    assert remaining == {"review": len(note)}, f"after the delete the object lists {remaining!r}"

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("StorageClass") == "GLACIER", (
        f"after the annotation calls the object reports StorageClass={head.get('StorageClass')!r}"
    )
    assert "Restore" not in head, f"the annotation calls started a restore: {head['Restore']!r}"
    assert head["ETag"] == etag, f"the annotation writes changed the ETag from {etag!r} to {head['ETag']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
