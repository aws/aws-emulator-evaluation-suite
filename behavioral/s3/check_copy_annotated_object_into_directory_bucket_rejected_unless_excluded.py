"""copy-annotated-object-into-directory-bucket-rejected-unless-excluded."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-annotated-object-into-directory-bucket-rejected-unless-excluded"
GROUP = "directory-bucket-annotations"
SERVICES = ["s3"]

# Physical zone ids (identical in every account) that host S3 Express One Zone, per Region.
_EXPRESS_ZONES = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "eu-central-1": ("euc1-az1", "euc1-az2"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

_SOURCE_KEY = "intake/scan-0042.txt"
_BODY = b"scanned page forty-two"
_REFUSED = ("NotImplemented", "Annotations are not supported for S3 directory buckets.", 501)


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the copy was expected to be refused but returned {out!r}")


def _head_status(s3, bucket, key):
    """HTTP status of HeadObject: 200 when the key exists, the error status otherwise."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _drop_bucket(s3, bucket, versioned):
    """Delete every object (and version) in ``bucket``, then the bucket; a missing bucket is gone."""
    try:
        if versioned:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                    s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        else:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents") or []:
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Copying an annotated object into a directory bucket is refused 501 under the default and the
    COPY annotation directive, writing nothing, while the EXCLUDE directive copies the bytes.
    """
    s3 = ctx.client("s3")
    control_plane = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    source = ctx.unique_name("sim2real-behav-cpann-src-")
    params = {"Bucket": source}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    control_plane.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(control_plane, source, True))
    control_plane.put_bucket_tagging(
        Bucket=source, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone ids are listed for region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-behav-cpann-dir-")
    target, refused = None, []
    for zone in zones:
        name = f"{stem}--{zone}--x-s3"
        try:
            control_plane.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            )
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b, False))
        target = name
        break
    assert target, f"no zone accepted a directory bucket: {refused!r}"

    s3.put_object(Bucket=source, Key=_SOURCE_KEY, Body=_BODY)
    s3.put_object_annotation(
        Bucket=source, Key=_SOURCE_KEY, AnnotationName="ocr-confidence", AnnotationPayload=b"0.97"
    )
    copy_source = {"Bucket": source, "Key": _SOURCE_KEY}

    implicit = _refusal(lambda: s3.copy_object(
        Bucket=target, Key="implicit.txt", CopySource=copy_source))
    assert implicit == _REFUSED, f"a copy with no annotation directive gave {implicit!r}"
    assert _head_status(s3, target, "implicit.txt") == 404, "the refused default copy left an object"

    explicit = _refusal(lambda: s3.copy_object(
        Bucket=target, Key="explicit.txt", CopySource=copy_source, AnnotationDirective="COPY"))
    assert explicit == _REFUSED, f"a copy with AnnotationDirective=COPY gave {explicit!r}"
    assert _head_status(s3, target, "explicit.txt") == 404, "the refused COPY copy left an object"

    s3.copy_object(Bucket=target, Key="excluded.txt", CopySource=copy_source,
                   AnnotationDirective="EXCLUDE")
    copied = s3.get_object(Bucket=target, Key="excluded.txt")["Body"].read()
    assert copied == _BODY, f"the EXCLUDE copy holds {copied!r}, expected the source bytes {_BODY!r}"

    names = [a["AnnotationName"] for a in
             s3.list_object_annotations(Bucket=source, Key=_SOURCE_KEY).get("Annotations", [])]
    assert names == ["ocr-confidence"], f"the source object's annotations became {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
