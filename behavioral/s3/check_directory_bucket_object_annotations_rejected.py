"""directory-bucket-object-annotations-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-object-annotations-rejected"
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

_NOT_SUPPORTED = ("NotImplemented", "This bucket does not support Object Annotation.")
_KEY = "ledger/2026/entry.json"
_NAME = "review-state"
_PAYLOAD = b'{"reviewer":"a","state":"approved"}'


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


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
    """Every object-annotation call on a directory bucket answers 501 NotImplemented with its exact
    message and the object stays intact, while the same annotation lands on a general-purpose bucket.
    """
    s3 = ctx.client("s3")
    control_plane = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    plain = ctx.unique_name("sim2real-behav-annot-gp-")
    params = {"Bucket": plain}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    control_plane.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(control_plane, plain, True))
    control_plane.put_bucket_tagging(
        Bucket=plain, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone ids are listed for region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-behav-annot-dir-")
    directory, refused = None, []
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
        directory = name
        break
    assert directory, f"no zone accepted a directory bucket: {refused!r}"

    s3.put_object(Bucket=plain, Key=_KEY, Body=b"ledger-body")
    s3.put_object(Bucket=directory, Key=_KEY, Body=b"ledger-body")

    # Positive control: the identical annotation on a general-purpose bucket is stored and read back.
    s3.put_object_annotation(Bucket=plain, Key=_KEY, AnnotationName=_NAME, AnnotationPayload=_PAYLOAD)
    stored = s3.get_object_annotation(Bucket=plain, Key=_KEY, AnnotationName=_NAME)
    got = stored["AnnotationPayload"].read()
    assert got == _PAYLOAD, f"the general-purpose annotation read back {got!r}, expected {_PAYLOAD!r}"

    put = _refusal(lambda: s3.put_object_annotation(
        Bucket=directory, Key=_KEY, AnnotationName=_NAME, AnnotationPayload=_PAYLOAD))
    assert put == (*_NOT_SUPPORTED, 501), f"PutObjectAnnotation on a directory bucket gave {put!r}"

    read = _refusal(lambda: s3.get_object_annotation(Bucket=directory, Key=_KEY, AnnotationName=_NAME))
    assert read == (*_NOT_SUPPORTED, 501), f"GetObjectAnnotation on a directory bucket gave {read!r}"

    listed = _refusal(lambda: s3.list_object_annotations(Bucket=directory, Key=_KEY))
    assert listed == (*_NOT_SUPPORTED, 501), f"ListObjectAnnotations on a directory bucket gave {listed!r}"

    dropped = _refusal(lambda: s3.delete_object_annotation(
        Bucket=directory, Key=_KEY, AnnotationName=_NAME))
    assert dropped == (*_NOT_SUPPORTED, 501), (
        f"DeleteObjectAnnotation on a directory bucket gave {dropped!r}"
    )

    body = s3.get_object(Bucket=directory, Key=_KEY)["Body"].read()
    assert body == b"ledger-body", f"the directory-bucket object read back {body!r} after the refusals"

    names = [a["AnnotationName"] for a in
             s3.list_object_annotations(Bucket=plain, Key=_KEY).get("Annotations", [])]
    assert names == [_NAME], f"the general-purpose object lists annotations {names!r}, expected [{_NAME!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
