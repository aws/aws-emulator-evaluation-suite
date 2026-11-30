"""get-object-attributes-directory-bucket-non-null-version-id-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-attributes-directory-bucket-non-null-version-id-rejected"
GROUP = "directory-bucket-object-attributes"
SERVICES = ["s3"]

# Regions and the AZ IDs where directory buckets live (S3 user guide, S3 Express One Zone
# Availability Zones and Regions).
_DIRECTORY_ZONES = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-1": ("usw1-az1",),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "eu-central-1": ("euc1-az1", "euc1-az2"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
    "ap-northeast-2": ("apne2-az3",),
    "ap-southeast-1": ("apse1-az1",),
    "ap-southeast-2": ("apse2-az1",),
}

_KEY = "reports/attributes.txt"
_BODY = b"object whose attributes are read back\n" * 25
_ASKED = ["ETag", "ObjectSize", "StorageClass"]
# A general-purpose-bucket-shaped version id: directory buckets accept only the literal "null".
_FOREIGN_VERSION = "3sL4kqtJlcpXroDTDmJ.rmSpXd3dIbrHY"


def _delete_bucket_and_objects(s3, ctl, bucket):
    def go():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents") or []:
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
            ctl.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return go


def _make_directory_bucket(ctx, s3, ctl):
    zones = _DIRECTORY_ZONES.get(ctx.region)
    assert zones, f"no directory-bucket AZ IDs are listed for region {ctx.region!r}"
    base = ctx.unique_name("sim2real-dbattr")
    refused = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            ctl.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            })
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_delete_bucket_and_objects(s3, ctl, name))
        return name
    raise AssertionError(f"no listed zone created the directory bucket: {refused!r}")


def _attributes(s3, bucket, **extra):
    r = s3.get_object_attributes(Bucket=bucket, Key=_KEY, ObjectAttributes=_ASKED, **extra)
    return {"ETag": r.get("ETag"), "ObjectSize": r.get("ObjectSize"),
            "StorageClass": r.get("StorageClass")}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetObjectAttributes on a directory bucket answers for VersionId "null" exactly as for no
    version, and refuses any other version id because directory buckets keep no versions.
    """
    s3 = ctx.client("s3")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    bucket = _make_directory_bucket(ctx, s3, ctl)

    put = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)
    # A directory bucket's GetObjectAttributes ETag is the quoted value PutObject returned.
    want = {"ETag": put["ETag"], "ObjectSize": len(_BODY),
            "StorageClass": "EXPRESS_ONEZONE"}

    plain = _attributes(s3, bucket)
    assert plain == want, f"GetObjectAttributes without a version returned {plain!r}, want {want!r}"
    with_null = _attributes(s3, bucket, VersionId="null")
    assert with_null == want, (
        f'GetObjectAttributes with VersionId "null" returned {with_null!r}, want {want!r}')

    try:
        answered = _attributes(s3, bucket, VersionId=_FOREIGN_VERSION)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
    else:
        raise AssertionError(f"a non-null version id on a directory bucket answered {answered!r}")
    want_err = ("InvalidArgument", "Invalid version id specified")
    assert got == want_err, f"GetObjectAttributes with a version id raised {got!r}, want {want_err!r}"

    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head["ContentLength"] == len(_BODY), (
        f"the object read back as {head['ContentLength']!r} bytes after the refusal, want {len(_BODY)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
