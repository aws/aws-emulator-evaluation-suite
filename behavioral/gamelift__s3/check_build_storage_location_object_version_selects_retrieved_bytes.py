"""build-storage-location-object-version-selects-retrieved-bytes."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-storage-location-object-version-selects-retrieved-bytes"
GROUP = "builds"
SERVICES = ["gamelift", "s3"]

_KEY = "releases/server.zip"
_UNASSUMABLE = "GameLift cannot assume the role, access denied"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _release(tag: str, padding: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("server.sh", f"#!/bin/sh\necho release {tag}\n")
        zf.writestr("content/blob.bin", "z" * padding)
    return buf.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _create_build(gl, request: dict, region: str) -> dict:
    """CreateBuild, retried only while a new role's trust or policy has not yet reached GameLift."""
    waiting = {_UNASSUMABLE, "Provided resource is not accessible. Please ensure that the S3 "
               f"object is hosted in {region} region & the provided role has access to the file"}
    for attempt in range(8):
        try:
            return gl.create_build(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or err["Message"] not in waiting \
                    or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _ready(gl, build_id: str, ctx) -> dict:
    """DescribeBuild polled to READY or FAILED, bounded by the check's budget."""
    left = ctx.time_left()
    cap = 300.0 if left is None else max(5.0, min(300.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        build = gl.describe_build(BuildId=build_id)["Build"]
        if build["Status"] in ("READY", "FAILED"):
            return build
        assert time.monotonic() < deadline, f"build still {build['Status']!r} after {cap:.0f}s"
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A build whose StorageLocation names an older ObjectVersion of a versioned S3 object stores
    that version's bytes, and one naming no version stores the latest, each read as SizeOnDisk.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_S3Location.html
    """
    gl = ctx.client("gamelift")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-glv-")
    bucket = name.lower()

    conf = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **conf)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    older, newer = _release("one", 300), _release("two", 2000)
    v_old = s3.put_object(Bucket=bucket, Key=_KEY, Body=older)["VersionId"]
    v_new = s3.put_object(Bucket=bucket, Key=_KEY, Body=newer)["VersionId"]
    assert v_old != v_new and v_old and v_new, "versioned puts returned no distinct version ids"
    latest = s3.head_object(Bucket=bucket, Key=_KEY)
    assert (latest["VersionId"], latest["ContentLength"]) == (v_new, len(newer)), (
        f"latest object is {latest['ContentLength']} bytes; the second put held {len(newer)}"
    )

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "gamelift.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": name}])["Role"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="fetch-release", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"arn:aws:s3:::{bucket}/{_KEY}"}]}))

    cases = (("pinned", {"ObjectVersion": v_old}, len(older)), ("latest", {}, len(newer)))
    for label, extra, size in cases:
        location = {"Bucket": bucket, "Key": _KEY, "RoleArn": role["Arn"], **extra}
        build_name = f"{name}-{label}"
        out = _create_build(gl, {"Name": build_name, "Version": label,
                                 "OperatingSystem": "AMAZON_LINUX_2023",
                                 "ServerSdkVersion": "5.2.0", "StorageLocation": location,
                                 "Tags": [{"Key": "sim2real", "Value": build_name}]},
                           ctx.region)
        build_id = out["Build"]["BuildId"]
        ctx.on_cleanup(_teardown(lambda b=build_id: gl.delete_build(BuildId=b),
                                 "NotFoundException"))
        assert re.fullmatch(r"build-[0-9a-f-]{36}", build_id), f"build id has shape {build_id!r}"
        echoed = out["StorageLocation"].get("ObjectVersion")
        assert echoed == extra.get("ObjectVersion"), (
            f"{label} build echoed ObjectVersion {echoed!r}, expected {extra.get('ObjectVersion')!r}"
        )
        build = _ready(gl, build_id, ctx)
        seen = (build["Status"], build["SizeOnDisk"])
        assert seen == ("READY", size), (
            f"{label} build reads {seen!r}; the version it should fetch holds {size} bytes"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
