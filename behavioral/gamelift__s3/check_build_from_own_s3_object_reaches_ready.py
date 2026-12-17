"""build-from-own-s3-object-reaches-ready."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-from-own-s3-object-reaches-ready"
GROUP = "builds"
SERVICES = ["gamelift", "s3"]

_KEY = "server/build.zip"
_SDK = "5.2.0"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive() -> bytes:
    """A small zip holding a launch script and a data file the check writes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("start.sh", "#!/bin/sh\necho game server placeholder\n")
        zf.writestr("data/levels.txt", "level-1\nlevel-2\n")
    return buf.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _create_build(gl, **request) -> dict:
    """CreateBuild, retried while the new role's trust has not yet reached GameLift."""
    for attempt in range(8):
        try:
            return gl.create_build(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _build_status(gl, build_id: str) -> str:
    return gl.describe_build(BuildId=build_id)["Build"]["Status"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A build created from the caller's own S3 object through a role GameLift assumes reaches
    READY, echoes that storage location, and reports the object's byte length as SizeOnDisk.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/developerguide/gamelift-build-cli-uploading-create-build.html
    """
    gl = ctx.client("gamelift")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-glb-")
    bucket = name.lower()

    conf = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **conf)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_archive())

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "gamelift.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": name}])["Role"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, name), "NoSuchEntity"))
    read_object = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectMetadata"],
        "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="read-build", PolicyDocument=json.dumps(read_object))

    location = {"Bucket": bucket, "Key": _KEY, "RoleArn": role["Arn"]}
    out = _create_build(gl, Name=name, Version="1.0.0", OperatingSystem="AMAZON_LINUX_2023",
                        ServerSdkVersion=_SDK, StorageLocation=location,
                        Tags=[{"Key": "sim2real", "Value": name}])
    build_id = out["Build"]["BuildId"]
    ctx.on_cleanup(_teardown(lambda: gl.delete_build(BuildId=build_id), "NotFoundException"))
    echoed = {k: out["StorageLocation"].get(k) for k in location}
    assert echoed == location, f"create echoed storage location {echoed!r}, expected {location!r}"
    assert "UploadCredentials" not in out, "a build with a storage location returned upload credentials"

    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(5.0, min(600.0, left - 60.0)))
    status = _build_status(gl, build_id)
    while status not in ("READY", "FAILED"):
        assert time.monotonic() < deadline, f"build still {status!r} at the deadline"
        time.sleep(2)
        status = _build_status(gl, build_id)
    assert status == "READY", f"build from the caller's S3 object reached {status!r}, expected READY"

    build = gl.describe_build(BuildId=build_id)["Build"]
    stored = s3.head_object(Bucket=bucket, Key=_KEY)["ContentLength"]
    fields = (build["Name"], build["OperatingSystem"], build["ServerSdkVersion"], build["SizeOnDisk"])
    assert fields == (name, "AMAZON_LINUX_2023", _SDK, stored), (
        f"DescribeBuild read {fields!r}; the S3 object holds {stored} bytes"
    )
    pages = gl.get_paginator("list_builds").paginate(Status="READY")
    ready = [b["BuildId"] for p in pages for b in p["Builds"] if b["Name"] == name]
    assert ready == [build_id], f"ListBuilds(READY) holds {len(ready)} builds with this name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
