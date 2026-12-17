"""build-with-role-gamelift-cannot-assume-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-with-role-gamelift-cannot-assume-rejected"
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateBuild to be refused, but it succeeded: {result!r}")


def _named(gl, name: str) -> list:
    pages = gl.get_paginator("list_builds").paginate()
    return [b["BuildId"] for p in pages for b in p["Builds"] if b["Name"] == name]


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _build_status(gl, build_id: str) -> str:
    return gl.describe_build(BuildId=build_id)["Build"]["Status"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBuild from an S3 object refuses a role whose trust policy omits GameLift with
    InvalidRequestException and creates no build; once the role trusts GameLift it reaches READY.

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

    # The role trusts only EC2, so GameLift can never assume it.
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"),
                           Tags=[{"Key": "sim2real", "Value": name}])["Role"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, name), "NoSuchEntity"))
    read_object = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectMetadata"],
        "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="read-build", PolicyDocument=json.dumps(read_object))

    def _drop_named() -> None:
        for leftover in _named(gl, name):
            _teardown(lambda b=leftover: gl.delete_build(BuildId=b), "NotFoundException")()

    ctx.on_cleanup(_drop_named)
    request = {"Name": name, "Version": "1.0.0", "OperatingSystem": "AMAZON_LINUX_2023",
               "ServerSdkVersion": _SDK, "Tags": [{"Key": "sim2real", "Value": name}],
               "StorageLocation": {"Bucket": bucket, "Key": _KEY, "RoleArn": role["Arn"]}}
    got = _refusal(lambda: gl.create_build(**request))
    want = ("InvalidRequestException", "GameLift cannot assume the role, access denied")
    assert got == want, f"untrusted role: expected {want!r}, got {got!r}"
    assert _named(gl, name) == [], "the refused CreateBuild left a build behind"

    iam.update_assume_role_policy(RoleName=name, PolicyDocument=_trust("gamelift.amazonaws.com"))
    build_id = _create_build(gl, **request)["Build"]["BuildId"]
    ctx.on_cleanup(_teardown(lambda: gl.delete_build(BuildId=build_id), "NotFoundException"))
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(5.0, min(600.0, left - 60.0)))
    status = _build_status(gl, build_id)
    while status not in ("READY", "FAILED"):
        assert time.monotonic() < deadline, f"build still {status!r} at the deadline"
        time.sleep(2)
        status = _build_status(gl, build_id)
    assert status == "READY", f"build with the trusted role reached {status!r}, expected READY"
    assert _named(gl, name) == [build_id], "ListBuilds should hold exactly the accepted build"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
