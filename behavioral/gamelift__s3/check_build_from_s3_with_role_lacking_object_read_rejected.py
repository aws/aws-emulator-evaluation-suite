"""build-from-s3-with-role-lacking-object-read-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-from-s3-with-role-lacking-object-read-rejected"
GROUP = "builds"
SERVICES = ["gamelift", "s3"]

_KEY = "drops/build-candidate.zip"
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


def _candidate() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("start-server.sh", "#!/bin/sh\necho candidate build\n")
        zf.writestr("config/ports.txt", "7777\n")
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


def _builds_named(gl, name: str) -> list:
    pages = gl.get_paginator("list_builds").paginate()
    return [b["BuildId"] for page in pages for b in page["Builds"] if b["Name"] == name]


def _refused(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateBuild to be refused, but it succeeded: {result!r}")


def _accepted(gl, request: dict, waiting: set) -> dict:
    """CreateBuild retried only on the refusals a role still propagating to GameLift returns."""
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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBuild from an S3 object through a role GameLift may assume but that grants no object
    read is refused at once and leaves no build; once the role may read it, the build reaches READY.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/developerguide/security_iam_id-based-policy-examples.html
    """
    gl = ctx.client("gamelift")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-gln-")
    bucket = name.lower()

    conf = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **conf)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})
    body = _candidate()
    s3.put_object(Bucket=bucket, Key=_KEY, Body=body)

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "gamelift.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": name}])["Role"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))

    def _drop_named() -> None:
        for stray in _builds_named(gl, name):
            _teardown(lambda b=stray: gl.delete_build(BuildId=b), "NotFoundException")()

    ctx.on_cleanup(_drop_named)
    request = {"Name": name, "Version": "rc1", "OperatingSystem": "AMAZON_LINUX_2023",
               "ServerSdkVersion": "5.2.0", "Tags": [{"Key": "sim2real", "Value": name}],
               "StorageLocation": {"Bucket": bucket, "Key": _KEY, "RoleArn": role["Arn"]}}
    inaccessible = ("Provided resource is not accessible. Please ensure that the S3 object is "
                    f"hosted in {ctx.region} region & the provided role has access to the file")

    # The role carries no policy at all; only its trust may still be reaching GameLift.
    got = None
    for attempt in range(8):
        got = _refused(lambda: gl.create_build(**request))
        if got != ("InvalidRequestException", _UNASSUMABLE):
            break
        time.sleep(min(2 ** attempt, 10))
    want = ("InvalidRequestException", inaccessible)
    assert got == want, f"role without object read: expected {want!r}, got {got!r}"
    assert _builds_named(gl, name) == [], "the refused CreateBuild left a build behind"

    iam.put_role_policy(RoleName=name, PolicyName="read-candidate", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"arn:aws:s3:::{bucket}/{_KEY}"}]}))
    out = _accepted(gl, request, {_UNASSUMABLE, inaccessible})
    build_id = out["Build"]["BuildId"]
    ctx.on_cleanup(_teardown(lambda: gl.delete_build(BuildId=build_id), "NotFoundException"))
    assert re.fullmatch(r"build-[0-9a-f-]{36}", build_id), f"build id has shape {build_id!r}"

    left = ctx.time_left()
    cap = 300.0 if left is None else max(5.0, min(300.0, left - 60.0))
    deadline = time.monotonic() + cap
    build = gl.describe_build(BuildId=build_id)["Build"]
    while build["Status"] not in ("READY", "FAILED"):
        assert time.monotonic() < deadline, f"build still {build['Status']!r} after {cap:.0f}s"
        time.sleep(2)
        build = gl.describe_build(BuildId=build_id)["Build"]
    seen = (build["Status"], build["SizeOnDisk"])
    assert seen == ("READY", len(body)), (
        f"with object read granted the build reads {seen!r}, expected ('READY', {len(body)})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
