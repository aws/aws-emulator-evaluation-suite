"""update-build-renames-ready-build-and-keeps-its-upload."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-build-renames-ready-build-and-keeps-its-upload"
GROUP = "state"
SERVICES = ["gamelift"]

_BUILD_ID = re.compile(r"^build-[a-zA-Z0-9-]+$")
_NOT_ACCESSIBLE = (
    "Provided resource is not accessible. Please ensure that the S3 object is hosted in {region} region "
    "& the provided role has access to the file"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return max(15.0, min(cap, (left if left is not None else cap) - 60.0))


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _server_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("server.sh", "#!/bin/sh\necho game server placeholder\n")
        zf.writestr("readme.txt", "build content written by the check\n")
    return buf.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _delete_build_and_wait(gl, build_id: str, budget_s: float) -> None:
    gl.delete_build(BuildId=build_id)

    def gone() -> bool:
        try:
            gl.describe_build(BuildId=build_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _poll(gone, bool, budget_s, f"build {build_id} gone")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateBuild on a READY build returns and persists the new Name and Version while the id, ARN,
    status, operating system and uploaded size stay as they were; once deleted, the build refuses it.
    """
    gl = ctx.client("gamelift")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-glbuild-")
    key = "server/build.zip"
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=_server_zip())

    role = ctx.unique_name("sim2real-glbuild-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "gamelift.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    read_zip = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                       "Resource": f"arn:{partition}:s3:::{bucket}/{key}"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-build-zip", PolicyDocument=json.dumps(read_zip))

    original_name = ctx.unique_name("sim2real-build-")
    # fixed-wait: IAM propagation of the new role exposes no condition to poll.
    time.sleep(10)
    created = None
    for attempt in range(8):
        try:
            created = gl.create_build(
                Name=original_name, Version="1.0.0", OperatingSystem="AMAZON_LINUX_2023",
                ServerSdkVersion="5.2.0",
                StorageLocation={"Bucket": bucket, "Key": key, "RoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["Build"]
            break
        except ClientError as exc:
            # A role GameLift cannot assume yet is refused at once; only that refusal is retried.
            err = exc.response["Error"]
            propagating = err["Code"] == "InvalidRequestException" and err["Message"] == _NOT_ACCESSIBLE.format(
                region=ctx.region
            )
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    build_id = created["BuildId"]
    ctx.on_cleanup(_teardown(lambda: _delete_build_and_wait(gl, build_id, 120.0), "NotFoundException"))
    assert _BUILD_ID.match(build_id), f"CreateBuild returned a BuildId of unexpected shape: {build_id!r}"
    build_arn = created["BuildArn"]
    assert build_arn == f"arn:{partition}:gamelift:{ctx.region}:{ctx.account}:build/{build_id}", (
        f"BuildArn {build_arn!r} does not name build {build_id!r} in this account and Region"
    )

    def read_build() -> dict:
        build = gl.describe_build(BuildId=build_id)["Build"]
        assert build["Status"] != "FAILED", "a build from a readable zip in the check's own bucket ended FAILED"
        return build

    ready = _poll(read_build, lambda b: b["Status"] == "READY", _wait_s(ctx, 600.0), "build READY")
    assert ready["SizeOnDisk"] > 0, f"a READY build reports SizeOnDisk {ready['SizeOnDisk']!r}"

    new_name = ctx.unique_name("sim2real-renamed-")
    updated = gl.update_build(BuildId=build_id, Name=new_name, Version="2.5.1-hotfix")["Build"]
    expected = {
        "BuildId": build_id,
        "BuildArn": build_arn,
        "Name": new_name,
        "Version": "2.5.1-hotfix",
        "Status": "READY",
        "OperatingSystem": "AMAZON_LINUX_2023",
        "SizeOnDisk": ready["SizeOnDisk"],
    }
    echoed = {k: updated.get(k) for k in expected}
    assert echoed == expected, f"UpdateBuild returned {echoed!r}, expected {expected!r}"
    assert updated["CreationTime"] == ready["CreationTime"], (
        f"UpdateBuild changed CreationTime from {ready['CreationTime']!r} to {updated['CreationTime']!r}"
    )

    described = gl.describe_build(BuildId=build_id)["Build"]
    persisted = {k: described.get(k) for k in expected}
    assert persisted == expected, f"DescribeBuild after UpdateBuild read {persisted!r}, expected {expected!r}"

    listed = [
        b for page in gl.get_paginator("list_builds").paginate(Status="READY")
        for b in page["Builds"] if b["BuildId"] == build_id
    ]
    assert [(b["Name"], b["Version"]) for b in listed] == [(new_name, "2.5.1-hotfix")], (
        f"ListBuilds(Status=READY) showed the build as {[(b['Name'], b['Version']) for b in listed]!r}"
    )

    # Only the Version is sent: the Name set by the previous update is kept.
    partial = gl.update_build(BuildId=build_id, Version="3.0.0")["Build"]
    assert (partial["Name"], partial["Version"]) == (new_name, "3.0.0"), (
        f"a Version-only UpdateBuild left Name/Version {(partial['Name'], partial['Version'])!r}"
    )

    _delete_build_and_wait(gl, build_id, _wait_s(ctx, 120.0))
    got = _refusal(lambda: gl.update_build(BuildId=build_id, Name=original_name))
    assert got == ("NotFoundException", f"Build ({build_id}) not found"), (
        f"UpdateBuild on the deleted build answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
