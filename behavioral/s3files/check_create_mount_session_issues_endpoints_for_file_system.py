"""create-mount-session-issues-endpoints-for-file-system."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-mount-session-issues-endpoints-for-file-system"
GROUP = "mount-session"
SERVICES = ["s3files"]

# A new file system takes minutes to become available.
_PROVISION_BUDGET_S = 900
_MARK = {"Key": "mount-session-check", "Value": "s3files-mount-session"}
# The file system id form the service model declares for an id CreateFileSystem assigns.
_FS_ID = re.compile(r"fs-[0-9a-f]{17,40}")
_IPV4 = re.compile(r"^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$")


def _seconds(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    """A wait bound under what the runner has left, never below ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 45.0))


def _undo(action, *gone_codes: str):
    """A cleanup that runs ``action`` and treats only ``gone_codes`` as already deleted."""

    def _do() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _do


def _settle(read, finished, what: str, limit_s: float):
    """Read until ``finished(answer)`` holds, backing off from 2 s; fail naming ``what``."""
    stop = time.monotonic() + limit_s
    pause = 2.0
    while True:
        answer = read()
        if finished(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not settle within {limit_s:.0f}s; last read {answer!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _until_missing(read, missing_code: str, what: str, limit_s: float) -> None:
    """Read until the call answers ``missing_code``; any other error is raised."""
    stop = time.monotonic() + limit_s
    pause = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing_code:
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{what} was still readable {limit_s:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


_CONFIGURING = "The file system is still being configured. Please try again later."


def _session_once_ready(ctx, fs, **request):
    """CreateMountSession, retried while a newly available file system is still being configured."""
    stop = time.monotonic() + _seconds(ctx, 600.0)
    pause = 2.0
    for attempt in range(10):
        try:
            return fs.create_mount_session(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            busy = err["Code"] == "ConflictException" and err.get("Message") == _CONFIGURING
            if not busy or attempt == 9 or time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    raise AssertionError("unreachable: the retry loop returns or raises")


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _available_file_system(ctx, s3, iam, fs) -> str:
    """A file system over a new versioned bucket, through a role only the service may assume."""
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    bucket = ctx.unique_name("mntsess-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_and_drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_MARK]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    role = ctx.unique_name("mntsess-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "elasticfilesystem.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_MARK]
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:ListBucket", "s3:ListBucketVersions", "s3:GetObject*",
                       "s3:PutObject*", "s3:DeleteObject*", "s3:AbortMultipartUpload"],
            "Resource": [bucket_arn, f"{bucket_arn}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_undo(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="bucket-access"), "NoSuchEntity"
    ))

    # IAM reaches the service with a delay no read reports, so the create is retried a few times.
    created = None
    for attempt in range(8):
        try:
            created = fs.create_file_system(
                bucket=bucket_arn, roleArn=role_arn,
                tags=[{"key": _MARK["Key"], "value": _MARK["Value"]}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException",
                                                     "ResourceNotFoundException") or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    fs_id = created["fileSystemId"]
    assert isinstance(fs_id, str) and _FS_ID.fullmatch(fs_id), (
        f"CreateFileSystem returned a file system id not shaped fs-<17 to 40 hex digits> "
        f"({len(str(fs_id))} characters)"
    )

    def _drop_file_system() -> None:
        _undo(lambda: fs.delete_file_system(fileSystemId=fs_id), "ResourceNotFoundException")()
        _until_missing(lambda: fs.get_file_system(fileSystemId=fs_id), "ResourceNotFoundException",
                       "the file system", _seconds(ctx, 300.0))

    ctx.on_cleanup(_drop_file_system)
    state = _settle(lambda: fs.get_file_system(fileSystemId=fs_id),
                    lambda r: r["status"] != "creating", "the file system",
                    _seconds(ctx, _PROVISION_BUDGET_S))
    assert state["status"] == "available", (
        f"the file system settled at {state['status']!r}, not 'available'"
    )
    return fs_id


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateMountSession on an available file system issues a set of distinct endpoints in the
    Region's zones, each with a port, a mount token and an issue time, and echoes the preferred
    zone only when the request names one.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fs = ctx.client("s3files")
    fs_id = _available_file_system(ctx, s3, iam, fs)
    created_at = fs.get_file_system(fileSystemId=fs_id)["creationTime"]

    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    region_zone_ids = {z["ZoneId"] for z in zones}
    assert region_zone_ids, "the Region reported no available Availability Zone"
    preferred = sorted(region_zone_ids)[0]

    session = _session_once_ready(
        ctx, fs, fileSystemId=fs_id, preferredAvailabilityZoneId=preferred,
        networkOrigin="AWS_NETWORK",
    )
    assert session.get("fileSystemId") == fs_id, (
        f"the session names file system {session.get('fileSystemId')!r}, not the one requested"
    )
    assert session.get("preferredAvailabilityZoneId") == preferred, (
        f"the session echoes preferred zone {session.get('preferredAvailabilityZoneId')!r}, "
        f"expected {preferred!r}"
    )
    endpoints = session.get("endpoints") or []
    # The token is a credential: failure messages describe endpoints without it.
    shown = [{k: v for k, v in e.items() if k != "mountToken"} for e in endpoints]
    assert endpoints, "the session returned no endpoints"
    addresses = [e.get("ipv4Address") for e in endpoints]
    assert len(set(addresses)) == len(addresses), f"the endpoints repeat an address: {shown!r}"
    for endpoint, view in zip(endpoints, shown):
        address = endpoint.get("ipv4Address")
        assert isinstance(address, str) and _IPV4.match(address) and all(
            int(octet) <= 255 for octet in address.split(".")
        ), f"endpoint {view!r} carries no IPv4 address"
        assert endpoint.get("availabilityZoneId") in region_zone_ids, (
            f"endpoint {view!r} names a zone outside the Region's {sorted(region_zone_ids)!r}"
        )
        port = endpoint.get("port")
        assert isinstance(port, int) and 0 < port < 65536, f"endpoint {view!r} carries no port"
        token = endpoint.get("mountToken")
        assert isinstance(token, str) and 0 < len(token) <= 4096, (
            f"endpoint {view!r} carries no mount token of 1 to 4096 characters "
            f"(type {type(token).__name__})"
        )
        issued = endpoint.get("issuedAt")
        assert isinstance(issued, datetime.datetime), f"endpoint {view!r} has no issue time"
        assert issued >= created_at - datetime.timedelta(seconds=5), (
            f"endpoint {view!r} was issued before the file system was created at {created_at!r}"
        )

    unpinned = fs.create_mount_session(fileSystemId=fs_id, networkOrigin="AWS_NETWORK")
    assert unpinned.get("fileSystemId") == fs_id, (
        f"the second session names file system {unpinned.get('fileSystemId')!r}"
    )
    assert "preferredAvailabilityZoneId" not in unpinned, (
        f"a session requested with no preferred zone echoes "
        f"{unpinned.get('preferredAvailabilityZoneId')!r}"
    )
    assert unpinned.get("endpoints"), "the session requested with no preferred zone has no endpoints"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
