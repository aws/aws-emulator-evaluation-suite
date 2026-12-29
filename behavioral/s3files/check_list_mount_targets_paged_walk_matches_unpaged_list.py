"""list-mount-targets-paged-walk-matches-unpaged-list."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-mount-targets-paged-walk-matches-unpaged-list"
GROUP = "pagination"
SERVICES = ["s3files"]

_TAG = {"key": "sim2real", "value": CHECK}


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


def _wait_for(read, done, what, *, budget_s, ctx=None):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out.

    Given ``ctx``, the wait also ends inside the check's remaining time.
    """
    left = ctx.time_left() if ctx is not None else None
    if left is not None:
        budget_s = max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _empty_and_drop_bucket(s3, name):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=name)


def _gone_file_system(s3files, fs_id):
    """Delete the file system and read until it is gone, so its role and bucket outlive it."""
    s3files.delete_file_system(fileSystemId=fs_id)

    def absent():
        try:
            s3files.get_file_system(fileSystemId=fs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(absent, bool, f"file system {fs_id} deleted", budget_s=300)


def _file_system(ctx):
    """A versioned bucket, a role S3 Files may assume for it, and an available file system on both."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    s3files = ctx.client("s3files")
    bucket = ctx.unique_name("sim2real-s3f-mtp-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    role_name = ctx.unique_name("sim2real-s3f-mtp-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "elasticfilesystem.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:ListBucket", "s3:ListBucketVersions", "s3:GetObject*", "s3:PutObject*",
                   "s3:DeleteObject*", "s3:AbortMultipartUpload"],
        "Resource": [bucket_arn, f"{bucket_arn}/*"],
    }]}
    iam.put_role_policy(RoleName=role_name, PolicyName="bucket-sync", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="bucket-sync"), "NoSuchEntity"))

    created = None
    for attempt in range(8):
        try:
            created = s3files.create_file_system(bucket=bucket_arn, roleArn=role_arn, tags=[_TAG])
            break
        except ClientError as exc:
            # A new role is refused until it is visible to the service.
            if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ValidationException") \
                    or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    fs_id = created["fileSystemId"]
    ctx.on_cleanup(_teardown(lambda: _gone_file_system(s3files, fs_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"fs-[0-9a-f]{17,40}", fs_id), f"fileSystemId has an unexpected shape: {fs_id!r}"
    _wait_for(lambda: s3files.get_file_system(fileSystemId=fs_id)["status"],
              lambda s: s == "available", "file system terminal status", budget_s=600, ctx=ctx)
    return fs_id


def _vpc_delete(fn, not_found):
    """Run an EC2 delete, waiting out the dependency a just-deleted mount target's interface leaves."""
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _mount_targets_gone(s3files, mt_ids):
    """Read until every listed mount target is gone, so the file system and subnets can follow."""

    def absent(mt_id):
        try:
            s3files.get_mount_target(mountTargetId=mt_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(lambda: [m for m in mt_ids if not absent(m)], lambda left: not left,
              "mount targets deleted", budget_s=480)


def _two_zone_subnets(ctx):
    """A tagged VPC with one subnet in each of two available zones read from the account."""
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-s3f-mt-")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the region offers {len(zones)} available zones, two are needed: {zones!r}"
    vpc_tags = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": vpc_tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _vpc_delete(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnets = []
    for n, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.64.{n * 16}.0/20", AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": vpc_tags}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _vpc_delete(lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListMountTargets for a file system walked one item per page yields each of its mount targets
    exactly once, the same set the unpaged list returns.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3Files_ListMountTargets.html
    """
    s3files = ctx.client("s3files")
    subnets = _two_zone_subnets(ctx)
    fs_id = _file_system(ctx)
    made = []
    # Runs after every delete below has been issued, so both deletions overlap.
    ctx.on_cleanup(lambda: _mount_targets_gone(s3files, made))
    for sid in subnets:
        mt_id = s3files.create_mount_target(fileSystemId=fs_id, subnetId=sid)["mountTargetId"]
        ctx.on_cleanup(_teardown(lambda m=mt_id: s3files.delete_mount_target(mountTargetId=m),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(r"fsmt-[0-9a-f]{17,40}", mt_id), f"mountTargetId has an unexpected shape: {mt_id!r}"
        made.append(mt_id)
    for mt_id in made:
        _wait_for(lambda m=mt_id: s3files.get_mount_target(mountTargetId=m)["status"],
                  lambda s: s == "available", f"mount target {mt_id} terminal status", budget_s=600, ctx=ctx)

    unpaged = _wait_for(
        lambda: [m["mountTargetId"] for m in s3files.list_mount_targets(fileSystemId=fs_id)["mountTargets"]],
        lambda ids: set(made) <= set(ids), "both mount targets listed", budget_s=120, ctx=ctx)
    assert sorted(unpaged) == sorted(made), f"the unpaged list holds {unpaged!r}, expected exactly {sorted(made)!r}"

    walked, pages, token = [], 0, None
    while True:
        kwargs = {"fileSystemId": fs_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = s3files.list_mount_targets(**kwargs)
        pages += 1
        items = page["mountTargets"]
        assert len(items) <= 1, f"a page of maxResults=1 held {len(items)} items"
        assert all(m["fileSystemId"] == fs_id for m in items), f"a page listed another file system's item: {items!r}"
        walked.extend(m["mountTargetId"] for m in items)
        token = page.get("nextToken")
        if not token or pages > len(made) + 2:
            break
    assert not token, f"the walk still had a nextToken after {pages} pages for {len(made)} items"
    assert len(walked) == len(set(walked)), f"the paged walk returned an item twice: {walked!r}"
    assert sorted(walked) == sorted(unpaged), f"the paged walk returned {walked!r}, the unpaged list {unpaged!r}"
    homes = {m["subnetId"] for m in s3files.list_mount_targets(fileSystemId=fs_id)["mountTargets"]}
    assert homes == set(subnets), f"the listed mount targets sit in subnets {homes!r}, expected {set(subnets)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
