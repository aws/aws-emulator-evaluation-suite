"""code-interpreter-third-s3-files-access-point-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-interpreter-third-s3-files-access-point-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore-control"]

_PROVISION_BUDGET_S = 900.0
_ROLE_NOT_READY = "CodeInterpreter role validation failed for"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _left(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 120.0))


def _await(read, done, what, budget_s):
    """Poll ``read`` until ``done`` holds for its answer; raise naming the last answer."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last={last!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _await_gone(read, code, budget_s):
    """Poll ``read`` until it answers the not-found ``code``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still readable {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _versioned_bucket(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cifs-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx, iam, name, principal, statements):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _file_system(ctx, s3files, bucket_arn, role_arn):
    created = None
    for attempt in range(10):
        try:
            created = s3files.create_file_system(
                bucket=bucket_arn, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # the new role may not be assumable yet
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    fs_id = created["fileSystemId"]

    def drop():
        try:
            s3files.delete_file_system(fileSystemId=fs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        _await_gone(lambda: s3files.get_file_system(fileSystemId=fs_id),
                    "ResourceNotFoundException", 300.0)

    ctx.on_cleanup(drop)
    fs = _await(lambda: s3files.get_file_system(fileSystemId=fs_id),
                lambda r: r["status"] in ("available", "error"), "file system",
                _left(ctx, _PROVISION_BUDGET_S))
    assert fs["status"] == "available", f"file system settled at {fs['status']!r}"
    return fs["fileSystemArn"], fs_id


def _access_point(ctx, s3files, fs_id, index):
    ap = s3files.create_access_point(
        fileSystemId=fs_id, posixUser={"uid": 1000 + index, "gid": 1000},
        rootDirectory={"path": "/"}, tags=[{"key": "sim2real", "value": CHECK}],
    )
    ap_id = ap["accessPointId"]

    def drop():
        try:
            s3files.delete_access_point(accessPointId=ap_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        _await_gone(lambda: s3files.get_access_point(accessPointId=ap_id),
                    "ResourceNotFoundException", 180.0)

    ctx.on_cleanup(drop)
    return ap["accessPointArn"], ap_id


def _network(ctx, ec2, name):
    spec = lambda kind: [{"ResourceType": kind, "Tags": [
        {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]
    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.77.4.0/24", AvailabilityZone=zone,
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    group = ec2.create_security_group(VpcId=vpc, GroupName=name, Description="code interpreter mounts",
                                      TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    return {"networkMode": "VPC", "vpcConfig": {"subnets": [subnet], "securityGroups": [group]}}


def _mount(fs_arn, ap_arn, path):
    return {"s3FilesConfiguration": {
        "fileSystemArn": fs_arn, "accessPointArn": ap_arn, "mountPath": path}}


def _create_after_role_settles(control, request):
    """CreateCodeInterpreter, retried only while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return "accepted", control.create_code_interpreter(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message", "").startswith(_ROLE_NOT_READY) and attempt < 9:
                time.sleep(min(2.0 * 2 ** attempt, 20.0))
                continue
            return "refused", (err["Code"], err.get("Message", ""))
    raise AssertionError("unreachable")


def _names(control):
    names, token = set(), None
    for _ in range(30):
        page = control.list_code_interpreters(**({"nextToken": token} if token else {}))
        names.update(s.get("name") for s in page.get("codeInterpreterSummaries", []))
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListCodeInterpreters did not finish within 30 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCodeInterpreter refuses three Amazon S3 Files access points with the count limit and
    creates nothing, while two of the same access points pass that limit and meet the next rule.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-filesystem-configurations.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    s3files = ctx.client("s3files")
    control = ctx.client("bedrock-agentcore-control")
    stem = ctx.unique_name("sim2real-cifs-")

    bucket = _versioned_bucket(ctx)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    store_role = _role(ctx, iam, f"{stem}-store", "elasticfilesystem.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["s3:ListBucket", "s3:ListBucketVersions", "s3:GetObject*", "s3:PutObject*",
                   "s3:DeleteObject*", "s3:AbortMultipartUpload"],
        "Resource": [bucket_arn, f"{bucket_arn}/*"],
    }])
    fs_arn, fs_id = _file_system(ctx, s3files, bucket_arn, store_role)
    points = [_access_point(ctx, s3files, fs_id, i) for i in range(3)]
    for ap_arn, ap_id in points:
        ready = _await(lambda a=ap_id: s3files.get_access_point(accessPointId=a),
                       lambda r: r["status"] in ("available", "error"), "access point",
                       _left(ctx, 300.0))
        assert ready["status"] == "available", f"access point settled at {ready['status']!r}"

    network = _network(ctx, ec2, stem)
    tool_role = _role(ctx, iam, f"{stem}-tool", "bedrock-agentcore.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["s3files:ClientMount", "s3files:ClientWrite", "s3files:GetAccessPoint",
                   "s3files:ListMountTargets"],
        "Resource": [fs_arn] + [ap for ap, _ in points],
    }])

    name = stem.replace("-", "_")[:44]
    request = {
        "name": name, "executionRoleArn": tool_role, "networkConfiguration": network,
        "tags": {"sim2real": CHECK},
    }
    mounts = [_mount(fs_arn, ap, f"/mnt/share{i}") for i, (ap, _) in enumerate(points)]

    outcome, answer = _create_after_role_settles(
        control, {**request, "filesystemConfigurations": mounts})
    if outcome == "accepted":
        ctx.on_cleanup(_drop_interpreter(control, answer["codeInterpreterId"]))
        raise AssertionError(f"three S3 Files access points were accepted: {answer['status']!r}")
    expected = ("ValidationException", "At most 2 S3 Files access point configurations are allowed")
    assert answer == expected, f"three S3 Files access points answered {answer!r}, expected {expected!r}"
    assert name not in _names(control), f"the refused request still left a code interpreter {name!r}"

    # At the limit the count rule passes, so the request reaches the next documented
    # prerequisite: a mount target for the file system, which this file system has none of.
    outcome, answer = _create_after_role_settles(
        control, {**request, "filesystemConfigurations": mounts[:2]})
    if outcome == "accepted":
        ctx.on_cleanup(_drop_interpreter(control, answer["codeInterpreterId"]))
        raise AssertionError("two access points with no mount target were accepted")
    neighbour = ("ValidationException",
                 "No mount targets found for the S3 Files file system associated with the access point")
    assert answer == neighbour, (
        f"two S3 Files access points answered {answer!r}, expected the mount-target refusal "
        f"{neighbour!r} rather than the count limit"
    )
    assert name not in _names(control), f"the two-point request left a code interpreter {name!r}"


def _drop_interpreter(control, interpreter_id):
    def go():
        try:
            control.delete_code_interpreter(codeInterpreterId=interpreter_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        _await_gone(lambda: control.get_code_interpreter(codeInterpreterId=interpreter_id),
                    "ResourceNotFoundException", 240.0)

    return go


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
