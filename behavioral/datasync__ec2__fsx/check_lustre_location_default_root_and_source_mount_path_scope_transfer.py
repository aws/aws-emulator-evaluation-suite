"""lustre-location-default-root-and-source-mount-path-scope-transfer."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lustre-location-default-root-and-source-mount-path-scope-transfer"
GROUP = "data-transfer"
SERVICES = ["datasync", "ec2", "fsx"]

_FS_WAIT_S = 1200.0
_FS_DELETE_WAIT_S = 540.0
_EXECUTION_WAIT_S = 900.0
_ENI_DRAIN_WAIT_S = 240.0
_LUSTRE_GIB = 1200
# Lustre clients reach the file system on TCP 988 and 1018-1023.
_LUSTRE_PORTS = [(988, 988), (1018, 1023)]
_SOURCE_OBJECTS = {
    "keep/a.txt": b"alpha in the mounted subtree\n",
    "keep/deep/b.txt": b"bravo one level further down\n",
    "skip/c.txt": b"charlie outside the mounted subtree\n",
}


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ds_teardown(undo):
    """Run a DataSync delete; only its "... is not found." refusal counts as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidRequestException" and err["Message"].endswith("not found."):
                return
            raise

    return run_undo


def _deadline(ctx, want_s):
    """A monotonic deadline of ``want_s`` seconds, never past the runner's remaining budget."""
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 120.0))
    return time.monotonic() + cap


def _shaped(value, pattern, what):
    """Return ``value`` once it matches ``pattern`` in full; a malformed identifier fails here."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} has an unexpected shape ({len(str(value))} chars)"
    )
    return value


def _tag_list(name):
    return [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]


def _drain_enis_then(ec2, vpc_id, undo):
    """Wait until no network interface is left in the VPC, then run ``undo``."""

    def run():
        end = time.monotonic() + _ENI_DRAIN_WAIT_S
        pause = 2.0
        while True:
            enis = ec2.describe_network_interfaces(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            )["NetworkInterfaces"]
            if not enis:
                break
            if time.monotonic() > end:
                raise AssertionError(f"{len(enis)} network interface(s) still in the VPC")
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
        undo()

    return run


def _delete_file_system(fsx, fs_id):
    fsx.delete_file_system(FileSystemId=fs_id)
    end = time.monotonic() + _FS_DELETE_WAIT_S
    pause = 2.0
    while True:
        try:
            fsx.describe_file_systems(FileSystemIds=[fs_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "FileSystemNotFound":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("Lustre file system still present after its delete wait")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _create_bucket(ctx, s3, bucket):
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})


def _s3_location(ds, bucket_arn, role_arn, name):
    """CreateLocationS3, retried while the new role is not yet assumable by DataSync."""
    attempt = 0
    while True:
        try:
            return ds.create_location_s3(
                S3BucketArn=bucket_arn, S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": name}],
            )["LocationArn"]
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt >= 8:
                raise
            time.sleep(min(2 ** attempt, 20))


def _run_task(ctx, ds, src, dst, name):
    """Create a task from ``src`` to ``dst``, run it once and return (task_arn, final execution)."""
    task_arn = ds.create_task(
        SourceLocationArn=src, DestinationLocationArn=dst, Name=name,
        Options={"VerifyMode": "ONLY_FILES_TRANSFERRED", "LogLevel": "OFF"},
        Tags=[{"Key": "sim2real", "Value": name}],
    )["TaskArn"]
    ctx.on_cleanup(_ds_teardown(lambda: ds.delete_task(TaskArn=task_arn)))
    end = _deadline(ctx, _FS_WAIT_S)
    pause = 2.0
    while ds.describe_task(TaskArn=task_arn)["Status"] != "AVAILABLE":
        if time.monotonic() > end:
            raise AssertionError(f"task {name} never became AVAILABLE")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    exec_arn = ds.start_task_execution(TaskArn=task_arn)["TaskExecutionArn"]
    end = _deadline(ctx, _EXECUTION_WAIT_S)
    pause = 2.0
    while True:
        execution = ds.describe_task_execution(TaskExecutionArn=exec_arn)
        if execution["Status"] in ("SUCCESS", "ERROR"):
            return task_arn, execution
        if time.monotonic() > end:
            raise AssertionError(f"execution of {name} still {execution['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _eni_subnets(ec2, eni_arns):
    ids = [arn.rsplit("/", 1)[1] for arn in eni_arns]
    enis = ec2.describe_network_interfaces(NetworkInterfaceIds=ids)["NetworkInterfaces"]
    return sorted({e["SubnetId"] for e in enis})


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An FSx for Lustre location with no subdirectory writes at the root (/), and a location
    mounted at a subdirectory reads only that subtree, through network interfaces in the
    file system's own subnet.

    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/create-lustre-location.html
    """
    ec2 = ctx.client("ec2")
    fsx = ctx.client("fsx")
    s3 = ctx.client("s3")
    arn_scope = f"{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    loc_shape = f"arn:aws:datasync:{arn_scope}:location/loc-[0-9a-f]{{17}}"
    iam = ctx.client("iam")
    ds = ctx.client("datasync")
    name = ctx.unique_name("sim2real-xsvc-dsl-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _tag_list(name)}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "the VPC id")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _tag_list(name)}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}", "the subnet id")
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real lustre access", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tag_list(name)}],
    )["GroupId"]
    ctx.on_cleanup(_drain_enis_then(ec2, vpc_id, _teardown(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound")))
    _shaped(sg_id, r"sg-[0-9a-f]{8,17}", "the security group id")
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": lo, "ToPort": hi, "UserIdGroupPairs": [{"GroupId": sg_id}]}
        for lo, hi in _LUSTRE_PORTS
    ])
    sg_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:security-group/{sg_id}"

    fs = fsx.create_file_system(
        FileSystemType="LUSTRE", StorageCapacity=_LUSTRE_GIB, SubnetIds=[subnet_id],
        SecurityGroupIds=[sg_id], LustreConfiguration={"DeploymentType": "SCRATCH_2"},
        Tags=_tag_list(name),
    )["FileSystem"]
    fs_id = fs["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: _delete_file_system(fsx, fs_id), "FileSystemNotFound"))
    _shaped(fs_id, r"fs-[0-9a-f]{8,17}", "the file system id")
    fs_arn = _shaped(fs["ResourceARN"], f"arn:aws:fsx:{arn_scope}:file-system/{fs_id}",
                     "the file system ARN")

    src_bucket = f"{name}-src".lower()
    dst_bucket = f"{name}-dst".lower()
    _create_bucket(ctx, s3, src_bucket)
    _create_bucket(ctx, s3, dst_bucket)
    for key, body in _SOURCE_OBJECTS.items():
        s3.put_object(Bucket=src_bucket, Key=key, Body=body)

    role_name = name[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }]}),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    _shaped(role_arn, f"arn:aws:iam::{re.escape(ctx.account)}:role/{re.escape(role_name)}",
            "the role ARN")
    buckets = [f"arn:aws:s3:::{b}" for b in (src_bucket, dst_bucket)]
    iam.put_role_policy(RoleName=role_name, PolicyName="buckets", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": buckets, "Action": [
                "s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"]},
            {"Effect": "Allow", "Resource": [f"{b}/*" for b in buckets], "Action": [
                "s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetObjectTagging",
                "s3:PutObjectTagging", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"]},
        ]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="buckets"), "NoSuchEntity"))

    end = _deadline(ctx, _FS_WAIT_S)
    pause = 2.0
    while True:
        state = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0]["Lifecycle"]
        if state in ("AVAILABLE", "FAILED", "MISCONFIGURED"):
            break
        if time.monotonic() > end:
            raise AssertionError(f"Lustre file system still {state!r} after its create wait")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    assert state == "AVAILABLE", f"Lustre file system reached {state!r}, expected 'AVAILABLE'"

    root_loc = ds.create_location_fsx_lustre(
        FsxFilesystemArn=fs_arn, SecurityGroupArns=[sg_arn],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["LocationArn"]
    ctx.on_cleanup(_ds_teardown(lambda: ds.delete_location(LocationArn=root_loc)))
    _shaped(root_loc, loc_shape, "the root Lustre location ARN")
    keep_loc = ds.create_location_fsx_lustre(
        FsxFilesystemArn=fs_arn, SecurityGroupArns=[sg_arn], Subdirectory="/keep/",
        Tags=[{"Key": "sim2real", "Value": name}],
    )["LocationArn"]
    ctx.on_cleanup(_ds_teardown(lambda: ds.delete_location(LocationArn=keep_loc)))
    _shaped(keep_loc, loc_shape, "the /keep/ Lustre location ARN")

    root = ds.describe_location_fsx_lustre(LocationArn=root_loc)
    want_root_uri = f"fsxl://{ctx.region}.{fs_id}/"
    assert root["LocationUri"] == want_root_uri, (
        f"a location with no subdirectory reads {root['LocationUri']!r}, expected {want_root_uri!r}"
    )
    keep_uri = ds.describe_location_fsx_lustre(LocationArn=keep_loc)["LocationUri"]
    assert keep_uri == f"{want_root_uri}keep/", f"the /keep/ location reads {keep_uri!r}"

    s3_src = _s3_location(ds, f"arn:aws:s3:::{src_bucket}", role_arn, name)
    ctx.on_cleanup(_ds_teardown(lambda: ds.delete_location(LocationArn=s3_src)))
    _shaped(s3_src, loc_shape, "the source S3 location ARN")
    s3_dst = _s3_location(ds, f"arn:aws:s3:::{dst_bucket}", role_arn, name)
    ctx.on_cleanup(_ds_teardown(lambda: ds.delete_location(LocationArn=s3_dst)))
    _shaped(s3_dst, loc_shape, "the destination S3 location ARN")

    # Write the whole bucket through the root location, then read back through /keep/ only.
    in_task, inbound = _run_task(ctx, ds, s3_src, root_loc, f"{name}-in")
    assert inbound["Status"] == "SUCCESS", (
        f"S3 to Lustre execution ended {inbound['Status']!r}: {inbound.get('Result')!r}"
    )
    out_task, outbound = _run_task(ctx, ds, keep_loc, s3_dst, f"{name}-out")
    assert outbound["Status"] == "SUCCESS", (
        f"Lustre to S3 execution ended {outbound['Status']!r}: {outbound.get('Result')!r}"
    )

    copied = {obj["Key"]
              for page in s3.get_paginator("list_objects_v2").paginate(Bucket=dst_bucket)
              for obj in page.get("Contents", [])}
    # DataSync may keep its own bookkeeping object at the destination root; it is not file data.
    files = {k for k in copied if not k.endswith("/") and not k.startswith(".aws-datasync")}
    assert files == {"a.txt", "deep/b.txt"}, (
        f"reading from /keep/ delivered files {sorted(files)!r}, expected a.txt and deep/b.txt"
    )
    markers = {k for k in copied if k.endswith("/")}
    assert markers <= {"deep/"}, f"unexpected directory keys {sorted(markers)!r}"
    for rel in sorted(files):
        got = s3.get_object(Bucket=dst_bucket, Key=rel)["Body"].read()
        want = _SOURCE_OBJECTS[f"keep/{rel}"]
        assert got == want, f"{rel!r} arrived as {got!r}, expected {want!r}"

    # DataSync mounts the file system through interfaces in the file system's own subnet.
    inbound_enis = ds.describe_task(TaskArn=in_task)["DestinationNetworkInterfaceArns"]
    outbound_enis = ds.describe_task(TaskArn=out_task)["SourceNetworkInterfaceArns"]
    assert inbound_enis and outbound_enis, (
        f"tasks report {len(inbound_enis)} and {len(outbound_enis)} Lustre network interfaces"
    )
    subnets = _eni_subnets(ec2, inbound_enis + outbound_enis)
    assert subnets == [subnet_id], (
        f"Lustre network interfaces sit in {len(subnets)} subnet(s), not only the file system's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
