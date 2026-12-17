"""flow-log-file-in-an-acl-enabled-bucket-is-owned-apart-from-the-bucket-owner-with-full-control-for-both."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-file-in-an-acl-enabled-bucket-is-owned-apart-from-the-bucket-owner-with-full-control-for-both"
GROUP = "flow-log-delivery-permissions"
SERVICES = ["ec2", "s3"]

_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_PORT = 26111
_FLOW_LOG_GONE = ("InvalidFlowLogId.NotFound",)


def _until(ctx, read, done, what: str, cap_s: float, step_s: float = 2.0):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    left = ctx.time_left()
    left = cap_s if left is None else max(10.0, min(cap_s, left - 200.0))
    stop = time.monotonic() + left
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what}: not reached in {left:.0f}s, last read {value!r}")
        time.sleep(step_s)


def _tags(ctx, kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-flacl-")},
        {"Key": "sim2real", "Value": CHECK},
    ]}]


def _retry_dependency(undo, not_found: str):
    """Delete, waiting out a dependency that is still being released; bounded with backoff."""

    def _go() -> None:
        pause = 2.0
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code not in ("DependencyViolation", "InvalidNetworkInterface.InUse") or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return _go


def _delete_flow_log(ec2, flow_log_id: str):
    """Delete one flow log; a failure DeleteFlowLogs reports in ``Unsuccessful`` raises."""

    def _go() -> None:
        failed = ec2.delete_flow_logs(FlowLogIds=[flow_log_id]).get("Unsuccessful") or []
        # A flow log already gone is the only entry teardown accepts as done.
        left = [f for f in failed if f.get("Error", {}).get("Code") not in _FLOW_LOG_GONE]
        if left:
            raise AssertionError(f"DeleteFlowLogs left flow log {flow_log_id}: {failed!r}")

    return _go


def _bucket(ctx, s3, ownership: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-flacl-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name, ObjectOwnership=ownership)
    else:
        s3.create_bucket(Bucket=name, ObjectOwnership=ownership,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_then_delete() -> None:
        # A last delivery can land after its flow log is deleted, so the bucket is re-emptied.
        for attempt in range(6):
            try:
                for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                    keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                    if keys:
                        s3.delete_objects(Bucket=name, Delete={"Objects": keys})
                s3.delete_bucket(Bucket=name)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NoSuchBucket":
                    return
                if code != "BucketNotEmpty" or attempt == 5:
                    raise
            time.sleep(5.0)  # poll-interval: waits for a late delivery to land before re-emptying

    ctx.on_cleanup(_empty_then_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _first_log_file(ctx, s3, bucket: str) -> str:
    """The key of the first flow log file delivered into ``bucket``."""

    def _keys():
        return [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix="AWSLogs/") for o in page.get("Contents", [])
            if o["Key"].endswith(".log.gz")]

    return sorted(_until(ctx, _keys, bool, f"a flow log file in {bucket}", 1200.0, 2.0))[0]


def _grants(acl: dict) -> list:
    return sorted((g["Grantee"].get("Type"), g["Grantee"].get("ID"), g["Permission"])
                  for g in acl["Grants"])


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A flow log file delivered to an ObjectWriter bucket is owned by a canonical user other than the
    bucket owner, and its ACL grants FULL_CONTROL to exactly those two; owner-enforced, the owner alone.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-file-permissions.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=_tags(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc gave {vpc!r}"
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=_tags(ctx, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet),
                                     "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet gave {subnet!r}"

    acl_bucket = _bucket(ctx, s3, "ObjectWriter")
    enforced_bucket = _bucket(ctx, s3, "BucketOwnerEnforced")
    owner_id = s3.get_bucket_acl(Bucket=acl_bucket)["Owner"]["ID"]
    assert re.fullmatch(r"[0-9a-f]{64}", owner_id), f"bucket owner canonical id is {owner_id!r}"

    # The client instance sends to this interface's address, so its own interface carries traffic.
    target = ec2.create_network_interface(SubnetId=subnet, Description="sim2real flow log target",
                                          TagSpecifications=_tags(ctx, "network-interface"))
    target_ip = target["NetworkInterface"]["PrivateIpAddress"]
    target_eni = target["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_retry_dependency(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=target_eni),
        "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", target_eni), f"CreateNetworkInterface gave {target_eni!r}"
    client_eni = ec2.create_network_interface(SubnetId=subnet, Description="sim2real flow log source",
                                              TagSpecifications=_tags(ctx, "network-interface"))[
        "NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_retry_dependency(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=client_eni),
        "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", client_eni), f"CreateNetworkInterface gave {client_eni!r}"

    flow_ids = []
    for bucket in (acl_bucket, enforced_bucket):
        made = ec2.create_flow_logs(
            ResourceIds=[client_eni], ResourceType="NetworkInterface", TrafficType="ALL",
            LogDestinationType="s3", LogDestination=f"arn:aws:s3:::{bucket}",
            MaxAggregationInterval=60, TagSpecifications=_tags(ctx, "vpc-flow-log"))
        ids = made.get("FlowLogIds") or []
        for fid in ids:
            ctx.on_cleanup(_delete_flow_log(ec2, fid))
        assert made.get("Unsuccessful") == [] and len(ids) == 1, (
            f"CreateFlowLogs to {bucket} answered FlowLogIds={ids!r} "
            f"Unsuccessful={made.get('Unsuccessful')!r}"
        )
        assert re.fullmatch(r"fl-[0-9a-f]{8,17}", ids[0]), f"CreateFlowLogs gave {ids[0]!r}"
        flow_ids += ids

    ami = ctx.client("ssm").get_parameter(Name=_AL2023_PARAM)["Parameter"]["Value"]
    user_data = (
        "#!/bin/bash\n"
        "for i in $(seq 1 300); do\n"
        f"  timeout 2 bash -c 'echo probe > /dev/tcp/{target_ip}/{_PORT}' 2>/dev/null\n"
        "  sleep 5\n"
        "done\n"
    )
    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, UserData=user_data,
        NetworkInterfaces=[{"DeviceIndex": 0, "NetworkInterfaceId": client_eni}],
        TagSpecifications=_tags(ctx, "instance") + _tags(ctx, "volume"),
    )["Instances"][0]["InstanceId"]

    def _terminate() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200})

    ctx.on_cleanup(_terminate)
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances returned {instance_id!r}"

    acl_key = _first_log_file(ctx, s3, acl_bucket)
    enforced_key = _first_log_file(ctx, s3, enforced_bucket)

    shared = s3.get_object_acl(Bucket=acl_bucket, Key=acl_key)
    grants = _grants(shared)
    file_owner = shared["Owner"]["ID"]
    assert re.fullmatch(r"[0-9a-f]{64}", file_owner), f"the delivered file's owner id is {file_owner!r}"
    assert file_owner != owner_id, "in the ObjectWriter bucket the delivered file is owned by the bucket owner"
    want = sorted([("CanonicalUser", owner_id, "FULL_CONTROL"),
                   ("CanonicalUser", file_owner, "FULL_CONTROL")])
    assert grants == want, f"file ACL grants are {grants!r}, expected {want!r}"

    alone = s3.get_object_acl(Bucket=enforced_bucket, Key=enforced_key)
    assert alone["Owner"]["ID"] == owner_id, (
        "in the owner-enforced bucket the file is owned by a different canonical id"
    )
    assert _grants(alone) == [("CanonicalUser", owner_id, "FULL_CONTROL")], (
        f"in the owner-enforced bucket the file ACL is {_grants(alone)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
