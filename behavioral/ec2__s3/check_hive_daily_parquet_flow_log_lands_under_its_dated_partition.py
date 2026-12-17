"""hive-daily-parquet-flow-log-lands-under-its-dated-partition."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hive-daily-parquet-flow-log-lands-under-its-dated-partition"
GROUP = "flow-log-delivery-layout"
SERVICES = ["ec2", "s3"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SERVER_IP = "10.97.1.20"
_PORT = 25841
_PREFIX = "hv"


def _wait_for(ctx, read, ok, label: str, ceiling_s: float, pause_s: float = 2.0):
    """Read until ``ok(value)``; raise with the last value once the ceiling or the budget is spent."""
    left = ctx.time_left()
    span = ceiling_s if left is None else max(5.0, min(ceiling_s, left - 120.0))
    stop = time.monotonic() + span
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not happen within {span:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _ignore_missing(undo, *gone: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return call


def _network_delete(undo, gone: str):
    """Delete a network piece; a just-terminated instance's interface can hold it briefly."""
    def call() -> None:
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == gone:
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
                time.sleep(min(2 ** attempt, 30))
    return call


def _shaped(value: str, pattern: str, what: str) -> str:
    """Return ``value`` once it fullmatches the documented id form for ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"the {what} ({len(value or '')} characters) is not of the form {pattern!r}")
    return value


def _spec(kind: str, label: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _keys(s3, bucket: str, prefix: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete; a delivery that lands between the two is emptied on the next round."""
    for attempt in range(6):
        for key in _keys(s3, bucket, ""):
            s3.delete_object(Bucket=bucket, Key=key)
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _terminate(ctx, ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(ctx, lambda: ec2.describe_instances(InstanceIds=[instance_id])
              ["Reservations"][0]["Instances"][0]["State"]["Name"],
              lambda s: s == "terminated", f"instance {instance_id} termination", 600, 5.0)


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return zones[0]


def _launch(ctx, ec2, subnet: str, group: str, address: str, script: str, label: str) -> str:
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        SecurityGroupIds=[group], PrivateIpAddress=address,
        UserData=base64.b64encode(script.encode()).decode(),
        MetadataOptions={"HttpTokens": "required"},
        InstanceInitiatedShutdownBehavior="terminate",
        TagSpecifications=_spec("instance", label) + _spec("volume", label),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, instance_id))
    return instance_id


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A Hive-compatible, daily-partitioned Parquet flow log delivers Parquet objects under
    aws-account-id=/aws-service=/aws-region=/year=/month=/day= whose date matches the file name.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-path.html
    """
    ec2, s3 = ctx.client("ec2"), ctx.client("s3")
    label = ctx.unique_name("sim2real-xsvc-hivefl-")
    zone = _zone(ec2)

    bucket = label.lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})

    vpc = ec2.create_vpc(CidrBlock="10.97.0.0/16",
                         TagSpecifications=_spec("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_delete(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    _shaped(vpc, r"vpc-[0-9a-f]{8,17}", "VPC id")
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.97.1.0/24", AvailabilityZone=zone,
                               TagSpecifications=_spec("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_delete(lambda: ec2.delete_subnet(SubnetId=subnet),
                                   "InvalidSubnetID.NotFound"))
    _shaped(subnet, r"subnet-[0-9a-f]{8,17}", "subnet id")
    group = ec2.create_security_group(
        GroupName=label, Description="sim2real flow log traffic", VpcId=vpc,
        TagSpecifications=_spec("security-group", label))["GroupId"]
    ctx.on_cleanup(_network_delete(lambda: ec2.delete_security_group(GroupId=group),
                                   "InvalidGroup.NotFound"))
    _shaped(group, r"sg-[0-9a-f]{8,17}", "security group id")
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT,
        "UserIdGroupPairs": [{"GroupId": group}]}])

    flow = ec2.create_flow_logs(
        ResourceType="Subnet", ResourceIds=[subnet], TrafficType="ALL",
        LogDestinationType="s3", LogDestination=f"arn:aws:s3:::{bucket}/{_PREFIX}/",
        MaxAggregationInterval=60,
        DestinationOptions={"FileFormat": "parquet", "HiveCompatiblePartitions": True,
                            "PerHourPartition": False},
        TagSpecifications=_spec("vpc-flow-log", label))
    assert flow.get("Unsuccessful", []) == [], f"the flow log was refused: {flow['Unsuccessful']!r}"
    flow_id = flow["FlowLogIds"][0]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_flow_logs(FlowLogIds=[flow_id]),
                                   "InvalidFlowLogId.NotFound"))
    _shaped(flow_id, r"fl-[0-9a-f]{8,17}", "flow log id")

    # The client opens connections to the server's port inside the VPC only; nothing leaves it.
    _launch(ctx, ec2, subnet, group, _SERVER_IP, "#!/bin/bash\ntrue\n", label)
    client_script = (
        "#!/bin/bash\n"
        "for i in $(seq 1 60); do\n"
        f"  timeout 3 bash -c 'echo hi > /dev/tcp/{_SERVER_IP}/{_PORT}'\n"
        "  sleep 10\n"
        "done\n")
    _launch(ctx, ec2, subnet, group, "10.97.1.30", client_script, label)

    root = f"{_PREFIX}/AWSLogs/"
    hive_root = f"{root}aws-account-id={ctx.account}/"
    keys = _wait_for(ctx, lambda: _keys(s3, bucket, root),
                     lambda ks: any(not k.endswith("/") for k in ks),
                     "the first flow log file under the bucket prefix", 1200, 10.0)
    # Delivery may also write an empty folder object for the account partition, and nothing else.
    folders = [k for k in keys if k.endswith("/")]
    assert set(folders) <= {hive_root}, f"unexpected folder objects {folders!r}"
    delivered = [k for k in keys if not k.endswith("/")]

    layout = re.compile(
        re.escape(f"{hive_root}aws-service=vpcflowlogs/aws-region={ctx.region}/")
        + r"year=(\d{4})/month=(\d{2})/day=(\d{2})/"
        + re.escape(f"{ctx.account}_vpcflowlogs_{ctx.region}_{flow_id}_")
        + r"(\d{8})T\d{4}Z_[0-9a-f]+\.log\.parquet")
    for key in delivered:
        hit = layout.fullmatch(key)
        assert hit, f"delivered key {key!r} is not the Hive daily Parquet layout"
        year, month, day, stamp = hit.groups()
        assert year + month + day == stamp, (
            f"key {key!r} sits under day {year}-{month}-{day}, its file name says {stamp!r}")
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert body[:4] == b"PAR1" and body[-4:] == b"PAR1", (
            f"object {key!r} ({len(body)} bytes) is not framed as Parquet: "
            f"starts {body[:4]!r}, ends {body[-4:]!r}")

    plain = _keys(s3, bucket, f"{root}{ctx.account}/")
    assert plain == [], f"objects also landed under the plain layout: {plain!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
