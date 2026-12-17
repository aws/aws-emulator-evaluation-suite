"""hive-hourly-flow-log-objects-land-under-partitioned-keys."""
from __future__ import annotations

import gzip
import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hive-hourly-flow-log-objects-land-under-partitioned-keys"
GROUP = "flow-log-s3-layout"
SERVICES = ["ec2", "s3"]

INSTANCE_TYPE = "t3.micro"
PROBE_PORT = 18443
PREFIX = "netlogs"
DEFAULT_FIELDS = [
    "version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport",
    "protocol", "packets", "bytes", "start", "end", "action", "log-status",
]


@tags("cap:c3", "cap:c4", "plane:data", "dp:api", "concern:data-plane", "concern:representation",
      "axis:happy-path")
def run(ctx) -> None:
    """With Hive-compatible prefixes and hourly partitions on, every flow log object lands under
    key=value account, service, Region, year, month, day and hour folders matching its file name.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-path.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    account, region = ctx.account, ctx.region

    bucket = ctx.unique_name("sim2real-xsvc-hive-").lower()
    _make_bucket(ctx, s3, bucket, region)

    vpc_id = _make_vpc(ctx, ec2, "10.73.0.0/16")
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = _make_subnet(ctx, ec2, vpc_id, "10.73.4.0/24", _zone_for(ec2, INSTANCE_TYPE))
    caller_sg = _make_sg(ctx, ec2, vpc_id, "sim2real-xsvc-hive-caller-")
    target_sg = _make_sg(ctx, ec2, vpc_id, "sim2real-xsvc-hive-target-")

    made = ec2.create_flow_logs(
        ResourceIds=[vpc_id], ResourceType="VPC", TrafficType="ALL",
        LogDestinationType="s3", LogDestination=f"arn:aws:s3:::{bucket}/{PREFIX}",
        MaxAggregationInterval=60,
        DestinationOptions={"FileFormat": "plain-text", "HiveCompatiblePartitions": True,
                            "PerHourPartition": True},
        TagSpecifications=_tag_spec("vpc-flow-log", "sim2real-xsvc-hive-fl", ctx),
    )
    flow_ids = list(made.get("FlowLogIds") or [])
    for fid in flow_ids:
        ctx.on_cleanup(_teardown(lambda f=fid: ec2.delete_flow_logs(FlowLogIds=[f]),
                                 "InvalidFlowLogId.NotFound"))
    assert not made.get("Unsuccessful") and len(flow_ids) == 1, (
        f"CreateFlowLogs did not create exactly one flow log: {made!r}"
    )
    flow_id = flow_ids[0]
    assert re.fullmatch(r"fl-[0-9a-f]+", flow_id), f"CreateFlowLogs returned FlowLogId {flow_id!r}"

    image = _latest_al2023(ec2)
    target_ip = _launch(ctx, ec2, image, subnet_id, target_sg, None)
    caller_ip = _launch(ctx, ec2, image, subnet_id, caller_sg, _knock_script(target_ip))
    for ip in (target_ip, caller_ip):
        assert re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip) and ipaddress.ip_address(ip) in (
            ipaddress.ip_network("10.73.4.0/24")), f"instance PrivateIpAddress {ip!r} is not in 10.73.4.0/24"
    assert target_ip != caller_ip, f"both instances read PrivateIpAddress {target_ip!r}"

    def refused_knock(rec):
        return (rec["srcaddr"] == caller_ip and rec["dstaddr"] == target_ip
                and rec["dstport"] == str(PROBE_PORT) and rec["action"] == "REJECT")

    delivered = _await_records(ctx, s3, bucket, f"{PREFIX}/", refused_knock)

    layout = re.compile(
        re.escape(f"{PREFIX}/AWSLogs/aws-account-id={account}/aws-service=vpcflowlogs/"
                  f"aws-region={region}/")
        + r"year=(\d{4})/month=(\d{2})/day=(\d{2})/hour=(\d{2})/"
        + re.escape(f"{account}_vpcflowlogs_{region}_{flow_id}_")
        + r"(\d{4})(\d{2})(\d{2})T(\d{2})\d{2}Z_[0-9a-f]+\.log\.gz$"
    )
    logs = [d for d in delivered if d[0].endswith(".log.gz")]
    others = sorted(d[0] for d in delivered if not d[0].endswith(".log.gz"))
    assert logs, f"no flow log file was read under s3://{bucket}/{PREFIX}/: {others!r}"
    # the folder object written for the destination carries the Hive account folder too
    assert others == [f"{PREFIX}/AWSLogs/aws-account-id={account}/"], (
        f"objects beside the flow log files are {others!r}"
    )
    for key, header, _ in logs:
        m = layout.match(key)
        assert m, f"delivered key {key!r} does not follow {layout.pattern!r}"
        folders, stamp = m.groups()[:4], m.groups()[4:]
        assert folders == stamp, (
            f"key {key!r} sits in year/month/day/hour {folders!r} but its file name stamps {stamp!r}"
        )
        assert header == DEFAULT_FIELDS, f"object {key!r} header is {header!r}"

    matched = [r for _, _, rows in logs for r in rows if refused_knock(r)]
    assert matched and all(r["protocol"] == "6" and r["account-id"] == account for r in matched), (
        f"refused TCP knocks recorded as {matched[:5]!r}"
    )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _tag_spec(kind, prefix, ctx):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": ctx.unique_name(prefix)},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _knock_script(target_ip):
    """User data that keeps opening TCP connections the target's security group refuses."""
    return (
        "#!/bin/bash\n"
        "stop=$((SECONDS+1500))\n"
        "while [ $SECONDS -lt $stop ]; do\n"
        f"  timeout 2 bash -c '</dev/tcp/{target_ip}/{PROBE_PORT}' 2>/dev/null\n"
        "  sleep 4\n"
        "done\n"
    )


def _zone_for(ec2, itype):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {itype!r}; offered in {sorted(offered)!r}"
    return zones[0]


def _latest_al2023(ec2):
    found = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert found, "no available Amazon Linux 2023 x86_64 image is published in this Region"
    image_id = max(found, key=lambda i: i["CreationDate"])["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"DescribeImages returned ImageId {image_id!r}"
    return image_id


def _make_bucket(ctx, s3, bucket, region):
    extra = {} if region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=bucket, **extra)

    def drain_and_drop():
        # a delivery already in flight can land after the flow log is gone, so re-drain a few times
        for attempt in range(8):
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
            try:
                s3.delete_bucket(Bucket=bucket)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NoSuchBucket":
                    return
                if code != "BucketNotEmpty" or attempt == 7:
                    raise
            time.sleep(min(2 ** attempt, 30))
    ctx.on_cleanup(drain_and_drop)


def _with_backoff(fn, codes):
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    return None


def _make_vpc(ctx, ec2, cidr):
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tag_spec(
        "vpc", "sim2real-xsvc-hive-vpc", ctx))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _with_backoff(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                                   ("DependencyViolation",)),
                             "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id],
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return vpc_id


def _make_subnet(ctx, ec2, vpc_id, cidr, zone):
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                                  TagSpecifications=_tag_spec(
                                      "subnet", "sim2real-xsvc-hive-net", ctx))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _with_backoff(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                                   ("DependencyViolation",)),
                             "InvalidSubnetID.NotFound"))
    return subnet_id


def _make_sg(ctx, ec2, vpc_id, prefix):
    name = ctx.unique_name(prefix)
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real flow log layout", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", prefix, ctx))["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda: _with_backoff(lambda: ec2.delete_security_group(GroupId=sg_id),
                              ("DependencyViolation",)),
        "InvalidGroup.NotFound"))
    return sg_id


def _launch(ctx, ec2, image, subnet_id, sg_id, user_data):
    extra = {"UserData": user_data} if user_data else {}
    inst = ec2.run_instances(
        ImageId=image, InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, SecurityGroupIds=[sg_id],
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=_tag_spec("instance", "sim2real-xsvc-hive-vm", ctx)
        + _tag_spec("volume", "sim2real-xsvc-hive-vol", ctx),
        **extra,
    )["Instances"][0]
    iid = inst["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"RunInstances returned InstanceId {iid!r}"

    def terminate():
        ec2.terminate_instances(InstanceIds=[iid])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    ctx.on_cleanup(_teardown(terminate, "InvalidInstanceID.NotFound"))
    ec2.get_waiter("instance_running").wait(InstanceIds=[iid],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return inst["PrivateIpAddress"]


def _read_object(s3, bucket, key):
    text = gzip.decompress(s3.get_object(Bucket=bucket, Key=key)["Body"].read()).decode()
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header = lines[0].split(" ") if lines else []
    rows = [dict(zip(header, ln.split(" "))) for ln in lines[1:]]
    return header, rows


def _await_records(ctx, s3, bucket, prefix, wanted):
    """Every object under prefix, once some object carries a record wanted() accepts."""
    left = ctx.time_left()
    budget = 1300.0 if left is None else max(5.0, min(1300.0, left - 240.0))
    deadline = time.monotonic() + budget
    read: dict = {}
    pause = 2.0
    while True:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                if obj["Key"] not in read:
                    read[obj["Key"]] = _read_object(s3, bucket, obj["Key"])
        if any(wanted(r) for header, rows in read.values() for r in rows):
            return [(k, h, rows) for k, (h, rows) in sorted(read.items())]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no record of the refused connections arrived under s3://{bucket}/{prefix} "
                f"in {budget:.0f}s; keys read: {sorted(read)!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
