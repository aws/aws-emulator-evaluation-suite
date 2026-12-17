"""transit-gateway-flow-log-files-in-s3-are-gzip-compressed."""
from __future__ import annotations

import base64
import gzip
import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-flow-log-files-in-s3-are-gzip-compressed"
GROUP = "transit-gateway-flow-logs"
SERVICES = ["ec2", "s3"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_FIELDS = ["tgw-id", "srcaddr", "dstaddr", "protocol", "flow-direction"]
_PEER_IP = "10.95.0.10"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
# The instance pings an address in the peer VPC for a bounded time, then powers off.
_USER_DATA = f"""#!/bin/bash
for i in $(seq 1 1500); do ping -c 1 -W 1 {_PEER_IP} >/dev/null 2>&1; sleep 1; done
poweroff
"""


def _guarded(undo, *gone: str):
    """Cleanup that runs ``undo()`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 240.0))


def _wait_for(read, ok, label: str, budget_s: float, cap_s: float = 15.0):
    """Read until ``ok(value)``, backing off from 2 s; raise with the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, cap_s)


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete the bucket; a delivery already in flight may land once more."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2.0 * 2 ** attempt)


def _tgw_state(ec2, tgw_id: str) -> str:
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else "deleted"


def _drop_tgw(ec2, tgw_id: str) -> None:
    if _tgw_state(ec2, tgw_id) != "deleted":
        ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "deleted",
              "transit gateway deleted", 600.0)


def _attachment_state(ec2, att_id: str) -> str:
    found = ec2.describe_transit_gateway_vpc_attachments(
        TransitGatewayAttachmentIds=[att_id])["TransitGatewayVpcAttachments"]
    return found[0]["State"] if found else "deleted"


def _drop_attachment(ec2, att_id: str) -> None:
    if _attachment_state(ec2, att_id) != "deleted":
        ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=att_id)
    _wait_for(lambda: _attachment_state(ec2, att_id), lambda s: s == "deleted",
              "attachment deleted", 600.0)


def _instance_state(ec2, instance_id: str) -> str:
    found = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
             for i in r["Instances"]]
    return found[0]["State"]["Name"] if found else "terminated"


def _terminate(ec2, instance_id: str) -> None:
    """Terminate the instance and wait until it is gone, so its subnet can be deleted."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(lambda: _instance_state(ec2, instance_id), lambda s: s == "terminated",
              "instance terminated", 600.0)


def _zone(ec2) -> str:
    """An available zone that offers the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_INSTANCE_TYPE}; offerings {sorted(offered)!r}"
    return usable[0]


def _network(ctx, ec2, name: str, cidr: str, zone: str) -> tuple[str, str]:
    """A tagged VPC with one subnet in ``zone`` covering the first quarter of ``cidr``."""
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[{
        "ResourceType": "vpc", "Tags": _TAGS + [{"Key": "Name", "Value": name}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=cidr.replace("/24", "/26"), AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAGS}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet returned {subnet_id!r}"
    return vpc_id, subnet_id


def _attach(ctx, ec2, tgw_id: str, vpc_id: str, subnet_id: str) -> str:
    att_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=[{"ResourceType": "transit-gateway-attachment", "Tags": _TAGS}],
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    ctx.on_cleanup(_guarded(lambda: _drop_attachment(ec2, att_id),
                            "InvalidTransitGatewayAttachmentID.NotFound"))
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{17}", att_id), f"attachment id {att_id!r}"
    return att_id


def _log_keys(s3, bucket: str, prefix: str) -> list[str]:
    return sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", []))


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Traffic crossing a transit gateway reaches its S3 flow log as a Gzip-compressed .log.gz
    object whose inflated text is the declared header followed by the flow's record.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/flow-logs-s3.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    ssm = ctx.client("ssm")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-xsvc-tgwgz-").lower()[:60]
    zone = _zone(ec2)

    cfg = {"Bucket": name}
    # us-east-1 is S3's default location and refuses a LocationConstraint naming it.
    if ctx.region != "us-east-1":
        cfg["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**cfg)
    ctx.on_cleanup(_guarded(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _TAGS})

    vpc_a, subnet_a = _network(ctx, ec2, f"{name}-a", "10.94.0.0/24", zone)
    vpc_b, subnet_b = _network(ctx, ec2, f"{name}-b", "10.95.0.0/24", zone)
    eni = ec2.create_network_interface(
        SubnetId=subnet_b, PrivateIpAddress=_PEER_IP, Description=f"sim2real {name}",
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": _TAGS}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                            "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni), f"CreateNetworkInterface returned {eni!r}"

    tgw_id = ec2.create_transit_gateway(
        Description=f"sim2real {name}",
        TagSpecifications=[{"ResourceType": "transit-gateway",
                            "Tags": _TAGS + [{"Key": "Name", "Value": name}]}],
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_guarded(lambda: _drop_tgw(ec2, tgw_id), "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id), f"CreateTransitGateway returned {tgw_id!r}"
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available",
              "transit gateway available", _budget(ctx, 900.0))

    prefix = "tgw/"
    made = ec2.create_flow_logs(
        ResourceType="TransitGateway", ResourceIds=[tgw_id], LogDestinationType="s3",
        LogDestination=f"arn:{partition}:s3:::{name}/{prefix}", MaxAggregationInterval=60,
        LogFormat=" ".join("${" + f + "}" for f in _FIELDS),
        TagSpecifications=[{"ResourceType": "vpc-flow-log", "Tags": _TAGS}],
    )
    for fl in made.get("FlowLogIds") or []:
        ctx.on_cleanup(_guarded(lambda f=fl: ec2.delete_flow_logs(FlowLogIds=[f]),
                                "InvalidFlowLogId.NotFound"))
    assert made.get("Unsuccessful") == [] and len(made.get("FlowLogIds") or []) == 1, (
        f"the transit gateway flow log was not created: {made!r}"
    )
    fl_id = made["FlowLogIds"][0]
    assert re.fullmatch(r"fl-[0-9a-f]{8,17}", fl_id), f"CreateFlowLogs returned id {fl_id!r}"

    attachments = [_attach(ctx, ec2, tgw_id, vpc_a, subnet_a), _attach(ctx, ec2, tgw_id, vpc_b, subnet_b)]
    for att in attachments:
        _wait_for(lambda a=att: _attachment_state(ec2, a), lambda s: s == "available",
                  "attachment available", _budget(ctx, 600.0))

    main_rt = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_a]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=main_rt, DestinationCidrBlock="10.95.0.0/24", TransitGatewayId=tgw_id)
    ctx.on_cleanup(_guarded(lambda: ec2.delete_route(RouteTableId=main_rt,
                                                     DestinationCidrBlock="10.95.0.0/24"),
                            "InvalidRoute.NotFound"))

    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    instance = ec2.run_instances(
        ImageId=image, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_a,
        UserData=base64.b64encode(_USER_DATA.encode()).decode(),
        InstanceInitiatedShutdownBehavior="terminate",
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": kind, "Tags": _TAGS + [{"Key": "Name", "Value": name}]}
                           for kind in ("instance", "volume", "network-interface")],
    )["Instances"][0]
    instance_id = instance["InstanceId"]
    ctx.on_cleanup(_guarded(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances returned {instance_id!r}"
    source_ip = instance["PrivateIpAddress"]
    assert ipaddress.ip_address(source_ip) in ipaddress.ip_network("10.94.0.0/26"), (
        f"the instance took address {source_ip!r}, outside its subnet"
    )

    day_prefix = f"{prefix}AWSLogs/{ctx.account}/vpcflowlogs/{ctx.region}/"
    file_name = re.compile(
        rf"{re.escape(day_prefix)}\d{{4}}/\d{{2}}/\d{{2}}/{ctx.account}_vpcflowlogs_"
        rf"{re.escape(ctx.region)}_{fl_id}_\d{{8}}T\d{{4}}Z_[0-9a-f]{{8}}\.log\.gz")
    seen: dict[str, bytes] = {}

    def flow_seen() -> bool:
        for key in _log_keys(s3, name, day_prefix):
            if key not in seen:
                seen[key] = s3.get_object(Bucket=name, Key=key)["Body"].read()
        for body in seen.values():
            if body[:2] == b"\x1f\x8b":
                rows = [ln.split(" ") for ln in gzip.decompress(body).decode().splitlines()]
                if any(r[:4] == [tgw_id, source_ip, _PEER_IP, "1"] for r in rows[1:]):
                    return True
        return False

    _wait_for(flow_seen, bool, "the pinged flow in a delivered log file", _budget(ctx, 1200.0), 30.0)

    assert seen, "no log file was delivered"
    for key, body in sorted(seen.items()):
        assert file_name.fullmatch(key), f"log file key {key!r} is not the documented .log.gz name"
        assert body[:3] == b"\x1f\x8b\x08", f"{key!r} does not start with a Gzip deflate header: {body[:3]!r}"
        text = gzip.decompress(body).decode()
        lines = text.splitlines()
        assert lines and lines[0] == " ".join(_FIELDS), (
            f"{key!r} inflates to header {lines[:1]!r}, expected the declared fields"
        )
        bad = [ln for ln in lines[1:] if len(ln.split(" ")) != len(_FIELDS)]
        assert bad == [], f"{key!r} holds {len(bad)} record(s) not of the declared width: {bad[:3]!r}"
        records = [ln.split(" ") for ln in lines[1:]]
        assert records and all(r[0] == tgw_id for r in records), (
            f"{key!r} holds records of another gateway: {sorted({r[0] for r in records})!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
