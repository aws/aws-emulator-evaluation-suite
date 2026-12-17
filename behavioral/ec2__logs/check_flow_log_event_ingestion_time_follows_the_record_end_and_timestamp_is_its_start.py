"""flow-log-event-ingestion-time-follows-the-record-end-and-timestamp-is-its-start."""
from __future__ import annotations

import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-event-ingestion-time-follows-the-record-end-and-timestamp-is-its-start"
GROUP = "flow-log-delivery"
SERVICES = ["ec2", "logs"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_PORT = 6061
_LAYOUT = ("interface-id", "srcaddr", "dstaddr", "dstport", "protocol", "start", "end", "action")


def _quiet_if_gone(step, *missing: str):
    """Teardown running ``step``; only the resource's own not-found ``missing`` codes are swallowed."""

    def go() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _after_release(step, missing: str):
    """Teardown for a network piece an interface still holds while it detaches; bounded backoff."""

    def go() -> None:
        wait = 2.0
        for n in range(10):
            try:
                step()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == missing:
                    return
                if code != "DependencyViolation" or n == 9:
                    raise
            time.sleep(wait)
            wait = min(wait * 2, 30.0)

    return go


def _tagged(kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": _MARK}]


def _zone_for(ec2, itype: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    up = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert up, f"no available zone offers {itype}; it is offered in {sorted(offered)!r}"
    return up[0]


def _delivery_role(ctx, group_arn: str) -> str:
    """Role assumable by the flow-log service, allowed to write only into ``group_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ing-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_MARK)["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole answered an ARN of {len(arn)} chars, expected the role {name!r} of this account")
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogGroups",
                   "logs:DescribeLogStreams"],
        "Resource": [group_arn, f"{group_arn}:log-stream:*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="write", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_quiet_if_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="write"),
                                  "NoSuchEntity"))
    return arn


def _machine(ctx, ec2, ami: str, subnet: str, sg: str, user_data: str) -> dict:
    """A t3.micro that terminates itself when its script's shutdown timer fires."""
    got = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, UserData=user_data,
        InstanceInitiatedShutdownBehavior="terminate",
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg],
                            "AssociatePublicIpAddress": False}],
        TagSpecifications=_tagged("instance") + _tagged("volume") + _tagged("network-interface"),
    )["Instances"][0]
    iid = got["InstanceId"]

    def end() -> None:
        ec2.terminate_instances(InstanceIds=[iid])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 240})

    ctx.on_cleanup(_quiet_if_gone(end, "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]+", iid), f"RunInstances answered an id of {len(iid)} chars"
    return got


def _server_script() -> str:
    return f"""#!/bin/bash
shutdown -h +40
mkdir -p /opt/site && cd /opt/site && nohup python3 -m http.server {_PORT} >/dev/null 2>&1 &
"""


def _client_script(peer: str) -> str:
    return f"""#!/bin/bash
shutdown -h +40
nohup bash -c 'for n in $(seq 400); do
  timeout 2 bash -c "exec 3<>/dev/tcp/{peer}/{_PORT}; printf \\"GET / HTTP/1.0\\r\\n\\r\\n\\" >&3; head -c 32 <&3" >/dev/null 2>&1
  sleep 5
done' >/dev/null 2>&1 &
"""


def _events(logs, group: str) -> list[tuple[dict, dict]]:
    """``(event, record)`` pairs for every event in ``group``, the record parsed by the custom layout."""
    pairs = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        for ev in page["events"]:
            values = ev["message"].split(" ")
            assert len(values) == len(_LAYOUT), (
                f"a record has {len(values)} values, the LogFormat has {len(_LAYOUT)}: {ev['message']!r}")
            pairs.append((ev, dict(zip(_LAYOUT, values))))
    return pairs


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Each flow log event in CloudWatch Logs carries the record's start time as its timestamp and an
    ingestionTime later than the record's end time, after the flow log itself was created.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-cwl.html
    """
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")

    ami = ssm.get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]+", ami), f"the public AMI parameter held {ami!r}"
    zone = _zone_for(ec2, "t3.micro")

    group = ctx.unique_name("/sim2real-xsvc/ingest-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_quiet_if_gone(lambda: logs.delete_log_group(logGroupName=group),
                                  "ResourceNotFoundException"))
    listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    raw_arn = next(g["arn"] for g in listed if g["logGroupName"] == group)
    assert re.fullmatch(rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:"
                        rf"{re.escape(group)}:\*", raw_arn), (
        f"DescribeLogGroups answered an ARN of {len(raw_arn)} chars for the group {group!r}")
    group_arn = raw_arn.removesuffix(":*")
    role = _delivery_role(ctx, group_arn)

    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=_tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_after_release(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"CreateVpc answered an id of {len(vpc)} chars"
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.8.0/24", AvailabilityZone=zone,
                               TagSpecifications=_tagged("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_after_release(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet), f"CreateSubnet answered an id of {len(subnet)} chars"
    cidr = ipaddress.ip_network("10.62.8.0/24")
    sg = ec2.create_security_group(GroupName=ctx.unique_name("sim2real-xsvc-ing-sg-"),
                                   Description="ingestion time peers", VpcId=vpc,
                                   TagSpecifications=_tagged("security-group"))["GroupId"]
    ctx.on_cleanup(_after_release(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", sg), f"CreateSecurityGroup answered an id of {len(sg)} chars"
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT,
        "UserIdGroupPairs": [{"GroupId": sg}]}])

    server = _machine(ctx, ec2, ami, subnet, sg, _server_script())
    eni = server["NetworkInterfaces"][0]["NetworkInterfaceId"]
    assert re.fullmatch(r"eni-[0-9a-f]+", eni), f"RunInstances answered an interface id of {len(eni)} chars"
    server_ip = server["PrivateIpAddress"]
    assert ipaddress.ip_address(server_ip) in cidr, f"the server's address {server_ip!r} is outside {cidr}"

    fl_id = None
    pause = 2.0
    for attempt in range(10):
        made = ec2.create_flow_logs(
            ResourceIds=[eni], ResourceType="NetworkInterface", TrafficType="ALL",
            LogDestinationType="cloud-watch-logs", LogGroupName=group, DeliverLogsPermissionArn=role,
            LogFormat=" ".join("${%s}" % f for f in _LAYOUT), MaxAggregationInterval=60,
            TagSpecifications=_tagged("vpc-flow-log"))
        for f in made.get("FlowLogIds") or []:
            ctx.on_cleanup(_quiet_if_gone(lambda f=f: ec2.delete_flow_logs(FlowLogIds=[f]),
                                          "InvalidFlowLogId.NotFound"))
        if made.get("FlowLogIds") and not made.get("Unsuccessful"):
            fl_id = made["FlowLogIds"][0]
            break
        why = " ".join(u.get("Error", {}).get("Message", "") for u in made.get("Unsuccessful") or [])
        # A just-created role can be reported as not assumable until IAM has propagated it.
        if "assume" not in why.lower() or attempt == 9:
            raise AssertionError(f"CreateFlowLogs was not accepted: {made!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    assert fl_id and re.fullmatch(r"fl-[0-9a-f]+", fl_id), f"CreateFlowLogs answered id {fl_id!r}"
    described = ec2.describe_flow_logs(FlowLogIds=[fl_id])["FlowLogs"]
    assert len(described) == 1, f"DescribeFlowLogs for the new flow log answered {len(described)} entries"
    created_ms = int(described[0]["CreationTime"].timestamp() * 1000)

    client = _machine(ctx, ec2, ami, subnet, sg, _client_script(server_ip))
    client_ip = client["PrivateIpAddress"]
    assert ipaddress.ip_address(client_ip) in cidr and client_ip != server_ip, (
        f"the client's address {client_ip!r} is outside {cidr} or repeats the server's")

    def caused(pairs):
        return [(ev, r) for ev, r in pairs
                if r["srcaddr"] == client_ip and r["dstaddr"] == server_ip and r["dstport"] == str(_PORT)]

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    stop = time.monotonic() + max(60.0, min(1200.0, left - 240.0))
    while True:
        mine = caused(_events(logs, group))
        if len(mine) >= 2:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"only {len(mine)} record(s) of the caused connection reached the group")
        time.sleep(2)

    for ev, r in mine:
        start_ms, end_ms = int(r["start"]) * 1000, int(r["end"]) * 1000
        assert r["interface-id"] == eni and r["protocol"] == "6" and r["action"] == "ACCEPT", (
            f"a caused record reads {r!r}, expected the logged interface, TCP and ACCEPT")
        assert start_ms <= end_ms, f"a record starts at {r['start']} after it ends at {r['end']}"
        assert ev["timestamp"] == start_ms, (
            f"an event's timestamp is {ev['timestamp']}, expected its record's start {start_ms}")
        assert ev["ingestionTime"] > end_ms, (
            f"an event's ingestionTime {ev['ingestionTime']} is not after its record's end {end_ms}")
        assert ev["ingestionTime"] > created_ms, (
            f"an event's ingestionTime {ev['ingestionTime']} precedes the flow log's creation {created_ms}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
