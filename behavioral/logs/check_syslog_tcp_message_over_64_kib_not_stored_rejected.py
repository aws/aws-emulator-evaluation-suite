"""syslog-tcp-message-over-64-kib-not-stored-rejected."""
from __future__ import annotations

import base64
import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "syslog-tcp-message-over-64-kib-not-stored-rejected"
GROUP = "syslog-ingestion"
SERVICES = ["logs"]

TCP_PORT = 1514
LIMIT_BYTES = 64 * 1024
SENDER_TYPE = "t3.micro"
AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ENDPOINT_WAIT_S = 600
_DELIVERY_WAIT_S = 600

# Runs once at boot: one TCP connection per line, in order, then the instance powers off. Each
# line after the first carries how the previous line's send ended, so a stored line proves the
# sender handed the one before it to TCP whole.
SENDER = r'''#!/bin/bash
cat > /tmp/sender.py <<'PY'
import socket
import sys
import time

host, port, stamp = sys.argv[1], int(sys.argv[2]), sys.argv[3]


def line(marker, size):
    head = f"<134>1 {stamp} device.example.com sizeprobe 4242 ID7 - {marker} "
    return head + "x" * (size - len(head))


def connect():
    for _ in range(24):
        try:
            return socket.create_connection((host, port), timeout=10)
        except OSError:
            time.sleep(5)
    raise SystemExit("the endpoint never accepted a connection")


previous = "none"
for spec in sys.argv[4:]:
    marker, size = spec.split(":")
    sock = connect()
    status = "unsent"
    try:
        sock.sendall(line(f"{marker} prev={previous}", int(size)).encode("ascii") + b"\n")
        status = "sent"
        sock.shutdown(socket.SHUT_WR)
        sock.settimeout(15)
        while sock.recv(4096):
            pass
    except OSError:
        pass
    finally:
        sock.close()
    previous = status
PY
python3 /tmp/sender.py __ARGS__
shutdown -h now
'''


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float, margin_s: float = 30.0) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - margin_s))


def _line(stamp: str, marker: str, previous: str, size: int) -> str:
    """The RFC 5424 line the sender writes for ``marker``: exactly ``size`` bytes, naming how the
    line before it was sent."""
    head = f"<134>1 {stamp} device.example.com sizeprobe 4242 ID7 - {marker} prev={previous} "
    return head + "x" * (size - len(head))


def _endpoint_state(ec2, vpce_id: str) -> str | None:
    try:
        found = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return None
        raise
    return found[0]["State"].lower() if found else None


def _delete_endpoint(ctx, ec2, vpce_id: str) -> None:
    ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
    deadline = time.monotonic() + _cap(ctx, _ENDPOINT_WAIT_S, 10.0)
    while (state := _endpoint_state(ec2, vpce_id)) not in (None, "deleted"):
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still {state!r} after its delete")
        time.sleep(2)


def _instance_state(ec2, instance_id: str) -> str:
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "terminated"
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else "terminated"


def _terminate(ctx, ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + _cap(ctx, _ENDPOINT_WAIT_S, 10.0)
    while (state := _instance_state(ec2, instance_id)) != "terminated":
        if time.monotonic() > deadline:
            raise AssertionError(f"sender instance still {state!r} after terminate")
        time.sleep(2)


def _stored(logs, group: str, marker: str, start_ms: int) -> list[str]:
    """Every stored message holding ``marker``."""
    found, token = [], None
    while True:
        kwargs = {"logGroupName": group, "filterPattern": f'"{marker}"', "startTime": start_ms}
        if token:
            kwargs["nextToken"] = token
        page = logs.filter_log_events(**kwargs)
        found += [e["message"] for e in page["events"]]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:negative-delivery", "cap:c2", "cap:c6", "concern:data-plane",
      "concern:negative-classes", "dp:native", "plane:data")
def run(ctx) -> None:
    """Syslog over TCP stores a 64 KiB message whole and never stores one a byte longer, while a
    short message sent after it on a new connection is stored as sent.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_Syslog.html
    """
    logs = ctx.client("logs")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    service = f"com.amazonaws.{ctx.region}.syslog-logs"
    offered = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"]
    assert len(offered) == 1, f"{service} answered {len(offered)} service details"
    runs_type = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [SENDER_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones
             if z in offered[0]["AvailabilityZones"] and z in runs_type]
    assert zones, f"no zone of {net.availability_zones!r} serves {service} and {SENDER_TYPE}"
    subnet = net.subnets[zones[0]]
    image = ctx.client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]+", image), f"the image parameter held {image!r}"

    group = ctx.unique_name("sim2real-behav-syslog-size-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = next(
        g["logGroupArn"]
        for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    )
    assert re.fullmatch(
        rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(group)}",
        group_arn), f"the log group's ARN is {group_arn!r}"

    vpce_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=net.vpc_id, ServiceName=service,
        SubnetIds=[subnet], SecurityGroupIds=[net.security_group_id], PrivateDnsEnabled=False,
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": group}]}],
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_endpoint(ctx, ec2, vpce_id))
    assert re.fullmatch(r"vpce-[0-9a-f]+", vpce_id), f"the endpoint id is {vpce_id!r}"

    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "syslog.logs.amazonaws.com"},
        "Action": ["logs:PutLogEvents", "logs:CreateLogStream"],
        "Resource": f"{group_arn}:*",
        "Condition": {
            "StringEquals": {"aws:SourceAccount": ctx.account},
            "ArnEquals": {"aws:SourceArn":
                          f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc-endpoint/{vpce_id}"}}}]}
    revision = logs.put_resource_policy(
        resourceArn=group_arn, policyDocument=json.dumps(policy))["revisionId"]
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_resource_policy(resourceArn=group_arn, expectedRevisionId=revision),
        "ResourceNotFoundException"))

    deadline = time.monotonic() + _cap(ctx, _ENDPOINT_WAIT_S)
    while (state := _endpoint_state(ec2, vpce_id)) != "available":
        assert state not in ("failed", "rejected", None), f"the endpoint went {state!r}"
        assert time.monotonic() < deadline, f"the endpoint stayed {state!r}"
        time.sleep(2)
    dns = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"][0]["DnsEntries"]
    assert dns, "the available endpoint published no DNS entries"
    host = dns[0]["DnsName"]
    assert isinstance(host, str) and host, f"the endpoint's first DNS name is {host!r}"

    logs.put_syslog_configuration(logGroupIdentifier=group, vpcEndpointId=vpce_id)
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_syslog_configuration(logGroupIdentifier=group, vpcEndpointId=vpce_id),
        "ResourceNotFoundException"))

    token = ctx.unique_name("m").replace("-", "")
    at_limit, over_limit, after = f"{token}at", f"{token}over", f"{token}after"
    sizes = {at_limit: LIMIT_BYTES, over_limit: LIMIT_BYTES + 1, after: 200}
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    previous = dict(zip(sizes, ["none", "sent", "sent"]))
    expected = {m: _line(stamp, m, previous[m], n) for m, n in sizes.items()}
    args = " ".join([host, str(TCP_PORT), stamp] + [f"{m}:{n}" for m, n in sizes.items()])
    start_ms = int(time.time() * 1000) - 300_000

    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=SENDER_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [net.security_group_id],
                            "AssociatePublicIpAddress": False, "DeleteOnTermination": True}],
        UserData=base64.b64encode(SENDER.replace("__ARGS__", args).encode()).decode(),
        InstanceInitiatedShutdownBehavior="terminate",
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": group}]},
            {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, instance_id))

    # The positive's latency is timed from the moment the sender is running.
    deadline = time.monotonic() + _cap(ctx, _DELIVERY_WAIT_S)
    while _instance_state(ec2, instance_id) == "pending":
        assert time.monotonic() < deadline, "the sender instance never left pending"
        time.sleep(2)
    began = time.monotonic()
    while True:
        controls = {m: _stored(logs, group, m, start_ms) for m in (at_limit, after)}
        if all(controls.values()):
            break
        assert time.monotonic() < deadline, f"stored so far: {[len(v) for v in controls.values()]!r}"
        time.sleep(2)
    latency = time.monotonic() - began

    held = set(controls[at_limit])
    assert held == {expected[at_limit]}, (
        f"the {LIMIT_BYTES}-byte message was stored as sizes {sorted(len(s) for s in held)!r}")
    # The trailing line names how the over-limit line's send ended: "sent" means all of its bytes
    # went to TCP on an open connection, so its absence below is the service's, not the sender's.
    trailing = set(controls[after])
    assert trailing == {expected[after]}, f"the trailing message was stored as {trailing!r}"

    window = _cap(ctx, max(10.0, 3 * latency))
    until = time.monotonic() + window
    over: list[str] = []
    while True:
        over += _stored(logs, group, over_limit, start_ms)
        if over or time.monotonic() >= until:
            break
        time.sleep(2)
    assert over == [], (
        f"a {LIMIT_BYTES + 1}-byte message was stored, sizes {[len(s) for s in over]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
