"""ec2-instance-public-dns-name-resolves-to-private-address-in-vpc-and-public-address-outside."""
from __future__ import annotations

import base64
import io
import ipaddress
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-instance-public-dns-name-resolves-to-private-address-in-vpc-and-public-address-outside"
GROUP = "instance-dns-names"
SERVICES = ["ec2"]

# The function relays one TCP query to a resolver ("system" is its own) and returns the raw reply or the error.
_RELAY_SRC = '''
import base64
import socket


def handler(event, context):
    try:
        msg = base64.b64decode(event["query"])
        server = event["server"]
        if server == "system":
            with open("/etc/resolv.conf") as conf:
                server = [ln.split()[1] for ln in conf if ln.startswith("nameserver")][0]
        with socket.create_connection((server, 53), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(len(msg).to_bytes(2, "big") + msg)
            buf = b""
            while len(buf) < 2:
                chunk = sock.recv(2 - len(buf))
                if not chunk:
                    return {"error": "closed before the length prefix"}
                buf += chunk
            want = int.from_bytes(buf, "big")
            body = b""
            while len(body) < want:
                chunk = sock.recv(want - len(body))
                if not chunk:
                    return {"error": "closed mid-message"}
                body += chunk
        return {"reply": base64.b64encode(body).decode()}
    except Exception as exc:
        return {"error": type(exc).__name__ + ": " + str(exc)}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_VPC_ACCESS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_TYPE_A = 1


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete the function's log group until several consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _poll(read, done, *, budget_s, what, interval_s=2.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last={value!r}")
        time.sleep(interval_s)


def _encode_query(name, qtype):
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split("."))
    # Flags 0x0100: recursion desired, asked of the VPC's own resolver.
    return struct.pack(">HHHHHH", 0x3C21, 0x0100, 1, 0, 0, 0) + qname + b"\0" + struct.pack(">HH", qtype, 1)


def _skip_name(msg, pos):
    while True:
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            return pos + 2
        if size == 0:
            return pos + 1
        pos += 1 + size


def _parse_a(msg):
    """The RCODE and the IPv4 addresses of the A records in the answer section."""
    _qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        pos = _skip_name(msg, pos) + 4
    addresses = []
    for _ in range(an):
        pos = _skip_name(msg, pos)
        rtype, _cls, _ttl, length = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        if rtype == _TYPE_A:
            addresses.append(str(ipaddress.IPv4Address(msg[pos : pos + 4])))
        pos += length
    return flags & 0xF, addresses


def _vantage(ctx, label, net=None):
    """A relay function, in the network's subnets when ``net`` is given; returns (client, name)."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name(f"sim2real-pubdns-{label}-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "instance-public-dns"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    extra = {}
    if net is not None:
        iam.attach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS_POLICY)
        ctx.on_cleanup(
            _teardown(
                lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS_POLICY),
                "NoSuchEntity",
            )
        )
        extra["VpcConfig"] = {
            "SubnetIds": net.subnet_ids[:2],
            "SecurityGroupIds": [net.security_group_id],
        }

    fn = ctx.unique_name(f"sim2real-pubdns-{label}-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _RELAY_SRC)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn,
                Runtime="python3.12",
                Handler="index.handler",
                Role=role_arn,
                Code={"ZipFile": package.getvalue()},
                Timeout=30,
                Tags={"sim2real": "instance-public-dns"},
                **extra,
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable or authorised yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    return lam, fn


def _ask(ctx, lam, fn, server, name, vantage):
    """Send one recursive A query for ``name`` to ``server`` from ``vantage`` and log it."""
    query = _encode_query(name, _TYPE_A)
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"server": server, "query": base64.b64encode(query).decode()}).encode(),
        )
        body = json.loads(resp["Payload"].read())
        assert not resp.get("FunctionError"), f"the relay function failed to run: {body!r}"
        assert "reply" in body, f"the {vantage} query got no reply: {body.get('error')!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage=vantage, service="ec2")
    return _parse_a(reply)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An instance's public IPv4 DNS name, in a VPC with DNS support and hostnames on, resolves to
    its private address from inside the VPC and to its public address from outside.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html
    """
    ec2, ssm = ctx.client("ec2"), ctx.client("ssm")
    net = ctx.network()
    inside = _vantage(ctx, "in", net)
    outside = _vantage(ctx, "out")

    ami = ssm.get_parameter(Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")[
        "Parameter"
    ]["Value"]
    candidates = ["t3.nano", "t3.micro", "t3a.nano", "t3a.micro"]
    offered = {}
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": candidates}],
    ):
        for o in page["InstanceTypeOfferings"]:
            offered.setdefault(o["InstanceType"], set()).add(o["Location"])
    itype, zone = next(
        (t, az) for t in candidates for az in net.availability_zones if az in offered.get(t, set())
    )

    instance_id = ec2.run_instances(
        ImageId=ami,
        InstanceType=itype,
        MinCount=1,
        MaxCount=1,
        MetadataOptions={"HttpTokens": "required"},
        NetworkInterfaces=[
            {
                "DeviceIndex": 0,
                "SubnetId": net.subnets[zone],
                "AssociatePublicIpAddress": True,
                "Groups": [net.security_group_id],
            }
        ],
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": [
                    {"Key": "sim2real", "Value": "instance-public-dns"},
                    {"Key": "Name", "Value": ctx.unique_name("sim2real-pubdns-")},
                ],
            }
        ],
    )["Instances"][0]["InstanceId"]

    def terminate():
        ec2.terminate_instances(InstanceIds=[instance_id])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
        )

    ctx.on_cleanup(_teardown(terminate, "InvalidInstanceID.NotFound"))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    private_ip, public_ip, public_name = (
        instance["PrivateIpAddress"],
        instance["PublicIpAddress"],
        instance["PublicDnsName"],
    )
    assert public_name, f"an instance with a public address in a DNS-hostnames VPC has a public DNS name: {instance['PublicDnsName']!r}"
    assert ipaddress.ip_address(private_ip) in ipaddress.ip_network(net.cidr), f"{private_ip!r} outside {net.cidr}"
    assert private_ip != public_ip, f"private and public addresses are both {private_ip!r}"

    resolver = str(ipaddress.ip_network(net.cidr).network_address + 2)
    in_rcode, in_answer = _poll(
        lambda: _ask(ctx, *inside, resolver, public_name, "vpc"),
        lambda got: got[0] == 0 and got[1] == [private_ip],
        budget_s=180,
        what=f"{public_name} to resolve to the private address inside the VPC",
        interval_s=5,
    )
    assert in_rcode == 0 and in_answer == [private_ip], (
        f"inside the VPC {public_name} answered {in_answer!r} (rcode {in_rcode}), expected [{private_ip!r}]"
    )
    out_rcode, out_answer = _poll(
        lambda: _ask(ctx, *outside, "system", public_name, "function"),
        lambda got: got[0] == 0 and got[1] == [public_ip],
        budget_s=180,
        what=f"{public_name} to resolve to the public address outside the VPC",
        interval_s=5,
    )
    assert out_rcode == 0 and out_answer == [public_ip], (
        f"outside the VPC {public_name} answered {out_answer!r} (rcode {out_rcode}), expected [{public_ip!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
