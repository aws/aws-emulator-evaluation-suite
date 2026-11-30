"""ec2-interface-endpoint-private-dns-answers-regional-name-with-endpoint-eni-addresses."""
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

CHECK = "ec2-interface-endpoint-private-dns-answers-regional-name-with-endpoint-eni-addresses"
GROUP = "vpc-endpoint-dns"
SERVICES = ["ec2"]

# The function only relays one TCP query to a resolver and returns the raw reply or the error.
_RELAY_SRC = '''
import base64
import socket


def handler(event, context):
    try:
        msg = base64.b64decode(event["query"])
        with socket.create_connection((event["server"], 53), timeout=5) as sock:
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
_ENDPOINT_SERVICE = "sns"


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


def _vpc_vantage(ctx, net):
    """A function in the network's subnets that relays queries; returns (lambda client, name)."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-vpcdns-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "endpoint-private-dns"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS_POLICY)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS_POLICY),
            "NoSuchEntity",
        )
    )

    fn = ctx.unique_name("sim2real-vpcdns-fn-")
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
                VpcConfig={
                    "SubnetIds": net.subnet_ids[:2],
                    "SecurityGroupIds": [net.security_group_id],
                },
                Tags={"sim2real": "endpoint-private-dns"},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago may not be assumable or authorised yet.
            if err["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    return lam, fn


def _ask(ctx, lam, fn, server, name):
    """Send one recursive A query for ``name`` to ``server`` from the VPC and log it."""
    query = _encode_query(name, _TYPE_A)
    reply = None
    try:
        resp = lam.invoke(
            FunctionName=fn,
            Payload=json.dumps({"server": server, "query": base64.b64encode(query).decode()}).encode(),
        )
        body = json.loads(resp["Payload"].read())
        assert not resp.get("FunctionError"), f"the relay function failed to run: {body!r}"
        assert "reply" in body, f"the query to the VPC resolver got no reply: {body.get('error')!r}"
        reply = base64.b64decode(body["reply"])
    finally:
        ctx.dns_exchange(query, reply, vantage="vpc", service="ec2")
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
    """Inside a VPC with an interface endpoint using private DNS, the service's Regional name
    resolves to exactly the private addresses of the endpoint's network interfaces.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/manage-dns-names.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    lam, fn = _vpc_vantage(ctx, net)

    service = f"com.amazonaws.{ctx.region}.{_ENDPOINT_SERVICE}"
    offered = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"][0][
        "AvailabilityZones"
    ]
    subnet_ids = [net.subnets[az] for az in net.availability_zones if az in offered][:2]
    assert subnet_ids, f"no network subnet is in a zone {offered!r} that offers {service}"

    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=net.vpc_id,
        ServiceName=service,
        SubnetIds=subnet_ids,
        SecurityGroupIds=[net.security_group_id],
        PrivateDnsEnabled=True,
        TagSpecifications=[
            {
                "ResourceType": "vpc-endpoint",
                "Tags": [
                    {"Key": "sim2real", "Value": "endpoint-private-dns"},
                    {"Key": "Name", "Value": ctx.unique_name("sim2real-vpce-")},
                ],
            }
        ],
    )["VpcEndpoint"]["VpcEndpointId"]

    def read_endpoint():
        found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        return found[0] if found else None

    def delete_endpoint():
        ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
        _poll(
            lambda: [e for e in ec2.describe_vpc_endpoints(
                Filters=[{"Name": "vpc-endpoint-id", "Values": [endpoint_id]}]
            )["VpcEndpoints"] if e["State"].lower() != "deleted"],
            lambda left: not left,
            budget_s=600,
            what="the endpoint to be deleted",
            interval_s=5,
        )

    ctx.on_cleanup(_teardown(delete_endpoint, "InvalidVpcEndpointId.NotFound"))

    endpoint = _poll(
        read_endpoint,
        lambda e: e is not None and e["State"].lower() in ("available", "failed", "rejected"),
        budget_s=600,
        what="the endpoint to leave pending",
        interval_s=5,
    )
    assert endpoint["State"].lower() == "available", f"endpoint ended in {endpoint['State']!r}"
    assert endpoint["PrivateDnsEnabled"] is True, f"PrivateDnsEnabled={endpoint['PrivateDnsEnabled']!r}"

    enis = ec2.describe_network_interfaces(NetworkInterfaceIds=endpoint["NetworkInterfaceIds"])[
        "NetworkInterfaces"
    ]
    eni_ips = sorted(eni["PrivateIpAddress"] for eni in enis)
    assert len(eni_ips) == len(subnet_ids), f"endpoint ENI addresses {eni_ips!r} for {len(subnet_ids)} subnets"

    resolver = str(ipaddress.ip_network(net.cidr).network_address + 2)
    regional_name = f"{_ENDPOINT_SERVICE}.{ctx.region}.amazonaws.com"
    # The record set reaches the VPC resolver after the endpoint is available; poll for it.
    rcode, answer = _poll(
        lambda: _ask(ctx, lam, fn, resolver, regional_name),
        lambda got: got[0] == 0 and sorted(got[1]) == eni_ips,
        budget_s=300,
        what=f"{regional_name} to resolve to the endpoint addresses {eni_ips!r}",
        interval_s=5,
    )
    assert rcode == 0, f"RCODE {rcode!r} for {regional_name}"
    assert sorted(answer) == eni_ips, f"{regional_name} answered {sorted(answer)!r}, expected {eni_ips!r}"
    cidr = ipaddress.ip_network(net.cidr)
    assert all(ipaddress.ip_address(a) in cidr for a in answer), f"answer {answer!r} outside {net.cidr}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
