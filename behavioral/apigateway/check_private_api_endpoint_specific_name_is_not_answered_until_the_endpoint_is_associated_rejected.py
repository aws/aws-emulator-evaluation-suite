"""private-api-endpoint-specific-name-is-not-answered-until-the-endpoint-is-associated-rejected."""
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

CHECK = "private-api-endpoint-specific-name-is-not-answered-until-the-endpoint-is-associated-rejected"
GROUP = "private-api-association-dns"
SERVICES = ["apigateway"]

# Forwards one DNS message over TCP to the given server and hands back the raw answer or the failure.
_FORWARDER = '''
import base64
import socket


def _read_exact(conn, count):
    data = b""
    while len(data) < count:
        piece = conn.recv(count - len(data))
        if not piece:
            raise ConnectionError("connection closed after %d of %d bytes" % (len(data), count))
        data += piece
    return data


def handler(event, context):
    try:
        message = base64.b64decode(event["message"])
        with socket.create_connection((event["resolver"], 53), timeout=6) as conn:
            conn.settimeout(6)
            conn.sendall(struct_len(message) + message)
            size = int.from_bytes(_read_exact(conn, 2), "big")
            answer = _read_exact(conn, size)
        return {"answer": base64.b64encode(answer).decode()}
    except Exception as exc:
        return {"failure": "%s: %s" % (type(exc).__name__, exc)}


def struct_len(message):
    return len(message).to_bytes(2, "big")
'''

_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
)
_ENI_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_QTYPE_A = 1
_TAG = "private-api-association-dns"


def _teardown(undo, *not_found):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _wait_for(probe, ready, *, budget_s, label, pause=2.0):
    """Repeat ``probe``, backing off from ``pause`` to 15 s, until ``ready`` accepts its value."""
    stop = time.monotonic() + budget_s
    while True:
        seen = probe()
        if ready(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} not reached within {budget_s:.0f}s; last value {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _question(name):
    """A recursive single-question A query for ``name``."""
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.strip(".").split("."))
    return struct.pack(">6H", 0x5A17, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(">2H", _QTYPE_A, 1)


def _past_name(msg, offset):
    while msg[offset]:
        if msg[offset] >= 0xC0:
            return offset + 2
        offset += msg[offset] + 1
    return offset + 1


def _a_records(msg):
    """(RCODE, sorted IPv4 addresses of the answer section's A records)."""
    flags, questions, answers = struct.unpack(">HHH", msg[2:8])
    offset = 12
    for _ in range(questions):
        offset = _past_name(msg, offset) + 4
    found = []
    for _ in range(answers):
        offset = _past_name(msg, offset)
        rtype, _rclass, _ttl, size = struct.unpack(">HHIH", msg[offset : offset + 10])
        offset += 10
        if rtype == _QTYPE_A:
            found.append(str(ipaddress.IPv4Address(msg[offset : offset + 4])))
        offset += size
    return flags & 0x000F, sorted(found)


def _forwarder_in_vpc(ctx, net):
    """A function placed in the network's subnets that forwards DNS messages; returns its name."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name()
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "purpose", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_ENI_POLICY)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_ENI_POLICY), "NoSuchEntity")
    )

    function = ctx.unique_name()
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("forwarder.py", _FORWARDER)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=function,
                Runtime="python3.12",
                Handler="forwarder.handler",
                Role=role_arn,
                Code={"ZipFile": bundle.getvalue()},
                Timeout=30,
                VpcConfig={"SubnetIds": net.subnet_ids[:2], "SecurityGroupIds": [net.security_group_id]},
                Tags={"purpose": _TAG},
            )
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Lambda may assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** (attempt + 1), 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return function


def _resolve(ctx, function, resolver, name):
    """One A query for ``name`` sent to ``resolver`` from inside the VPC, logged as an exchange."""
    lam = ctx.client("lambda")
    message = _question(name)
    answer = None
    try:
        out = lam.invoke(
            FunctionName=function,
            Payload=json.dumps({"resolver": resolver, "message": base64.b64encode(message).decode()}).encode(),
        )
        body = json.loads(out["Payload"].read())
        assert not out.get("FunctionError"), f"forwarder raised: {body!r}"
        assert "answer" in body, f"no DNS answer from the VPC resolver: {body.get('failure')!r}"
        answer = base64.b64decode(body["answer"])
    finally:
        ctx.dns_exchange(message, answer, vantage="vpc", service="apigateway")
    return _a_records(answer)


def _execute_api_endpoint(ctx, ec2, net):
    """An execute-api interface endpoint without private DNS in two subnets; returns (id, ENI addresses)."""
    service = f"com.amazonaws.{ctx.region}.execute-api"
    zones = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"][0]["AvailabilityZones"]
    subnets = [net.subnets[zone] for zone in net.availability_zones if zone in zones][:2]
    assert len(subnets) == 2, f"only {len(subnets)} network subnet(s) lie in zones {zones!r} serving {service}"
    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=net.vpc_id,
        ServiceName=service,
        SubnetIds=subnets,
        SecurityGroupIds=[net.security_group_id],
        PrivateDnsEnabled=False,
        TagSpecifications=[
            {
                "ResourceType": "vpc-endpoint",
                "Tags": [
                    {"Key": "purpose", "Value": _TAG},
                    {"Key": "Name", "Value": ctx.unique_name()},
                ],
            }
        ],
    )["VpcEndpoint"]["VpcEndpointId"]

    def remove_endpoint():
        ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
        _wait_for(
            lambda: [
                e["State"]
                for e in ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-endpoint-id", "Values": [endpoint_id]}])[
                    "VpcEndpoints"
                ]
                if e["State"].lower() != "deleted"
            ],
            lambda states: not states,
            budget_s=600,
            label="endpoint deletion",
            pause=2,
        )

    ctx.on_cleanup(_teardown(remove_endpoint, "InvalidVpcEndpointId.NotFound"))
    endpoint = _wait_for(
        lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
        lambda e: e["State"].lower() in ("available", "failed", "rejected"),
        budget_s=600,
        label="endpoint leaving pending",
        pause=2,
    )
    assert endpoint["State"].lower() == "available", f"endpoint state {endpoint['State']!r}"
    interfaces = ec2.describe_network_interfaces(NetworkInterfaceIds=endpoint["NetworkInterfaceIds"])[
        "NetworkInterfaces"
    ]
    return endpoint_id, sorted(i["PrivateIpAddress"] for i in interfaces)


_NXDOMAIN = 3


def _private_api(ctx, apigw, endpoint_ids):
    api_id = apigw.create_rest_api(
        name=ctx.unique_name(),
        endpointConfiguration={"types": ["PRIVATE"], "vpcEndpointIds": endpoint_ids},
        tags={"purpose": _TAG},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    return api_id


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A private API's endpoint-specific name {api}-{vpce} is not answered for an endpoint the API
    is not associated with, and answers the endpoint's private addresses once it is associated.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-private-api-test-invoke-url.html
    """
    ec2, apigw = ctx.client("ec2"), ctx.client("apigateway")
    net = ctx.network()
    resolver = str(ipaddress.ip_network(net.cidr).network_address + 2)
    function = _forwarder_in_vpc(ctx, net)
    endpoint_id, addresses = _execute_api_endpoint(ctx, ec2, net)
    assert len(addresses) == 2, f"endpoint has {len(addresses)} interface address(es): {addresses!r}"

    associated = _private_api(ctx, apigw, [endpoint_id])
    unassociated = _private_api(ctx, apigw, [])

    def specific(api_id):
        return f"{api_id}-{endpoint_id}.execute-api.{ctx.region}.amazonaws.com"

    # Control: the associated API's endpoint-specific name answers the endpoint's addresses.
    control = _wait_for(
        lambda: _resolve(ctx, function, resolver, specific(associated)),
        lambda got: got[0] == 0 and got[1] == addresses,
        budget_s=300,
        label="the associated API's endpoint-specific name answering the endpoint addresses",
        pause=2,
    )
    assert control == (0, addresses), f"associated name answered {control!r}"

    rcode, refused = _resolve(ctx, function, resolver, specific(unassociated))
    assert rcode == _NXDOMAIN, f"unassociated name RCODE {rcode!r} with answer {refused!r}, expected NXDOMAIN"
    assert refused == [], f"unassociated name answered {refused!r}"
    held = apigw.get_rest_api(restApiId=unassociated)["endpointConfiguration"]
    assert not held.get("vpcEndpointIds"), f"unassociated API lists {len(held.get('vpcEndpointIds') or [])} endpoint(s)"

    apigw.update_rest_api(
        restApiId=unassociated,
        patchOperations=[{"op": "add", "path": "/endpointConfiguration/vpcEndpointIds", "value": endpoint_id}],
    )
    held = apigw.get_rest_api(restApiId=unassociated)["endpointConfiguration"]
    assert held.get("vpcEndpointIds") == [endpoint_id], f"{len(held.get('vpcEndpointIds') or [])} endpoint ids"
    # A name first refused can stay negatively cached for a while; the poll waits it out.
    rcode, answered = _wait_for(
        lambda: _resolve(ctx, function, resolver, specific(unassociated)),
        lambda got: got[0] == 0 and got[1] == addresses,
        budget_s=600,
        label="the newly associated API's endpoint-specific name answering the endpoint addresses",
        pause=2,
    )
    assert (rcode, answered) == (0, addresses), f"newly associated name answered {(rcode, answered)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
