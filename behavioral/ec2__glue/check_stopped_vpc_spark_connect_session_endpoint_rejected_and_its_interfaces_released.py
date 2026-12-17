"""stopped-vpc-spark-connect-session-endpoint-rejected-and-its-interfaces-released."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopped-vpc-spark-connect-session-endpoint-rejected-and-its-interfaces-released"
GROUP = "interactive-sessions"
SERVICES = ["ec2", "glue"]

VPC_CIDR = "10.87.0.0/16"
SESSION_SUBNET_CIDR = "10.87.12.0/24"
GLUE_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
READY_WAIT_S = 600
STOP_WAIT_S = 300
RELEASE_WAIT_S = 900


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; a success raises naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _within(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _interfaces(ec2, subnet_id: str) -> list:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )
    return [eni for page in pages for eni in page["NetworkInterfaces"]]


def _until_no_interfaces(ec2, subnet_id: str, budget_s: float) -> None:
    """Poll EC2 until the subnet holds no network interface."""
    deadline = time.monotonic() + budget_s
    while True:
        held = _interfaces(ec2, subnet_id)
        if not held:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(held)} interface(s) still in the session subnet after {budget_s:.0f}s, "
                f"statuses {sorted(e['Status'] for e in held)!r}"
            )
        time.sleep(2)


def _session(glue, session_id: str, wanted: set, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        s = glue.get_session(Id=session_id)["Session"]
        if s["Status"] in wanted:
            return s
        if time.monotonic() > deadline:
            raise AssertionError(f"session is still {s['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _end_session(glue, session_id: str) -> None:
    """Stop a session that is still live, wait for a stopped status, then delete it."""
    s = glue.get_session(Id=session_id)["Session"]
    if s["Status"] == "PROVISIONING":
        s = _session(glue, session_id, {"READY", "FAILED", "TIMEOUT", "STOPPED"}, READY_WAIT_S)
    if s["Status"] == "READY":
        glue.stop_session(Id=session_id)
    _session(glue, session_id, {"STOPPED", "FAILED", "TIMEOUT"}, STOP_WAIT_S)
    glue.delete_session(Id=session_id)


def _open_session(glue, session_id: str, role_arn: str, connection: str) -> None:
    """CreateSession on the connection, retried a bounded number of times for role propagation."""
    for attempt in range(8):
        try:
            glue.create_session(
                Id=session_id, Role=role_arn, GlueVersion="5.1", SessionType="SPARK_CONNECT",
                Command={"Name": "glueetl", "PythonVersion": "3"},
                WorkerType="G.1X", NumberOfWorkers=2, IdleTimeout=5,
                Connections={"Connections": [connection]},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidInputException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise
            # A role created moments ago is not yet assumable by Glue.
            time.sleep(min(2 ** attempt, 16))


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "depends:aws-managed-policy:AWSGlueServiceRole", "plane:control")
def run(ctx) -> None:
    """A Spark Connect session on a NETWORK connection holds in-use interfaces with the connection's
    group in its subnet while READY; once STOPPED, GetSessionEndpoint is refused with
    IllegalSessionStateException and EC2 shows those interfaces released.
    """
    ec2 = ctx.client("ec2")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(
        CidrBlock=VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=SESSION_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-scstop-"), VpcId=vpc,
        Description="sim2real spark connect session workers",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg), f"CreateSecurityGroup returned GroupId {sg!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    # Glue's workers talk to each other: the group admits all TCP from itself.
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535,
                        "UserIdGroupPairs": [{"GroupId": sg}]}],
    )
    main_table = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]},
                 {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"][0]["RouteTableId"]
    assert re.fullmatch(r"rtb-[0-9a-f]{8,17}", main_table), (
        f"the VPC's main route table id reads {main_table!r}"
    )
    gateway = ec2.create_vpc_endpoint(
        VpcId=vpc, ServiceName=f"com.amazonaws.{ctx.region}.s3", VpcEndpointType="Gateway",
        RouteTableIds=[main_table],
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": tag}],
    )["VpcEndpoint"]["VpcEndpointId"]
    assert re.fullmatch(r"vpce-[0-9a-f]{8,17}", gateway), (
        f"CreateVpcEndpoint returned VpcEndpointId {gateway!r}"
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[gateway]),
                             "InvalidVpcEndpointId.NotFound"))

    role = ctx.unique_name("sim2real-xsvc-scstop-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned Arn {role_arn!r}"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=GLUE_ROLE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=GLUE_ROLE_POLICY), "NoSuchEntity"
    ))

    connection = ctx.unique_name("sim2real-xsvc-scstop-")
    glue.create_connection(
        ConnectionInput={
            "Name": connection, "ConnectionType": "NETWORK", "ConnectionProperties": {},
            "PhysicalConnectionRequirements": {
                "SubnetId": subnet, "SecurityGroupIdList": [sg], "AvailabilityZone": zones[0],
            },
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_connection(ConnectionName=connection),
                             "EntityNotFoundException"))
    # Glue removes the session's interfaces after it stops; the group and subnet go only then.
    ctx.on_cleanup(lambda: _until_no_interfaces(ec2, subnet, RELEASE_WAIT_S))

    session_id = ctx.unique_name("sim2real-xsvc-scstop-")
    _open_session(glue, session_id, role_arn, connection)
    ctx.on_cleanup(_teardown(lambda: _end_session(glue, session_id), "EntityNotFoundException"))

    ready = _session(glue, session_id, {"READY", "FAILED", "TIMEOUT", "STOPPED"},
                     _within(ctx, READY_WAIT_S))
    assert ready["Status"] == "READY", (
        f"the session reached {ready['Status']!r}: {ready.get('ErrorMessage')!r}"
    )
    served = glue.get_session_endpoint(SessionId=session_id)["SparkConnect"]
    assert urllib.parse.urlsplit(served["Url"]).scheme == "sc", (
        f"the READY session's endpoint URL is not sc://: scheme "
        f"{urllib.parse.urlsplit(served['Url']).scheme!r}"
    )
    held = _interfaces(ec2, subnet)
    assert held, "EC2 lists no interface in the connection's subnet while the session is READY"
    assert all([g["GroupId"] for g in e["Groups"]] == [sg] for e in held), (
        f"group counts on the session's interfaces: {[len(e['Groups']) for e in held]!r}"
    )
    assert {e["Status"] for e in held} == {"in-use"}, (
        f"the session's interfaces are {sorted({e['Status'] for e in held})!r}, expected in-use"
    )

    glue.stop_session(Id=session_id)
    stopped = _session(glue, session_id, {"STOPPED", "FAILED", "TIMEOUT"}, _within(ctx, STOP_WAIT_S))
    assert stopped["Status"] == "STOPPED", f"the stopped session reads {stopped['Status']!r}"

    code, msg = _refusal(lambda: glue.get_session_endpoint(SessionId=session_id))
    assert (code, msg) == ("IllegalSessionStateException", f"Session is not ready, session_id={session_id}, status=STOPPED"), (
        f"GetSessionEndpoint for the STOPPED session gave {code!r}: {msg!r}"
    )
    after = glue.get_session(Id=session_id)["Session"]["Status"]
    assert after == "STOPPED", f"the refused request left the session {after!r}"
    _until_no_interfaces(ec2, subnet, _within(ctx, RELEASE_WAIT_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
