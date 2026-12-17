"""spark-connect-session-url-falls-under-the-sessions-interface-endpoint-private-dns."""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spark-connect-session-url-falls-under-the-sessions-interface-endpoint-private-dns"
GROUP = "interactive-sessions"
SERVICES = ["ec2", "glue"]

NET_CIDR = "10.83.0.0/16"
ENDPOINT_SUBNET_CIDR = "10.83.4.0/24"
GLUE_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
ENDPOINT_WAIT_S = 600
READY_WAIT_S = 600
SESSION_STOP_S = 300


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


def _endpoint(ec2, endpoint_id: str) -> dict | None:
    try:
        found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return None
        raise
    return found[0] if found else None


def _endpoint_state(ec2, endpoint_id: str, wanted: set, budget_s: float) -> dict | None:
    """Poll the interface endpoint until its State is in ``wanted`` (None: it no longer lists)."""
    deadline = time.monotonic() + budget_s
    while True:
        ep = _endpoint(ec2, endpoint_id)
        state = None if ep is None else ep["State"].lower()
        if state in wanted:
            return ep
        if time.monotonic() > deadline:
            raise AssertionError(f"interface endpoint still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_endpoint(ec2, endpoint_id: str) -> None:
    """Delete the endpoint and wait until it is gone, so its interfaces no longer hold the subnet."""
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    _endpoint_state(ec2, endpoint_id, {None, "deleted"}, ENDPOINT_WAIT_S)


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
    _session(glue, session_id, {"STOPPED", "FAILED", "TIMEOUT"}, SESSION_STOP_S)
    glue.delete_session(Id=session_id)


def _open_session(glue, session_id: str, role_arn: str) -> None:
    """CreateSession, retried a bounded number of times while Glue cannot yet assume the new role."""
    for attempt in range(8):
        try:
            glue.create_session(
                Id=session_id, Role=role_arn, GlueVersion="5.1", SessionType="SPARK_CONNECT",
                Command={"Name": "glueetl", "PythonVersion": "3"},
                WorkerType="G.1X", NumberOfWorkers=2, IdleTimeout=5,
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


@tags("axis:happy-path", "cap:c4", "concern:representation",
      "depends:aws-managed-policy:AWSGlueServiceRole", "plane:control")
def run(ctx) -> None:
    """A READY Spark Connect session's sc:// host is one label under the wildcard private DNS name
    of a glue.sessions interface endpoint in a VPC, so in-VPC clients reach it privately; its token
    expires in the future, and the deleted session's endpoint is not found.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/interactive-sessions-spark-connect-vpc.html
    """
    ec2 = ctx.client("ec2")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    service_name = f"com.amazonaws.{ctx.region}.glue.sessions"

    offered = ec2.describe_vpc_endpoint_services(ServiceNames=[service_name])["ServiceDetails"]
    assert [d["ServiceName"] for d in offered] == [service_name], (
        f"DescribeVpcEndpointServices lists {[d['ServiceName'] for d in offered]!r}"
    )
    zone = sorted(offered[0]["AvailabilityZones"])[0]

    vpc = ec2.create_vpc(
        CidrBlock=NET_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    # Private DNS on an interface endpoint needs both DNS attributes on the VPC.
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=ENDPOINT_SUBNET_CIDR, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-scvpce-"), VpcId=vpc,
        Description="sim2real HTTPS from inside the VPC to the sessions endpoint",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg), f"CreateSecurityGroup returned GroupId {sg!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                        "IpRanges": [{"CidrIp": NET_CIDR}]}],
    )

    endpoint_id = ec2.create_vpc_endpoint(
        VpcId=vpc, ServiceName=service_name, VpcEndpointType="Interface",
        SubnetIds=[subnet], SecurityGroupIds=[sg], PrivateDnsEnabled=True,
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": tag}],
    )["VpcEndpoint"]["VpcEndpointId"]
    assert re.fullmatch(r"vpce-[0-9a-f]{8,17}", endpoint_id), (
        f"CreateVpcEndpoint returned VpcEndpointId {endpoint_id!r}"
    )
    ctx.on_cleanup(_teardown(lambda: _remove_endpoint(ec2, endpoint_id),
                             "InvalidVpcEndpointId.NotFound"))

    role = ctx.unique_name("sim2real-xsvc-scvpce-")[:64]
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

    session_id = ctx.unique_name("sim2real-xsvc-scvpce-")
    _open_session(glue, session_id, role_arn)
    ctx.on_cleanup(_teardown(lambda: _end_session(glue, session_id), "EntityNotFoundException"))

    ep = _endpoint_state(ec2, endpoint_id, {"available", "failed"}, _within(ctx, ENDPOINT_WAIT_S))
    assert ep["State"].lower() == "available", f"the interface endpoint ended {ep['State']!r}"
    assert ep["PrivateDnsEnabled"] is True, f"PrivateDnsEnabled reads {ep['PrivateDnsEnabled']!r}"
    wildcards = sorted({e["DnsName"] for e in ep["DnsEntries"] if e["DnsName"].startswith("*.")})
    published = offered[0]["PrivateDnsName"]
    assert wildcards == [published], (
        f"the endpoint's wildcard DNS entries are {wildcards!r}, the service publishes {published!r}"
    )
    assert published.split(".")[1:4] == ["sessions", "glue", ctx.region], (
        f"the service's private DNS name {published!r} does not open with *.sessions.glue.<region>"
    )
    zone_suffix = wildcards[0][1:]

    ready = _session(glue, session_id, {"READY", "FAILED", "TIMEOUT", "STOPPED"},
                     _within(ctx, READY_WAIT_S))
    assert ready["Status"] == "READY", (
        f"the session reached {ready['Status']!r}: {ready.get('ErrorMessage')!r}"
    )
    issued_at = datetime.now(timezone.utc)
    spark = glue.get_session_endpoint(SessionId=session_id)["SparkConnect"]
    url = urllib.parse.urlsplit(spark["Url"])
    host = url.hostname or ""
    assert url.scheme == "sc", f"the endpoint URL's scheme is {url.scheme!r}, expected 'sc'"
    label = host[: -len(zone_suffix)] if host.endswith(zone_suffix) else ""
    assert re.fullmatch(r"[A-Za-z0-9-]+", label), (
        f"the session host has {host.count('.') + 1} labels and does not sit one label under "
        f"{wildcards[0]!r}"
    )
    assert spark["AuthToken"] and not any(c.isspace() for c in spark["AuthToken"]), (
        f"the AuthToken is empty or holds whitespace ({len(spark['AuthToken'])} characters)"
    )
    assert spark["AuthTokenExpirationTime"] > issued_at, (
        "the auth token handed out for a READY session has already expired"
    )

    _end_session(glue, session_id)
    code, msg = _refusal(lambda: glue.get_session_endpoint(SessionId=session_id))
    assert (code, msg) == ("EntityNotFoundException", f"Session {session_id} not found."), (
        f"GetSessionEndpoint for the deleted session gave {code!r}: {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
