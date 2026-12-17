"""create-proxy-with-every-address-family-off-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-proxy-with-every-address-family-off-rejected'
GROUP = 'proxy-addressing'
SERVICES = ['elb-proxy']

_TEARDOWN_WAIT_S = 840.0
_ACTIVE_WAIT_S = 1200.0

_CONFIG = b"""static_resources:
  listeners:
  - name: refused_listener
    address:
      socket_address:
        address: 0.0.0.0
        port_value: 8080
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: refused
          route_config:
            virtual_hosts:
            - name: every_host
              domains: ["*"]
              routes:
              - match:
                  prefix: "/"
                direct_response:
                  status: 204
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
"""

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "elasticloadbalancing.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_LOG_WRITE = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [
            "arn:*:logs:*:*:log-group:/aws/elb-proxy/*",
            "arn:*:logs:*:*:log-group:/aws/elb-proxy/*:log-stream:*",
        ],
    }],
}


def _err(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _gone_after(epx, arn: str, until: float) -> None:
    """Deletes a proxy once it is out of transition, polling until it reads not found."""
    while time.monotonic() < until:
        try:
            status = epx.get_proxy(proxyIdentifier=arn)["status"]["code"]
        except ClientError as exc:
            if _err(exc) == "ResourceNotFoundException":
                return
            raise
        if status not in ("create-in-progress", "delete-in-progress"):
            try:
                epx.delete_proxy(proxyIdentifier=arn)
            except ClientError as exc:
                if _err(exc) != "ResourceNotFoundException":
                    raise
        time.sleep(2)
    raise AssertionError(f"proxy {arn} was not deleted in time")


def _guard(flags: dict, what: str) -> None:
    if flags.get("placed") and not flags.get("placed_gone"):
        raise AssertionError(f"kept {what}: a proxy placed on it was not confirmed deleted")


def _drop_eni_holder(ec2, flags: dict, kind: str, ident: str, delete) -> None:
    _guard(flags, f"{kind} {ident}")
    key = "subnet-id" if kind == "subnet" else "group-id"
    until = time.monotonic() + 300.0
    while True:
        attached = ec2.describe_network_interfaces(
            Filters=[{"Name": key, "Values": [ident]}])["NetworkInterfaces"]
        if not attached:
            break
        if time.monotonic() > until:
            raise AssertionError(f"network interfaces still attached to {ident}")
        time.sleep(2)
    try:
        delete()
    except ClientError as exc:
        if _err(exc) not in ("InvalidSubnetID.NotFound", "InvalidGroup.NotFound"):
            raise


def _drop_vpc(ec2, flags: dict, vpc_id: str) -> None:
    _guard(flags, f"vpc {vpc_id}")
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if _err(exc) != "InvalidVpcID.NotFound":
            raise


def _drop_role(iam, flags: dict, role: str) -> None:
    _guard(flags, f"role {role}")
    for step in (lambda: iam.delete_role_policy(RoleName=role, PolicyName="log-write"),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            step()
        except ClientError as exc:
            if _err(exc) != "NoSuchEntity":
                raise


def _names_listed(epx) -> set[str]:
    names, token = set(), None
    while True:
        page = epx.list_proxies(**({"nextToken": token} if token else {}))
        names.update(p.get("name") for p in page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return names


def _retire(epx, flags: dict, arn: str) -> None:
    _gone_after(epx, arn, time.monotonic() + _TEARDOWN_WAIT_S)
    flags["placed_gone"] = True


def _passrole_pending(code: str, msg: str, attempt: int) -> bool:
    """A new role is not passable until IAM propagates it; nothing else is retried."""
    return code == "AccessDeniedException" and "iam:PassRole" in msg and attempt < 8


def _refusal(ctx, epx, flags: dict, request: dict) -> tuple[str, str]:
    """The (code, message) CreateProxy refuses ``request`` with; a created proxy fails the check."""
    for attempt in range(1, 9):
        try:
            stray = epx.create_proxy(**request)
        except ClientError as exc:
            code, msg = _err(exc), exc.response["Error"].get("Message", "")
            if _passrole_pending(code, msg, attempt):
                time.sleep(min(2 ** attempt, 20))
                continue
            return code, msg
        flags["placed"] = True
        ctx.on_cleanup(lambda a=stray["arn"]: _retire(epx, flags, a))
        raise AssertionError(f"a proxy with no address family on was created: {stray!r}")
    raise AssertionError("CreateProxy was never answered")


def _accepted(ctx, epx, flags: dict, request: dict) -> dict:
    """CreateProxy of ``request``, which must succeed; its teardown is registered at once."""
    for attempt in range(1, 9):
        try:
            made = epx.create_proxy(**request)
        except ClientError as exc:
            code, msg = _err(exc), exc.response["Error"].get("Message", "")
            if _passrole_pending(code, msg, attempt):
                time.sleep(min(2 ** attempt, 20))
                continue
            raise
        flags["placed"] = True
        ctx.on_cleanup(lambda a=made["arn"]: _retire(epx, flags, a))
        return made
    raise AssertionError("CreateProxy was never answered")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProxy with IPv4 and IPv6 addressability both off is refused with a
    ValidationException and leaves no proxy of that name; the same request with IPv4
    addressability internal is accepted and the proxy becomes active with that setting.
    """
    epx = ctx.client("elb-proxy")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    flags: dict = {}
    name = ctx.unique_name("sim2real-epx-")
    labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.41.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _drop_vpc(ec2, flags, v))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"only {zones!r} available; the request needs two zones"
    subnet_ids = []
    for n, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.41.{16 * n}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _drop_eni_holder(
            ec2, flags, "subnet", s, lambda: ec2.delete_subnet(SubnetId=s)))
        subnet_ids.append(sid)
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real refused proxy group", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _drop_eni_holder(
        ec2, flags, "security-group", g, lambda: ec2.delete_security_group(GroupId=g)))

    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description="sim2real proxy role", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=name: _drop_role(iam, flags, r))
    iam.put_role_policy(RoleName=name, PolicyName="log-write",
                        PolicyDocument=json.dumps(_LOG_WRITE))

    offered = epx.list_proxy_versions(type="envoy")["items"]
    assert offered, "ListProxyVersions(envoy) listed no version"
    request = {
        "name": name, "type": "envoy", "proxyVersion": offered[0]["version"], "roleArn": role_arn,
        "configuration": {"configurationFile": {"configurationBytes": _CONFIG}},
        "networkConfiguration": {
            "ipConfiguration": {"ipAddressingConfiguration": {
                "ipv4Addressability": "off", "ipv6Addressability": "off"}},
            "vpcConfiguration": {
                "subnets": [{"subnetId": s} for s in subnet_ids],
                "securityGroups": [{"securityGroupId": group_id}],
            },
        },
        "tags": {"sim2real": CHECK},
        "clientToken": str(uuid.uuid4()),
    }
    code, msg = _refusal(ctx, epx, flags, request)
    assert (code, msg) == (
        "ValidationException",
        "IP addressing configuration is invalid. IPv4 Addressability: off, IPv6 Addressability: off",
    ), (
        f"every address family off gave {code!r}: {msg!r}")
    assert name not in _names_listed(epx), f"ListProxies lists {name!r} after the refusal"

    request["networkConfiguration"]["ipConfiguration"]["ipAddressingConfiguration"][
        "ipv4Addressability"] = "internal"
    request["clientToken"] = str(uuid.uuid4())
    made = _accepted(ctx, epx, flags, request)
    arn = made["arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"proxy/{re.escape(name)}:[a-zA-Z0-9]+", arn), f"CreateProxy returned arn {arn!r}"
    left = ctx.time_left()
    until = time.monotonic() + (
        _ACTIVE_WAIT_S if left is None else max(60.0, min(_ACTIVE_WAIT_S, left - 120.0)))
    status = None
    while time.monotonic() < until:
        proxy = epx.get_proxy(proxyIdentifier=arn)
        status = proxy["status"]["code"]
        if status in ("active", "create-failed"):
            break
        time.sleep(2)
    assert status == "active", f"the accepted proxy settled at {status!r}, expected 'active'"
    addressing = proxy["networkConfiguration"]["ipConfiguration"]["ipAddressingConfiguration"]
    assert addressing == {"ipv4Addressability": "internal", "ipv6Addressability": "off"}, (
        f"GetProxy reads addressing {addressing!r}")
    assert name in _names_listed(epx), f"ListProxies does not list the accepted {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
