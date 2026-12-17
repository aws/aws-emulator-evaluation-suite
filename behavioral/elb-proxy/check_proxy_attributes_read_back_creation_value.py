"""proxy-attributes-read-back-creation-value."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "proxy-attributes-read-back-creation-value"
GROUP = "attributes"
SERVICES = ["elb-proxy"]

_PROXY_ARN = re.compile(r"^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:proxy/[a-zA-Z0-9-]+:[a-zA-Z0-9]+$")
_PENDING = frozenset({"create-in-progress", "update-in-progress"})
_ACTIVE_WAIT_S = 1200.0
_DELETE_WAIT_S = 600.0

_BOOTSTRAP = """\
admin:
  address:
    socket_address: {address: 127.0.0.1, port_value: 9902}
static_resources:
  listeners:
  - name: answer_listener
    address:
      socket_address: {address: 0.0.0.0, port_value: 8081}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: answer
          route_config:
            name: answer_route
            virtual_hosts:
            - name: any_host
              domains: ["*"]
              routes:
              - match: {prefix: "/"}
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


def _ignoring(undo, *absent_codes: str):
    """A cleanup calling ``undo()`` that raises on any error but the not-found ``absent_codes``."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _bounded(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _zone_pair(ec2) -> list[str]:
    names = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]},
        ])["AvailabilityZones"]
    )
    assert len(names) >= 2, f"two Availability Zones are needed for a proxy; found {names!r}"
    return names[:2]


def _latest_envoy(proxy) -> str:
    found, token = [], None
    while True:
        page = proxy.list_proxy_versions(type="envoy", **({"nextToken": token} if token else {}))
        found.extend(v["version"] for v in page["items"] if v["type"] == "envoy")
        token = page.get("nextToken")
        if not token:
            break
    assert found, "ListProxyVersions offered no envoy version"
    return max(found, key=lambda v: tuple(int(n) for n in v.split(".")))


def _status(proxy, arn: str) -> str:
    try:
        return proxy.get_proxy(proxyIdentifier=arn)["status"]["code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return "gone"


def _until_active(ctx, proxy, arn: str) -> None:
    deadline = time.monotonic() + _bounded(ctx, _ACTIVE_WAIT_S)
    for n in range(10_000):
        code = _status(proxy, arn)
        if code == "active":
            return
        assert code in _PENDING, f"the proxy finished creating as {code!r}"
        assert time.monotonic() < deadline, f"the proxy was still {code!r} at the deadline"
        time.sleep(min(15.0, 2.0 * 1.5**n))
    raise AssertionError("unreachable")


def _until_out_of(proxy, arn: str, deadline: float, states: tuple[str, ...]) -> str:
    for n in range(10_000):
        code = _status(proxy, arn)
        if code not in states:
            return code
        if time.monotonic() > deadline:
            raise AssertionError(f"proxy {arn} stayed {code!r} for the whole teardown window")
        time.sleep(min(15.0, 2.0 * 1.5**n))
    raise AssertionError("unreachable")


def _remove_proxy(proxy, ec2, arn: str, vpc_id: str, flags: dict) -> None:
    """Delete the proxy after any pending change, then wait until it and its interfaces are gone."""
    deadline = time.monotonic() + _DELETE_WAIT_S
    code = _until_out_of(proxy, arn, deadline,
                         ("create-in-progress", "update-in-progress", "cancel-update-in-progress"))
    if code not in ("gone", "deleted", "delete-in-progress"):
        _ignoring(lambda: proxy.delete_proxy(proxyIdentifier=arn), "ResourceNotFoundException")()
    code = _until_out_of(proxy, arn, deadline,
                         ("active", "action-required", "create-failed", "delete-in-progress"))
    if code not in ("gone", "deleted"):
        raise AssertionError(f"proxy {arn} reads {code!r} after its delete")
    for n in range(10_000):
        found = ec2.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
        ids = [i["NetworkInterfaceId"] for i in found["NetworkInterfaces"]]
        if not ids:
            flags["proxy_gone"] = True
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"network interfaces {ids!r} remain in {vpc_id} after the proxy")
        time.sleep(min(15.0, 2.0 * 1.5**n))
    raise AssertionError("unreachable")


def _after_proxy(flags: dict, label: str, undo):
    """Delete a network piece only once the proxy placed in it has been confirmed gone."""

    def call() -> None:
        if not flags["proxy_gone"]:
            raise AssertionError(f"leaving {label} in place: its proxy was not confirmed deleted")
        undo()

    return call


def _create(proxy, request: dict) -> dict:
    """CreateProxy, retried only while the new role is not yet assumable by the service."""
    for attempt in range(8):
        try:
            return proxy.create_proxy(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            text = err.get("Message", "")
            propagating = (
                (err["Code"] == "ValidationException" and text.startswith("Unable to assume role "))
                or (err["Code"] == "AccessDeniedException" and "iam:PassRole" in text)
            )
            if not propagating or attempt == 7:
                raise
        time.sleep(min(20.0, 2.0 * 2**attempt))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetProxyAttributes of an active proxy reads back envoy.log_level as the info value given at
    creation, with its default warn reported beside it, once per key.
    """
    ec2, iam = ctx.client("ec2"), ctx.client("iam")
    proxy = ctx.client("elb-proxy")
    name = ctx.unique_name("sim2real-elbattr-")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    flags = {"proxy_gone": True}

    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME), Tags=marker
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="write-logs", PolicyDocument=json.dumps(_LOG_WRITE))
    ctx.on_cleanup(_ignoring(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-logs"), "NoSuchEntity"))

    def labelled(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": marker + [{"Key": "Name", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.22.0.0/16", TagSpecifications=labelled("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_after_proxy(flags, vpc_id, _ignoring(
        lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")))
    subnets = []
    for i, zone in enumerate(_zone_pair(ec2)):
        subnet = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.22.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=labelled("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_after_proxy(flags, subnet, _ignoring(
            lambda s=subnet: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")))
        subnets.append(subnet)
    group = ec2.create_security_group(
        GroupName=name, Description="sim2real proxy attributes group", VpcId=vpc_id,
        TagSpecifications=labelled("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_after_proxy(flags, group, _ignoring(
        lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound")))

    arn = _create(proxy, {
        "name": name,
        "type": "envoy",
        "proxyVersion": _latest_envoy(proxy),
        "roleArn": role_arn,
        "configuration": {"configurationFile": {"configurationBytes": _BOOTSTRAP.encode()}},
        "networkConfiguration": {
            "ipConfiguration": {
                "ipAddressingConfiguration": {"ipv4Addressability": "internal",
                                              "ipv6Addressability": "off"}
            },
            "vpcConfiguration": {
                "subnets": [{"subnetId": s} for s in subnets],
                "securityGroups": [{"securityGroupId": group}],
            },
        },
        "attributes": [{"key": "envoy.log_level", "value": "info"}],
        "tags": {"sim2real": CHECK},
    })["arn"]
    flags["proxy_gone"] = False
    ctx.on_cleanup(lambda: _remove_proxy(proxy, ec2, arn, vpc_id, flags))
    assert _PROXY_ARN.match(arn), f"CreateProxy answered an ARN of unexpected shape: {arn!r}"
    _until_active(ctx, proxy, arn)

    listed = proxy.get_proxy_attributes(proxyIdentifier=arn)["attributes"]
    keys = [a["key"] for a in listed]
    assert len(keys) == len(set(keys)), f"GetProxyAttributes repeats a key: {sorted(keys)!r}"
    level = [a for a in listed if a["key"] == "envoy.log_level"]
    assert len(level) == 1, f"GetProxyAttributes lists envoy.log_level {len(level)} times"
    assert (level[0]["value"], level[0].get("defaultValue")) == ("info", "warn"), (
        f"envoy.log_level reads value {level[0]['value']!r} with default "
        f"{level[0].get('defaultValue')!r}, expected info over the default warn"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
